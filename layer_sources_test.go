package main

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// zipOf builds a zip. A name that ends in "/" is a folder. "name*" is an executable. A value that starts with "->" is a
// symlink to the rest of the value.
func zipOf(t *testing.T, entries map[string]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for n, body := range entries {
		h := &zip.FileHeader{Name: strings.TrimSuffix(n, "*"), Method: zip.Deflate}
		switch {
		case strings.HasSuffix(n, "/"):
			h.SetMode(0o755 | os.ModeDir)
		case strings.HasPrefix(body, "->"):
			h.SetMode(0o777 | os.ModeSymlink)
			body = strings.TrimPrefix(body, "->")
		case strings.HasSuffix(n, "*"):
			h.SetMode(0o755)
		default:
			h.SetMode(0o644)
		}
		w, err := zw.CreateHeader(h)
		if err != nil {
			t.Fatal(err)
		}
		io.WriteString(w, body)
	}
	zw.Close()
	return buf.Bytes()
}

// tgzOf builds a gzip tar. "name*" is an executable. A value that starts with "->" is a symlink.
func tgzOf(t *testing.T, files map[string]string) []byte {
	t.Helper()
	var hs []tar.Header
	bodies := map[string]string{}
	for n, body := range files {
		h := tar.Header{Typeflag: tar.TypeReg, Name: strings.TrimSuffix(n, "*"), Mode: 0o644, ModTime: time.Unix(1700000000, 0)}
		switch {
		case strings.HasPrefix(body, "->"):
			h.Typeflag, h.Linkname, h.Mode = tar.TypeSymlink, strings.TrimPrefix(body, "->"), 0o777
		case strings.HasSuffix(n, "*"):
			h.Mode = 0o755
		}
		hs = append(hs, h)
		bodies[h.Name] = body
	}
	return tgz(t, hs, bodies)
}

func writeTemp(t *testing.T, name string, data []byte) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestUnpackSourceReadsGzipAndZip(t *testing.T) {
	dst := t.TempDir()
	if err := unpackSource(writeTemp(t, "a.tgz", tgzOf(t, map[string]string{"top/bin/hello*": "x"})), dst); err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Stat(filepath.Join(dst, "bin/hello")); err != nil || fi.Mode().Perm()&0o100 == 0 {
		t.Fatalf("tar file or mode missing: %v", err)
	}
	dst = t.TempDir()
	if err := unpackSource(writeTemp(t, "a.zip", zipOf(t, map[string]string{"top/": "", "top/tool*": "x", "../evil": "x"})), dst); err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Stat(filepath.Join(dst, "tool")); err != nil || fi.Mode().Perm()&0o100 == 0 {
		t.Fatalf("zip file or mode missing: %v", err)
	}
	if _, err := os.Stat(filepath.Join(filepath.Dir(dst), "evil")); err == nil {
		t.Fatal("a zip entry left the folder")
	}
}

func TestUnpackRefusesAWriteTwice(t *testing.T) {
	// One archive that holds a path twice.
	dup := tgz(t, []tar.Header{
		{Typeflag: tar.TypeReg, Name: "top/f", Mode: 0o644},
		{Typeflag: tar.TypeReg, Name: "top/f", Mode: 0o644},
	}, map[string]string{"top/f": "x"})
	if err := unpackSource(writeTemp(t, "d.tgz", dup), t.TempDir()); err == nil || !strings.Contains(err.Error(), "twice") {
		t.Fatalf("a duplicate entry was accepted: %v", err)
	}
	// Two archives that write the same path, with one state: the second is refused and the first file stays.
	root := t.TempDir()
	r, _ := os.OpenRoot(root)
	defer r.Close()
	st := defaultUnpackState()
	if err := unpackArchive(writeTemp(t, "a.tgz", tgzOf(t, map[string]string{"top/f": "first"})), r, "", st); err != nil {
		t.Fatal(err)
	}
	if err := unpackArchive(writeTemp(t, "b.tgz", tgzOf(t, map[string]string{"top/f": "second"})), r, "", st); err == nil {
		t.Fatal("an overwrite from a second tar was accepted")
	}
	if err := unpackArchive(writeTemp(t, "c.zip", zipOf(t, map[string]string{"top/f": "third"})), r, "", st); err == nil {
		t.Fatal("an overwrite from a zip was accepted")
	}
	if b, _ := os.ReadFile(filepath.Join(root, "f")); string(b) != "first" {
		t.Fatalf("the first file changed: %q", b)
	}
	// Even without the set, the file system refuses to open an existing file (O_EXCL).
	if err := unpackArchive(writeTemp(t, "d.tgz", tgzOf(t, map[string]string{"top/f": "fourth"})), r, "", defaultUnpackState()); err == nil {
		t.Fatal("an existing file was opened for write")
	}
}

func TestUnpackBudgets(t *testing.T) {
	big := tgzOf(t, map[string]string{"top/f": strings.Repeat("a", 1<<20)}) // small as gzip, 1 MiB unpacked
	if len(big) > 10000 {
		t.Fatalf("test archive too big: %d", len(big))
	}
	mk := func(maxBytes, maxEntries int64) (*os.Root, *unpackState) {
		r, err := os.OpenRoot(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { r.Close() })
		return r, newUnpackState(maxBytes, maxEntries)
	}
	r, st := mk(1000, 100)
	if err := unpackArchive(writeTemp(t, "b.tgz", big), r, "", st); err == nil || !strings.Contains(err.Error(), "uncompressed bytes") {
		t.Fatalf("a bomb in a tar.gz passed: %v", err)
	}
	r, st = mk(1000, 100)
	if err := unpackArchive(writeTemp(t, "b.zip", zipOf(t, map[string]string{"top/f": strings.Repeat("a", 1<<20)})), r, "", st); err == nil || !strings.Contains(err.Error(), "uncompressed bytes") {
		t.Fatalf("a bomb in a zip passed: %v", err)
	}
	r, st = mk(1<<30, 2)
	if err := unpackArchive(writeTemp(t, "e.tgz", tgzOf(t, map[string]string{"top/a": "1", "top/b": "2", "top/c": "3"})), r, "", st); err == nil || !strings.Contains(err.Error(), "entries") {
		t.Fatalf("too many tar entries passed: %v", err)
	}
	r, st = mk(1<<30, 2)
	if err := unpackArchive(writeTemp(t, "e.zip", zipOf(t, map[string]string{"top/a": "1", "top/b": "2", "top/c": "3"})), r, "", st); err == nil || !strings.Contains(err.Error(), "entries") {
		t.Fatalf("too many zip entries passed: %v", err)
	}
	// The budget is for all sources of a layer, not for each one.
	r, st = mk(4000, 100)
	one := tgzOf(t, map[string]string{"top/a": strings.Repeat("a", 1000)})
	if err := unpackArchive(writeTemp(t, "1.tgz", one), r, "", st); err != nil {
		t.Fatal(err)
	}
	two := tgzOf(t, map[string]string{"top/b": strings.Repeat("b", 1000)})
	if err := unpackArchive(writeTemp(t, "2.tgz", two), r, "", st); err == nil {
		t.Fatal("the budget was reset for the second archive")
	}
	r, st = mk(1<<30, 100)
	if err := unpackArchive(writeTemp(t, "ok.tgz", tgzOf(t, map[string]string{"top/a": "1"})), r, "", st); err != nil {
		t.Fatalf("a small archive was refused: %v", err)
	}
}

func TestSymlinkTargetOver4096IsAnError(t *testing.T) {
	long := strings.Repeat("a/", 3000)
	if err := unpackSource(writeTemp(t, "l.tgz", tgzOf(t, map[string]string{"top/s": "->" + long})), t.TempDir()); err == nil {
		t.Fatal("a long tar symlink target was accepted")
	}
	if err := unpackSource(writeTemp(t, "l.zip", zipOf(t, map[string]string{"top/s": "->" + long})), t.TempDir()); err == nil {
		t.Fatal("a long zip symlink target was cut or accepted")
	}
	ok := strings.Repeat("a", 1000)
	dst := t.TempDir()
	if err := unpackSource(writeTemp(t, "ok.zip", zipOf(t, map[string]string{"top/s": "->" + ok})), dst); err != nil {
		t.Fatalf("a normal target was refused: %v", err)
	}
	if l, err := os.Readlink(filepath.Join(dst, "s")); err != nil || l != ok {
		t.Fatalf("symlink: %d bytes, %v", len(l), err)
	}
}

// rustPart builds a rust-installer archive (gzip tar) with one component. files maps a path in the component to its
// body ("->target" is a symlink). manifest is the content of manifest.in.
func rustPart(t *testing.T, top, component, manifest string, files map[string]string) []byte {
	t.Helper()
	all := map[string]string{
		top + "/components":                    component + "\n",
		top + "/install.sh*":                   "#!/bin/sh\nexit 1\n",
		top + "/" + component + "/junk":        "not in the manifest",
		top + "/" + component + "/manifest.in": manifest,
	}
	for n, b := range files {
		all[top+"/"+component+"/"+n] = b
	}
	return tgzOf(t, all)
}

func install(t *testing.T, archive []byte, tree *os.Root, st *unpackState) error {
	t.Helper()
	return unpackRustInstaller(writeTemp(t, "p.tgz", archive), t.TempDir(), tree, st)
}

func TestRustInstallerMergesComponents(t *testing.T) {
	tree := t.TempDir()
	root, _ := os.OpenRoot(tree)
	defer root.Close()
	st := defaultUnpackState()
	a := rustPart(t, "rustc-1", "rustc", "file:bin/rustc\ndir:lib/rustlib/x\n", map[string]string{"bin/rustc*": "r", "lib/rustlib/x/lib/core": "c1"})
	b := rustPart(t, "rust-std-wasm-1", "rust-std-wasm", "dir:lib/rustlib/wasm\n", map[string]string{"lib/rustlib/wasm/lib/core": "c2"})
	for _, p := range [][]byte{a, b} {
		if err := install(t, p, root, st); err != nil {
			t.Fatal(err)
		}
	}
	for _, p := range []string{"bin/rustc", "lib/rustlib/x/lib/core", "lib/rustlib/wasm/lib/core"} {
		if _, err := os.Stat(filepath.Join(tree, p)); err != nil {
			t.Fatalf("%s missing: %v", p, err)
		}
	}
	for _, p := range []string{"install.sh", "components", "junk", "manifest.in", "rustc"} {
		if _, err := os.Stat(filepath.Join(tree, p)); err == nil {
			t.Fatalf("%s must not be in the tree", p)
		}
	}
	// The same component twice writes the same files: an error, never a silent overwrite.
	if err := install(t, a, root, st); err == nil {
		t.Fatal("an overwrite was accepted")
	}
	// An archive without a components file is not a rust-installer archive.
	if err := install(t, tgzOf(t, map[string]string{"top/x": "x"}), root, defaultUnpackState()); err == nil {
		t.Fatal("an archive without components was accepted")
	}
	// A manifest cannot name a path outside the component, or an entry that is not there.
	for what, mf := range map[string]string{"escape": "file:../x\n", "absolute": "file:/etc/passwd\n", "missing": "file:bin/none\n", "wrong kind": "dir:bin/rustc\n", "empty": "\n", "unknown": "link:bin/rustc\n"} {
		bad := rustPart(t, "m-1", "m", mf, map[string]string{"bin/rustc*": "r"})
		if err := install(t, bad, mustRoot(t, t.TempDir()), defaultUnpackState()); err == nil {
			t.Errorf("manifest case %q was accepted", what)
		}
	}
	// A component name cannot leave the stage.
	evil := tgzOf(t, map[string]string{"top/components": "../..\n"})
	if err := install(t, evil, mustRoot(t, t.TempDir()), defaultUnpackState()); err == nil {
		t.Fatal("a bad component name was accepted")
	}
}

func mustRoot(t *testing.T, dir string) *os.Root {
	t.Helper()
	r, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { r.Close() })
	return r
}

// A component with `lib -> /outside` and another component that lists `file:lib/pwned` must not write outside the tree.
func TestRustInstallerCannotWriteThroughASymlinkOfTheTree(t *testing.T) {
	outside := t.TempDir()
	tree := t.TempDir()
	root := mustRoot(t, tree)
	st := defaultUnpackState()
	first := rustPart(t, "a-1", "a", "file:lib\n", map[string]string{"lib": "->" + outside})
	if err := install(t, first, root, st); err != nil {
		t.Fatalf("a symlink alone is stored as it is: %v", err)
	}
	if l, err := os.Readlink(filepath.Join(tree, "lib")); err != nil || l != outside {
		t.Fatalf("symlink not stored: %q %v", l, err)
	}
	second := rustPart(t, "b-1", "b", "file:lib/pwned\n", map[string]string{"lib/pwned": "owned"})
	if err := install(t, second, root, st); err == nil {
		t.Fatal("a write through a symlink of the tree was accepted")
	}
	if _, err := os.Stat(filepath.Join(outside, "pwned")); err == nil {
		t.Fatal("a file was written outside the tree")
	}
	// The same with a folder entry.
	third := rustPart(t, "c-1", "c", "dir:lib/sub\n", map[string]string{"lib/sub/x": "x"})
	if err := install(t, third, root, st); err == nil {
		t.Fatal("a folder through a symlink of the tree was accepted")
	}
	if _, err := os.Stat(filepath.Join(outside, "sub")); err == nil {
		t.Fatal("a folder was made outside the tree")
	}
}

// A component with `etc -> /etc` and `file:etc/hostname` must not copy a host file into the tree.
func TestRustInstallerCannotReadThroughASymlinkOfTheComponent(t *testing.T) {
	outside := t.TempDir()
	os.WriteFile(filepath.Join(outside, "hostname"), []byte("secret"), 0o600)
	tree := t.TempDir()
	root := mustRoot(t, tree)
	evil := rustPart(t, "e-1", "e", "file:etc/hostname\n", map[string]string{"etc": "->" + outside})
	if err := install(t, evil, root, defaultUnpackState()); err == nil {
		t.Fatal("a read through a symlink of the component was accepted")
	}
	if _, err := os.Stat(filepath.Join(tree, "etc", "hostname")); err == nil {
		t.Fatal("a host file was copied into the tree")
	}
	// A relative symlink that leaves the component is refused too.
	evil = rustPart(t, "f-1", "f", "file:up/hostname\n", map[string]string{"up": "->../../../.."})
	if err := install(t, evil, mustRoot(t, t.TempDir()), defaultUnpackState()); err == nil {
		t.Fatal("a relative escape was accepted")
	}
}

func TestIntoRefusesASymlink(t *testing.T) {
	outside := t.TempDir()
	tree := t.TempDir()
	root := mustRoot(t, tree)
	if _, err := openInto(root, "a/b"); err != nil {
		t.Fatalf("a plain folder was refused: %v", err)
	}
	if err := os.Symlink(outside, filepath.Join(tree, "bin")); err != nil {
		t.Fatal(err)
	}
	if _, err := openInto(root, "bin"); err == nil {
		t.Fatal("into a symlink was accepted")
	}
	if _, err := openInto(root, "bin/sub"); err == nil {
		t.Fatal("into below a symlink was accepted")
	}
	if _, err := os.Stat(filepath.Join(outside, "sub")); err == nil {
		t.Fatal("a folder was made outside the tree")
	}
	os.WriteFile(filepath.Join(tree, "file"), []byte("x"), 0o600)
	if _, err := openInto(root, "file"); err == nil {
		t.Fatal("into a file was accepted")
	}
}

func TestParseLayerSources(t *testing.T) {
	head := "name: demo\nversion: 1\nmountPath: /opt/demo\npath: [bin]\ncheck: true\n"
	h := strings.Repeat("a", 64)
	ok := head + "sources:\n  - {url: https://e.invalid/a.zip, sha256: " + h + ", into: bin}\n  - {url: https://e.invalid/b.tar.gz, sha256: " + h + ", kind: rust-installer}\n"
	l, err := parseLayer([]byte(ok))
	if err != nil || len(l.sourceList()) != 2 {
		t.Fatalf("good sources refused: %v", err)
	}
	for what, spec := range map[string]string{
		"both":       ok + "source: {url: https://e.invalid/c, sha256: " + h + "}\n",
		"none":       head,
		"bad kind":   head + "sources:\n  - {url: https://e.invalid/a, sha256: " + h + ", kind: zipp}\n",
		"escape":     head + "sources:\n  - {url: https://e.invalid/a, sha256: " + h + ", into: ../x}\n",
		"absolute":   head + "sources:\n  - {url: https://e.invalid/a, sha256: " + h + ", into: /x}\n",
		"into+rust":  head + "sources:\n  - {url: https://e.invalid/a, sha256: " + h + ", kind: rust-installer, into: bin}\n",
		"http":       head + "sources:\n  - {url: http://e.invalid/a, sha256: " + h + "}\n",
		"bad sha":    head + "sources:\n  - {url: https://e.invalid/a, sha256: zz}\n",
		"unknownkey": head + "sources:\n  - {url: https://e.invalid/a, sha256: " + h + ", strip: 2}\n",
	} {
		if _, err := parseLayer([]byte(spec)); err == nil {
			t.Errorf("%s was accepted", what)
		}
	}
}

// serve starts a TLS server for the given paths and points httpClient at it.
func serve(t *testing.T, bodies map[string][]byte) *httptest.Server {
	t.Helper()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if b, ok := bodies[r.URL.Path]; ok {
			w.Write(b)
			return
		}
		http.NotFound(w, r)
	}))
	old := httpClient
	httpClient = srv.Client()
	t.Cleanup(func() { httpClient = old; srv.Close() })
	return srv
}

func sum(b []byte) string { s := sha256.Sum256(b); return hex.EncodeToString(s[:]) }

// TestRunLayerWithSeveralSources builds one layer from a zip (into bin) and two rust components, twice, and checks that
// the digest is the same and that the check passes on the unpacked tree.
func TestRunLayerWithSeveralSources(t *testing.T) {
	zipData := zipOf(t, map[string]string{"top/": "", "top/tool*": "#!/bin/sh\necho tool\n"})
	rustc := rustPart(t, "rustc-1", "rustc", "file:bin/rustc\n", map[string]string{"bin/rustc*": "#!/bin/sh\necho rustc 1\n"})
	std := rustPart(t, "rust-std-1", "rust-std", "dir:lib/rustlib/x\n", map[string]string{"lib/rustlib/x/lib/core": "c"})
	srv := serve(t, map[string][]byte{"/a.zip": zipData, "/rustc.tgz": rustc, "/std.tgz": std})

	scratch := t.TempDir()
	specFile := filepath.Join(scratch, "layer.yaml")
	spec := "name: multi\nversion: 1.0\nmountPath: /opt/multi\npath: [bin]\ncheck: tool && rustc\nsources:\n" +
		"  - {url: " + srv.URL + "/a.zip, sha256: " + sum(zipData) + ", into: bin}\n" +
		"  - {url: " + srv.URL + "/rustc.tgz, sha256: " + sum(rustc) + ", kind: rust-installer}\n" +
		"  - {url: " + srv.URL + "/std.tgz, sha256: " + sum(std) + ", kind: rust-installer}\n"
	os.WriteFile(specFile, []byte(spec), 0o600)
	work := filepath.Join(scratch, "work")
	var first string
	for i := 0; i < 2; i++ {
		out := filepath.Join(scratch, "one.tar")
		if err := runLayer([]string{"-spec", specFile, "-work", work, "-dry-run", "-out", out}); err != nil {
			t.Fatal(err)
		}
		b, _ := os.ReadFile(out)
		if i == 0 {
			first = sum(b)
		} else if sum(b) != first {
			t.Fatal("the tar differs between two builds")
		}
	}
	if err := runLayerCheck([]string{"-spec", specFile, "-tar", filepath.Join(scratch, "one.tar"), "-work", work}); err != nil {
		t.Fatalf("check: %v", err)
	}
	// A wrong checksum in the second source stops the build.
	os.WriteFile(specFile, []byte(strings.Replace(spec, sum(rustc), strings.Repeat("0", 64), 1)), 0o600)
	if err := runLayer([]string{"-spec", specFile, "-work", work, "-dry-run", "-out", filepath.Join(scratch, "bad.tar")}); err == nil {
		t.Fatal("a wrong checksum passed")
	}
	if left, _ := os.ReadDir(work); len(left) != 0 {
		t.Fatalf("scratch left behind: %v", left)
	}
}

// Two sources that write the same file, and a source whose `into` is a symlink that an earlier source made.
func TestRunLayerRefusesOverwriteAndIntoSymlink(t *testing.T) {
	outside := t.TempDir()
	one := zipOf(t, map[string]string{"top/tool*": "one"})
	two := zipOf(t, map[string]string{"top/tool*": "two"})
	link := tgzOf(t, map[string]string{"top/bin": "->" + outside})
	srv := serve(t, map[string][]byte{"/one.zip": one, "/two.zip": two, "/link.tgz": link})
	run := func(sources string) error {
		scratch := t.TempDir()
		specFile := filepath.Join(scratch, "layer.yaml")
		os.WriteFile(specFile, []byte("name: multi\nversion: 1.0\nmountPath: /opt/multi\npath: [bin]\ncheck: true\nsources:\n"+sources), 0o600)
		return runLayer([]string{"-spec", specFile, "-work", filepath.Join(scratch, "work"), "-dry-run", "-out", filepath.Join(scratch, "o.tar")})
	}
	entry := func(p string, b []byte, extra string) string {
		return "  - {url: " + srv.URL + p + ", sha256: " + sum(b) + extra + "}\n"
	}
	if err := run(entry("/one.zip", one, ", into: bin") + entry("/two.zip", two, ", into: bin")); err == nil || !strings.Contains(err.Error(), "twice") {
		t.Fatalf("a second write of bin/tool passed: %v", err)
	}
	if err := run(entry("/one.zip", one, ", into: bin") + entry("/two.zip", two, ", into: other")); err != nil {
		t.Fatalf("two different files were refused: %v", err)
	}
	if err := run(entry("/link.tgz", link, "") + entry("/one.zip", one, ", into: bin")); err == nil {
		t.Fatal("into through a symlink of an earlier source passed")
	}
	if _, err := os.Stat(filepath.Join(outside, "tool")); err == nil {
		t.Fatal("a file was written outside the tree")
	}
}
