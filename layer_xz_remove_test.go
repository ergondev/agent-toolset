package main

import (
	"bytes"
	"compress/gzip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ulikunitz/xz"
)

// txzOf builds a tar.xz from the same entries as tgzOf (a Blender-style release archive).
func txzOf(t *testing.T, files map[string]string) []byte {
	t.Helper()
	plain := untgz(t, tgzOf(t, files))
	var buf bytes.Buffer
	w, err := xz.NewWriter(&buf)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write(plain); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func untgz(t *testing.T, gz []byte) []byte {
	t.Helper()
	dir := t.TempDir()
	p := filepath.Join(dir, "a.tgz")
	os.WriteFile(p, gz, 0o600)
	f, err := os.Open(p)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	zr, err := gzip.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if _, err := out.ReadFrom(zr); err != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}

func TestUnpackSourceReadsXz(t *testing.T) {
	dst := t.TempDir()
	data := txzOf(t, map[string]string{"top/blender*": "x", "top/5.2/python/bin/python3.13*": "y", "top/lib/link": "->../blender"})
	if err := unpackSource(writeTemp(t, "a.tar.xz", data), dst); err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Stat(filepath.Join(dst, "blender")); err != nil || fi.Mode().Perm()&0o100 == 0 {
		t.Fatalf("xz file or mode missing: %v", err)
	}
	if target, err := os.Readlink(filepath.Join(dst, "lib/link")); err != nil || target != "../blender" {
		t.Fatalf("xz symlink missing: %v %q", err, target)
	}
	// A cut-off stream is an error, not a short tree.
	if err := unpackSource(writeTemp(t, "b.tar.xz", data[:len(data)/2]), t.TempDir()); err == nil {
		t.Fatal("a truncated xz archive passed")
	}
}

func TestParseLayerRemoveAndScan(t *testing.T) {
	head := "name: demo\nversion: 1\nmountPath: /opt/demo\npath: [bin]\ncheck: true\nscan: true\n"
	h := strings.Repeat("a", 64)
	l, err := parseLayer([]byte(head + "sources:\n  - {url: https://e.invalid/a.tar.xz, sha256: " + h + "}\n  - {url: https://e.invalid/b.whl, sha256: " + h + ", noTopFolder: true, into: lib, remove: [lib/old, lib/old.dist-info]}\n"))
	if err != nil || !l.Scan || len(l.Sources[1].Remove) != 2 {
		t.Fatalf("good remove or scan refused: %v", err)
	}
	for what, remove := range map[string]string{
		"absolute": "[/lib/old]", "escape": "[../old]", "dot": "[.]", "empty": "['']", "unclean": "[lib//old]", "parent": "[lib/../../old]",
	} {
		spec := head + "sources:\n  - {url: https://e.invalid/b.whl, sha256: " + h + ", remove: " + remove + "}\n"
		if _, err := parseLayer([]byte(spec)); err == nil {
			t.Errorf("remove %s was accepted", what)
		}
	}
	bad := head + "sources:\n  - {url: https://e.invalid/b.tgz, sha256: " + h + ", kind: rust-installer, remove: [x]}\n"
	if _, err := parseLayer([]byte(bad)); err == nil {
		t.Error("remove with rust-installer was accepted")
	}
}

// A wheel replaces a package of an earlier archive: the old files go first, the new ones take their place, and the same
// input gives the same tar. A remove of a path that is not there fails the build.
func TestRunLayerRemovesBeforeItUnpacks(t *testing.T) {
	base := txzOf(t, map[string]string{
		"top/blender*":                             "x",
		"top/py/site/certifi/__init__.py":          "old",
		"top/py/site/certifi/cacert.pem":           "old pem",
		"top/py/site/certifi-1.dist-info/METADATA": "Version: 1",
		"top/py/site/keep/__init__.py":             "keep",
	})
	wheel := zipOf(t, map[string]string{"certifi/__init__.py": "new", "certifi-2.dist-info/METADATA": "Version: 2"})
	srv := serve(t, map[string][]byte{"/base.tar.xz": base, "/certifi.whl": wheel})
	run := func(remove string) (string, error) {
		scratch := t.TempDir()
		specFile := filepath.Join(scratch, "layer.yaml")
		spec := "name: demo\nversion: 1\nmountPath: /opt/demo\npath: ['.']\ncheck: test -f py/site/certifi/__init__.py\nsources:\n" +
			"  - {url: " + srv.URL + "/base.tar.xz, sha256: " + sum(base) + "}\n" +
			"  - {url: " + srv.URL + "/certifi.whl, sha256: " + sum(wheel) + ", noTopFolder: true, into: py/site, remove: " + remove + "}\n"
		os.WriteFile(specFile, []byte(spec), 0o600)
		out := filepath.Join(scratch, "o.tar")
		work := filepath.Join(scratch, "work")
		if err := runLayer([]string{"-spec", specFile, "-work", work, "-dry-run", "-out", out}); err != nil {
			return "", err
		}
		b, _ := os.ReadFile(out)
		dir := filepath.Join(scratch, "tree")
		os.Mkdir(dir, 0o755)
		f, _ := os.Open(out)
		defer f.Close()
		if err := unpackTar(f, dir, 0); err != nil {
			t.Fatal(err)
		}
		got, _ := os.ReadFile(filepath.Join(dir, "py/site/certifi/__init__.py"))
		if string(got) != "new" {
			t.Fatalf("certifi was not replaced: %q", got)
		}
		if _, err := os.Stat(filepath.Join(dir, "py/site/certifi/cacert.pem")); err == nil {
			t.Fatal("a file of the old package is left")
		}
		if _, err := os.Stat(filepath.Join(dir, "py/site/certifi-1.dist-info")); err == nil {
			t.Fatal("the old dist-info is left")
		}
		if _, err := os.Stat(filepath.Join(dir, "py/site/certifi-2.dist-info/METADATA")); err != nil {
			t.Fatal("the new dist-info is missing")
		}
		if got, _ := os.ReadFile(filepath.Join(dir, "py/site/keep/__init__.py")); string(got) != "keep" {
			t.Fatal("an unrelated package changed")
		}
		return sum(b), nil
	}
	list := "[py/site/certifi, py/site/certifi-1.dist-info]"
	first, err := run(list)
	if err != nil {
		t.Fatal(err)
	}
	if second, err := run(list); err != nil || second != first {
		t.Fatalf("the tar differs between two builds: %v", err)
	}
	// Without the remove, the wheel writes a file twice.
	if _, err := run("[]"); err == nil || !strings.Contains(err.Error(), "twice") {
		t.Fatalf("an overwrite without remove passed: %v", err)
	}
	// A path that is not in the tree fails: the upstream tree changed.
	if _, err := run("[py/site/certifi, py/site/certifi-1.dist-info, py/site/gone]"); err == nil || !strings.Contains(err.Error(), "gone") {
		t.Fatalf("a missing remove path passed: %v", err)
	}
	// A remove cannot leave the tree through a symlink.
	if _, err := run("[py/site/certifi/../../../x]"); err == nil {
		t.Fatal("a remove with .. passed")
	}
}

func TestRemoveRefusesASymlinkedParent(t *testing.T) {
	outside := t.TempDir()
	os.WriteFile(filepath.Join(outside, "victim"), []byte("keep"), 0o600)
	tree := t.TempDir()
	if err := os.Symlink(outside, filepath.Join(tree, "link")); err != nil {
		t.Fatal(err)
	}
	os.MkdirAll(filepath.Join(tree, "real/sub"), 0o755)
	os.WriteFile(filepath.Join(tree, "real/sub/f"), []byte("x"), 0o600)
	root := mustRoot(t, tree)
	if err := removeFromTree(root, "link/victim"); err == nil || !strings.Contains(err.Error(), "not a plain folder") {
		t.Fatalf("a symlinked parent was followed: %v", err)
	}
	if _, err := os.Stat(filepath.Join(outside, "victim")); err != nil {
		t.Fatal("a file outside the tree was removed")
	}
	// A symlink itself can be removed (it is the last part), a plain folder with its content too.
	if err := removeFromTree(root, "link"); err != nil {
		t.Fatalf("remove of a symlink failed: %v", err)
	}
	if _, err := os.Stat(filepath.Join(outside, "victim")); err != nil {
		t.Fatal("removing the symlink removed its target")
	}
	if err := removeFromTree(root, "real/sub"); err != nil {
		t.Fatal(err)
	}
	if err := removeFromTree(root, "real/sub"); err == nil {
		t.Fatal("a missing path passed")
	}
}

func TestLayerInfoPrintsTheParsedScanValue(t *testing.T) {
	h := strings.Repeat("a", 64)
	for scan, want := range map[string]bool{"true": true, "True": true, "yes": true, "false": false, "": false} {
		line := ""
		if scan != "" {
			line = "scan: " + scan + "\n"
		}
		spec := "name: demo\nversion: 1\nmountPath: /opt/demo\npath: [bin]\ncheck: true\n" + line + "source: {url: https://e.invalid/a, sha256: " + h + "}\n"
		l, err := parseLayer([]byte(spec))
		if err != nil {
			t.Fatalf("scan %q: %v", scan, err)
		}
		if l.Scan != want {
			t.Errorf("scan %q parsed as %v, want %v", scan, l.Scan, want)
		}
	}
	if _, err := parseLayer([]byte("name: demo\nversion: 1\nmountPath: /opt/demo\npath: [bin]\ncheck: true\nscan: maybe\nsource: {url: https://e.invalid/a, sha256: " + h + "}\n")); err == nil {
		t.Error("scan: maybe was accepted")
	}
	file := writeTemp(t, "layer.yaml", []byte("name: demo\nversion: 1\nmountPath: /opt/demo\npath: [bin]\ncheck: true\nscan: yes\nsource: {url: https://e.invalid/a, sha256: "+h+"}\n"))
	r, w, _ := os.Pipe()
	old := os.Stdout
	os.Stdout = w
	err := runLayerInfo([]string{"-spec", file})
	w.Close()
	os.Stdout = old
	var buf bytes.Buffer
	buf.ReadFrom(r)
	if err != nil || !strings.Contains(buf.String(), "scan=true\n") || !strings.Contains(buf.String(), "mountPath=/opt/demo\n") {
		t.Fatalf("layer-info: %v %q", err, buf.String())
	}
}
