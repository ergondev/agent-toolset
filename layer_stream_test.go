package main

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

// captureStdout runs f and returns what it printed.
func captureStdout(t *testing.T, f func() error) (string, error) {
	t.Helper()
	old := os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stdout = w
	done := make(chan string)
	go func() { b, _ := io.ReadAll(r); done <- string(b) }()
	ferr := f()
	w.Close()
	os.Stdout = old
	return <-done, ferr
}

var digestRE = regexp.MustCompile(`(?m)^digest (sha256:[0-9a-f]{64})$`)

// The tar that streams from the tree is byte for byte the tar that writeTarFile writes, so the digests are the same.
func TestTreeOpenerGivesTheSameBytesAsTheTarFile(t *testing.T) {
	tree := t.TempDir()
	os.MkdirAll(filepath.Join(tree, "bin"), 0o755)
	os.WriteFile(filepath.Join(tree, "bin/tool"), []byte("#!/bin/sh\necho hi\n"), 0o755)
	os.WriteFile(filepath.Join(tree, "a.txt"), bytes.Repeat([]byte("x"), 100000), 0o600)
	os.Symlink("/opt/elsewhere", filepath.Join(tree, "link"))
	os.MkdirAll(filepath.Join(tree, "empty"), 0o755)
	files, err := collect(tree)
	if err != nil {
		t.Fatal(err)
	}
	mtime := time.Unix(defaultEpoch, 0).UTC()
	file := filepath.Join(t.TempDir(), "l.tar")
	if err := writeTarFile(file, tree, files, mtime); err != nil {
		t.Fatal(err)
	}
	want, _ := os.ReadFile(file)
	for i := 0; i < 2; i++ { // the opener works more than once, as a push needs
		rc, err := treeOpener(tree, files, mtime)()
		if err != nil {
			t.Fatal(err)
		}
		got, err := io.ReadAll(rc)
		rc.Close()
		if err != nil || !bytes.Equal(got, want) {
			t.Fatalf("pass %d: streamed tar differs from the file (%v)", i, err)
		}
	}
	spec := []byte(goodSpec)
	l, err := parseLayer(spec)
	if err != nil {
		t.Fatal(err)
	}
	a, err := buildLayerImage(file, spec, l, mtime)
	if err != nil {
		t.Fatal(err)
	}
	b, err := buildLayerImageFrom(treeOpener(tree, files, mtime), spec, l, mtime)
	if err != nil {
		t.Fatal(err)
	}
	da, _ := a.Digest()
	db, _ := b.Digest()
	if da != db {
		t.Fatalf("image digests differ: %s and %s", da, db)
	}
	// An error while the tar is written reaches the caller (a vanished file here).
	os.Remove(filepath.Join(tree, "a.txt"))
	if _, err := buildLayerImageFrom(treeOpener(tree, files, mtime), spec, l, mtime); err == nil {
		t.Fatal("a missing file did not stop the streamed build")
	}
}

// A dry run without -out writes no tar, prints the same digest as a dry run with -out, and with -check it runs the
// check on the staged tree, after the archives are deleted. The scratch folder is empty at the end.
func TestDryRunStreamsAndChecksTheStagedTree(t *testing.T) {
	zipData := zipOf(t, map[string]string{"top/": "", "top/tool*": "#!/bin/sh\necho tool\n", "top/data": strings.Repeat("d", 5000)})
	srv := serve(t, map[string][]byte{"/a.zip": zipData})
	scratch := t.TempDir()
	specFile := filepath.Join(scratch, "layer.yaml")
	write := func(check string) {
		spec := "name: stream\nversion: 1.0\nmountPath: /opt/stream\npath: [bin]\ncheck: " + check + "\n" +
			"source: {url: " + srv.URL + "/a.zip, sha256: " + sum(zipData) + ", into: bin}\n" +
			"files:\n  - {path: lic, content: \"\\nx\"}\n"
		os.WriteFile(specFile, []byte(spec), 0o600)
	}
	// No download and no tar file may be next to the tree while the check runs.
	write("tool && test -z \"$(ls ${LAYER}/../source-* ${LAYER}/../layer.tar 2>/dev/null)\" && test -f ${LAYER}/lic")
	work := filepath.Join(scratch, "work")
	var streamed [2]string
	for i := range streamed {
		out, err := captureStdout(t, func() error {
			return runLayer([]string{"-spec", specFile, "-work", work, "-dry-run", "-check"})
		})
		if err != nil {
			t.Fatalf("streamed dry run: %v\n%s", err, out)
		}
		m := digestRE.FindStringSubmatch(out)
		if m == nil || !strings.Contains(out, "check ok for layer stream") || strings.Contains(out, "\ntar ") {
			t.Fatalf("unexpected output:\n%s", out)
		}
		streamed[i] = m[1]
	}
	if streamed[0] != streamed[1] {
		t.Fatal("two streamed dry runs differ")
	}
	if left, _ := os.ReadDir(work); len(left) != 0 {
		t.Fatalf("scratch left behind: %v", left)
	}
	// The digest equals the one of the dry run that writes a tar file.
	tarOut := filepath.Join(scratch, "o.tar")
	out, err := captureStdout(t, func() error {
		return runLayer([]string{"-spec", specFile, "-work", work, "-dry-run", "-out", tarOut})
	})
	if err != nil {
		t.Fatal(err)
	}
	if m := digestRE.FindStringSubmatch(out); m == nil || m[1] != streamed[0] {
		t.Fatalf("digest with -out differs from the streamed one %s:\n%s", streamed[0], out)
	}
	b, _ := os.ReadFile(tarOut)
	if len(b) == 0 {
		t.Fatal("no tar written with -out")
	}
	// A failing check fails the run.
	write("false")
	if err := runLayer([]string{"-spec", specFile, "-work", work, "-dry-run", "-check"}); err == nil {
		t.Fatal("a failing check passed")
	}
	// -check needs the streamed dry run.
	for _, args := range [][]string{{"-check"}, {"-dry-run", "-check", "-out", tarOut}} {
		if err := runLayer(append([]string{"-spec", specFile, "-work", work}, args...)); err == nil {
			t.Fatalf("%v was accepted", args)
		}
	}
	if left, _ := os.ReadDir(work); len(left) != 0 {
		t.Fatalf("scratch left behind: %v", left)
	}
}
