package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestParseLayerFiles(t *testing.T) {
	head := "name: demo\nversion: 1\nmountPath: /opt/demo\npath: [bin]\ncheck: true\nsource: {url: https://e.invalid/a.zip, sha256: " + strings.Repeat("a", 64) + "}\n"
	good := head + "files:\n  - {path: licenses/x, content: \"\\nabc\"}\n  - {path: link, symlink: /opt/other}\n"
	l, err := parseLayer([]byte(good))
	if err != nil || len(l.Files) != 2 {
		t.Fatalf("good files refused: %v", err)
	}
	for what, spec := range map[string]string{
		"both":       head + "files:\n  - {path: a, content: x, symlink: y}\n",
		"neither":    head + "files:\n  - {path: a}\n",
		"absolute":   head + "files:\n  - {path: /a, content: x}\n",
		"escape":     head + "files:\n  - {path: ../a, content: x}\n",
		"unclean":    head + "files:\n  - {path: a/../b, content: x}\n",
		"empty path": head + "files:\n  - {content: x}\n",
		"twice":      head + "files:\n  - {path: a, content: x}\n  - {path: a, content: y}\n",
		"unknownkey": head + "files:\n  - {path: a, content: x, mode: 755}\n",
	} {
		if _, err := parseLayer([]byte(spec)); err == nil {
			t.Errorf("%s was accepted", what)
		}
	}
}

// A layer with files builds the same tar twice, keeps the content byte for byte, writes the symlink as it is, and
// refuses a file that an archive already wrote.
func TestRunLayerWritesFiles(t *testing.T) {
	zipData := zipOf(t, map[string]string{"top/": "", "top/tool*": "#!/bin/sh\necho tool\n"})
	srv := serve(t, map[string][]byte{"/a.zip": zipData})
	scratch := t.TempDir()
	specFile := filepath.Join(scratch, "layer.yaml")
	base := "name: withfiles\nversion: 1.0\nmountPath: /opt/wf\npath: [bin]\ncheck: 'tool && test -L ${LAYER}/system-images && test \"$(cat ${LAYER}/licenses/lic)\" = \"$(printf \"\\nhash\")\"'\n" +
		"source: {url: " + srv.URL + "/a.zip, sha256: " + sum(zipData) + ", into: bin}\n"
	files := "files:\n  - {path: licenses/lic, content: \"\\nhash\"}\n  - {path: system-images, symlink: /opt/android-system-images}\n"
	os.WriteFile(specFile, []byte(base+files), 0o600)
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
	// A file that an archive wrote is refused, and so is a folder in the way.
	for what, f := range map[string]string{
		"overwrite": "files:\n  - {path: bin/tool, content: x}\n",
		"folder":    "files:\n  - {path: bin, symlink: /x}\n",
	} {
		os.WriteFile(specFile, []byte(base+f), 0o600)
		if err := runLayer([]string{"-spec", specFile, "-work", work, "-dry-run", "-out", filepath.Join(scratch, "bad.tar")}); err == nil {
			t.Errorf("%s: a file over an archive entry passed", what)
		}
	}
	if left, _ := os.ReadDir(work); len(left) != 0 {
		t.Fatalf("scratch left behind: %v", left)
	}
}
