package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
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

	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/registry"
	"github.com/google/go-containerregistry/pkg/v1/remote"
)

const goodSpec = `name: demo-1
version: 1.2.3+4
mountPath: /opt/demo
path: [bin]
env:
  DEMO_HOME: ${LAYER}
default:
  DEMO: ${LAYER}
requires: [glibc]
check: ${LAYER}/bin/hello
source:
  url: https://example.invalid/demo.tar.gz
  sha256: ` + "0000000000000000000000000000000000000000000000000000000000000000\n"

func TestParseLayerAcceptsTheContract(t *testing.T) {
	l, err := parseLayer([]byte(goodSpec))
	if err != nil {
		t.Fatal(err)
	}
	if l.tag() != "1.2.3-4" || l.repo() != "layer-demo-1" || l.MountPath != "/opt/demo" {
		t.Fatalf("unexpected layer %+v", l)
	}
	if expand(l.Env["DEMO_HOME"], "/x") != "/x" {
		t.Fatal("${LAYER} is not expanded")
	}
}

func TestParseLayerRefusesBadEntries(t *testing.T) {
	cases := map[string]string{
		"name: demo-1":                      "name: Demo",
		"version: 1.2.3+4":                  "version: ''",
		"mountPath: /opt/demo":              "mountPath: opt/demo",
		"path: [bin]":                       "path: [/bin]",
		"env:\n  DEMO_HOME: ${LAYER}":       "env:\n  9BAD: x",
		"check: ${LAYER}/bin/hello":         "check: ''",
		"url: https://example.invalid/":     "url: http://example.invalid/",
		"requires: [glibc]":                 "unknown: 1",
		"default:\n  DEMO: ${LAYER}":        "default:\n  DEMO_HOME: x",
		"sha256: 0000000000000000000000":    "sha256: XYZ",
		"mountPath: /opt/demo\npath: [bin]": "mountPath: /opt/../demo\npath: [bin]",
	}
	for from, to := range cases {
		if !strings.Contains(goodSpec, from) && from != "sha256: 0000000000000000000000" {
			t.Fatalf("test case does not match the spec: %q", from)
		}
		var spec string
		if strings.HasPrefix(from, "sha256:") {
			spec = strings.Replace(goodSpec, "sha256: 0000", to+" #", 1)
		} else {
			spec = strings.Replace(goodSpec, from, to, 1)
		}
		if _, err := parseLayer([]byte(spec)); err == nil {
			t.Errorf("%q was accepted", to)
		}
	}
	long := strings.Replace(goodSpec, "name: demo-1", "name: "+strings.Repeat("a", 56), 1)
	if _, err := parseLayer([]byte(long)); err == nil {
		t.Error("a 56 character name was accepted")
	}
}

func TestEpoch(t *testing.T) {
	d, err := epoch("")
	if err != nil || d.Unix() != defaultEpoch {
		t.Fatalf("default epoch: %v %v", d, err)
	}
	if d, err = epoch("86400"); err != nil || d.Unix() != 86400 {
		t.Fatalf("epoch: %v %v", d, err)
	}
	if _, err = epoch("yesterday"); err == nil {
		t.Fatal("a bad epoch was accepted")
	}
}

// tgz builds a gzip tar with the given entries under one top folder.
func tgz(t *testing.T, entries []tar.Header, bodies map[string]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for _, h := range entries {
		h := h
		body := bodies[h.Name]
		h.Size = int64(len(body))
		if h.Typeflag != tar.TypeReg {
			h.Size = 0
		}
		if err := tw.WriteHeader(&h); err != nil {
			t.Fatal(err)
		}
		if h.Typeflag == tar.TypeReg {
			io.WriteString(tw, body)
		}
	}
	tw.Close()
	gz.Close()
	return buf.Bytes()
}

func demoArchive(t *testing.T, extra string) []byte {
	return tgz(t, []tar.Header{
		{Typeflag: tar.TypeDir, Name: "top/", Mode: 0o755},
		{Typeflag: tar.TypeDir, Name: "top/bin/", Mode: 0o755},
		{Typeflag: tar.TypeReg, Name: "top/bin/hello", Mode: 0o4755, ModTime: time.Unix(1700000000, 0)},
		{Typeflag: tar.TypeReg, Name: "top/secret", Mode: 0o600, ModTime: time.Unix(1700000001, 0)},
		{Typeflag: tar.TypeSymlink, Name: "top/link", Linkname: "bin/hello"},
		{Typeflag: tar.TypeDir, Name: "top/emptydir/", Mode: 0o755},
	}, map[string]string{"top/bin/hello": "#!/bin/sh\necho hello " + extra + "\n", "top/secret": "s"})
}

func TestUnpackStripsTheTopFolderAndKeepsSymlinks(t *testing.T) {
	dst := t.TempDir()
	src := filepath.Join(t.TempDir(), "a.tgz")
	os.WriteFile(src, demoArchive(t, ""), 0o600)
	if err := unpackSource(src, dst); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(filepath.Join(dst, "bin/hello")); !strings.Contains(string(b), "echo hello") {
		t.Fatalf("file not unpacked: %q", b)
	}
	if l, err := os.Readlink(filepath.Join(dst, "link")); err != nil || l != "bin/hello" {
		t.Fatalf("symlink: %q %v", l, err)
	}
	if fi, err := os.Stat(filepath.Join(dst, "emptydir")); err != nil || !fi.IsDir() {
		t.Fatalf("empty folder missing: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dst, "top")); err == nil {
		t.Fatal("the top folder was not stripped")
	}
}

func TestUnpackRefusesEscapes(t *testing.T) {
	cases := map[string][]tar.Header{
		"dotdot":   {{Typeflag: tar.TypeReg, Name: "top/../../evil", Mode: 0o644}},
		"hardlink": {{Typeflag: tar.TypeLink, Name: "top/h", Linkname: "top/x"}},
		"fifo":     {{Typeflag: tar.TypeFifo, Name: "top/f"}},
		"through a symlink": {
			{Typeflag: tar.TypeSymlink, Name: "top/s", Linkname: "../../outside"},
			{Typeflag: tar.TypeReg, Name: "top/s/evil", Mode: 0o644},
		},
	}
	for label, entries := range cases {
		outer := t.TempDir()
		dst := filepath.Join(outer, "dst")
		os.Mkdir(dst, 0o755)
		src := filepath.Join(t.TempDir(), "a.tgz")
		os.WriteFile(src, tgz(t, entries, nil), 0o600)
		err := unpackSource(src, dst)
		if label == "dotdot" {
			// A path with .. is cleaned to stay inside: it must not appear outside dst.
			if _, serr := os.Stat(filepath.Join(outer, "evil")); serr == nil {
				t.Errorf("%s: a file escaped", label)
			}
			continue
		}
		if err == nil {
			t.Errorf("%s: no error", label)
		}
		if _, serr := os.Stat(filepath.Join(outer, "outside", "evil")); serr == nil {
			t.Errorf("%s: a file escaped", label)
		}
	}
}

func TestDownloadChecksFilesAndStatus(t *testing.T) {
	body := []byte("payload")
	sum := sha256.Sum256(body)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/missing" {
			http.NotFound(w, r)
			return
		}
		w.Write(body)
	}))
	defer srv.Close()
	dst := filepath.Join(t.TempDir(), "f")
	if err := download(srv.Client(), srv.URL+"/ok", dst, hex.EncodeToString(sum[:])); err != nil {
		t.Fatal(err)
	}
	if err := download(srv.Client(), srv.URL+"/ok", dst, strings.Repeat("0", 64)); err == nil || !strings.Contains(err.Error(), "checksum mismatch") {
		t.Fatalf("want a checksum error, got %v", err)
	}
	if _, err := os.Stat(dst); err == nil {
		t.Fatal("a file with a wrong checksum was kept")
	}
	if err := download(srv.Client(), srv.URL+"/missing", dst, hex.EncodeToString(sum[:])); err == nil {
		t.Fatal("a 404 was accepted")
	}
}

func buildTar(t *testing.T, archive []byte, mtime time.Time) (string, []string) {
	t.Helper()
	dir := t.TempDir()
	src := filepath.Join(dir, "a.tgz")
	os.WriteFile(src, archive, 0o600)
	tree := filepath.Join(dir, "tree")
	os.Mkdir(tree, 0o755)
	if err := unpackSource(src, tree); err != nil {
		t.Fatal(err)
	}
	files, err := collect(tree)
	if err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(dir, "layer.tar")
	if err := writeTarFile(out, tree, files, mtime); err != nil {
		t.Fatal(err)
	}
	return out, files
}

func TestTarRules(t *testing.T) {
	mtime := time.Unix(defaultEpoch, 0).UTC()
	out, files := buildTar(t, demoArchive(t, ""), mtime)
	f, _ := os.Open(out)
	defer f.Close()
	tr := tar.NewReader(f)
	var names []string
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		names = append(names, h.Name)
		if h.Uid != 1000 || h.Gid != 1000 || !h.ModTime.Equal(mtime) {
			t.Errorf("%s: owner or mtime wrong: %d:%d %v", h.Name, h.Uid, h.Gid, h.ModTime)
		}
		if h.Mode&0o7000 != 0 {
			t.Errorf("%s: special bits kept: %o", h.Name, h.Mode)
		}
		if h.Typeflag == tar.TypeReg && h.Mode&0o444 != 0o444 {
			t.Errorf("%s: read bits missing: %o", h.Name, h.Mode)
		}
	}
	want := []string{"bin/", "bin/hello", "emptydir/", "link", "secret"}
	if strings.Join(names, " ") != strings.Join(want, " ") {
		t.Fatalf("entries %v, want %v (files %v)", names, want, files)
	}
}

func TestSameInputSameDigestAndOneLayer(t *testing.T) {
	mtime := time.Unix(defaultEpoch, 0).UTC()
	spec := []byte(goodSpec)
	l, _ := parseLayer(spec)
	var digests []string
	for i := 0; i < 2; i++ {
		out, _ := buildTar(t, demoArchive(t, ""), mtime)
		img, err := buildLayerImage(out, spec, l, mtime)
		if err != nil {
			t.Fatal(err)
		}
		d, _ := img.Digest()
		digests = append(digests, d.String())
		layers, _ := img.Layers()
		if len(layers) != 1 {
			t.Fatalf("%d layers", len(layers))
		}
		m, _ := img.Manifest()
		if m.Annotations[annotationSpec] != goodSpec {
			t.Fatal("the layer.yaml annotation is missing or changed")
		}
		cfg, _ := img.ConfigFile()
		if len(cfg.RootFS.DiffIDs) != 1 || cfg.Config.Entrypoint != nil || cfg.Config.Cmd != nil {
			t.Fatalf("not a data-only image: %+v", cfg)
		}
	}
	if digests[0] != digests[1] {
		t.Fatalf("not reproducible: %v", digests)
	}
	out, _ := buildTar(t, demoArchive(t, "changed"), mtime)
	img, _ := buildLayerImage(out, spec, l, mtime)
	if d, _ := img.Digest(); d.String() == digests[0] {
		t.Fatal("a content change gave the same digest")
	}
}

func TestPublishRefusesToOverwriteATag(t *testing.T) {
	reg := httptest.NewServer(registry.New())
	defer reg.Close()
	host := strings.TrimPrefix(reg.URL, "http://")
	mtime := time.Unix(defaultEpoch, 0).UTC()
	spec := []byte(goodSpec)
	l, _ := parseLayer(spec)
	ref, _ := name.ParseReference(host+"/layer-demo-1:1.2.3-4", name.Insecure)

	out, _ := buildTar(t, demoArchive(t, ""), mtime)
	img, _ := buildLayerImage(out, spec, l, mtime)
	digest, _ := img.Digest()
	push, err := checkNotPublished(ref, digest)
	if err != nil || !push {
		t.Fatalf("a new tag must be pushed: %v %v", push, err)
	}
	if err := remote.Write(ref, img); err != nil {
		t.Fatal(err)
	}
	if push, err = checkNotPublished(ref, digest); err != nil || push {
		t.Fatalf("the same digest is a rerun: %v %v", push, err)
	}
	out2, _ := buildTar(t, demoArchive(t, "changed"), mtime)
	img2, _ := buildLayerImage(out2, spec, l, mtime)
	d2, _ := img2.Digest()
	if _, err = checkNotPublished(ref, d2); err == nil || !strings.Contains(err.Error(), "never overwritten") {
		t.Fatalf("want a refusal, got %v", err)
	}
}

// The whole command against a local TLS source server and an in-memory registry.
func TestRunLayerEndToEnd(t *testing.T) {
	archive := demoArchive(t, "")
	sum := sha256.Sum256(archive)
	src := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write(archive) }))
	defer src.Close()
	old := httpClient
	httpClient = src.Client()
	defer func() { httpClient = old }()
	reg := httptest.NewServer(registry.New())
	defer reg.Close()
	host := strings.TrimPrefix(reg.URL, "http://")

	scratch := t.TempDir()
	specFile := filepath.Join(scratch, "layer.yaml")
	spec := strings.Replace(goodSpec, "https://example.invalid/demo.tar.gz", src.URL+"/demo.tar.gz", 1)
	spec = strings.Replace(spec, strings.Repeat("0", 64), hex.EncodeToString(sum[:]), 1)
	os.WriteFile(specFile, []byte(spec), 0o600)
	work := filepath.Join(scratch, "work")

	tarOut := filepath.Join(scratch, "out.tar")
	if err := runLayer([]string{"-spec", specFile, "-work", work, "-dry-run", "-out", tarOut}); err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Stat(tarOut); err != nil || fi.Size() == 0 {
		t.Fatalf("dry run wrote no tar: %v", err)
	}
	if err := runLayerCheck([]string{"-spec", specFile, "-tar", tarOut, "-work", work}); err != nil {
		t.Fatalf("check: %v", err)
	}
	push := []string{"-spec", specFile, "-work", work, "-registry", host, "-insecure"}
	if err := runLayer(push); err != nil {
		t.Fatal(err)
	}
	ref, _ := name.ParseReference(host+"/layer-demo-1:1.2.3-4", name.Insecure)
	if _, err := remote.Head(ref); err != nil {
		t.Fatalf("the image was not pushed: %v", err)
	}
	if err := runLayer(push); err != nil { // a rerun of the same content is fine
		t.Fatalf("rerun: %v", err)
	}
	// A dry run with -verify-remote: the same content passes, other content for the same tag fails, nothing is pushed.
	verify := []string{"-spec", specFile, "-work", work, "-registry", host, "-insecure", "-dry-run", "-out", tarOut, "-verify-remote"}
	if err := runLayer(verify); err != nil {
		t.Fatalf("dry run of the published content: %v", err)
	}
	archive = demoArchive(t, "changed") // same tag, other content: refused
	sum = sha256.Sum256(archive)
	spec2 := strings.Replace(spec, hex.EncodeToString(func() []byte { s := sha256.Sum256(demoArchive(t, "")); return s[:] }()), hex.EncodeToString(sum[:]), 1)
	os.WriteFile(specFile, []byte(spec2), 0o600)
	if err := runLayer(push); err == nil || !strings.Contains(err.Error(), "never overwritten") {
		t.Fatalf("want a refusal, got %v", err)
	}
	if err := runLayer(verify); err == nil || !strings.Contains(err.Error(), "never overwritten") {
		t.Fatalf("the dry run must fail like the publish, got %v", err)
	}
	// A new version of the same layer is fine.
	spec3 := strings.Replace(spec2, "version: 1.2.3+4", "version: 1.2.3+5", 1)
	os.WriteFile(specFile, []byte(spec3), 0o600)
	if err := runLayer(verify); err != nil {
		t.Fatalf("a new version must pass the dry run: %v", err)
	}
	if left, _ := os.ReadDir(work); len(left) != 0 {
		t.Fatalf("scratch left behind: %v", left)
	}
}

func TestLayerCheckFailsWhenTheCommandFails(t *testing.T) {
	out, _ := buildTar(t, demoArchive(t, ""), time.Unix(defaultEpoch, 0).UTC())
	specFile := filepath.Join(t.TempDir(), "layer.yaml")
	os.WriteFile(specFile, []byte(strings.Replace(goodSpec, "check: ${LAYER}/bin/hello", "check: ${LAYER}/bin/missing", 1)), 0o600)
	if err := runLayerCheck([]string{"-spec", specFile, "-tar", out, "-work", t.TempDir()}); err == nil {
		t.Fatal("a failing check passed")
	}
}

func TestCheckEnvPutsLayerPathFirst(t *testing.T) {
	l, _ := parseLayer([]byte(goodSpec))
	env := checkEnv(l, "/d", []string{"PATH=/usr/bin", "X=1"})
	m := map[string]string{}
	for _, kv := range env {
		k, v, _ := strings.Cut(kv, "=")
		m[k] = v
	}
	if m["PATH"] != "/d/bin:/usr/bin" || m["DEMO_HOME"] != "/d" || m["DEMO"] != "/d" {
		t.Fatalf("env %v", m)
	}
}
