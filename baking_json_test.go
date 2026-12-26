package main

import (
	"archive/tar"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/google/go-containerregistry/pkg/registry"
)

type rewriteTransport struct {
	target string
	rt     http.RoundTripper
}

func (r rewriteTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	clone := req.Clone(req.Context())
	clone.URL.Scheme = "http"
	clone.URL.Host = strings.TrimPrefix(r.target, "http://")
	rt := r.rt
	if rt == nil {
		rt = http.DefaultTransport
	}
	return rt.RoundTrip(clone)
}

func TestRunLayerJSONOutput(t *testing.T) {
	// Serve a local archive over HTTP (httpClient is replaced in tests).
	archive := tgz(t, []tar.Header{
		{Name: "demo-1.0/", Typeflag: tar.TypeDir, Mode: 0o755},
		{Name: "demo-1.0/bin/", Typeflag: tar.TypeDir, Mode: 0o755},
		{Name: "demo-1.0/bin/hello", Typeflag: tar.TypeReg, Mode: 0o755},
	}, map[string]string{
		"demo-1.0/bin/hello": "#!/bin/sh\necho hi\n",
	})
	sum := sha256.Sum256(archive)
	archiveSHA := hex.EncodeToString(sum[:])

	dlSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(archive)
	}))
	defer dlSrv.Close()

	origClient := httpClient
	httpClient = &http.Client{Transport: rewriteTransport{target: dlSrv.URL, rt: dlSrv.Client().Transport}}
	defer func() { httpClient = origClient }()

	regSrv := httptest.NewServer(registry.New())
	defer regSrv.Close()
	regHost := strings.TrimPrefix(regSrv.URL, "http://")

	dir := t.TempDir()
	specPath := filepath.Join(dir, "layer.yaml")
	spec := `name: demo-json
version: 1.0.0
mountPath: /opt/demo-json
path: [bin]
check: ${LAYER}/bin/hello
source:
  url: https://example.invalid/demo.tar.gz
  sha256: ` + archiveSHA + "\n"
	if err := os.WriteFile(specPath, []byte(spec), 0o600); err != nil {
		t.Fatal(err)
	}

	var stdout, stderr bytes.Buffer
	err := runLayerWithIO([]string{
		"-spec", specPath,
		"-work", filepath.Join(dir, "work"),
		"-registry", regHost,
		"-insecure",
		"-json",
	}, &stdout, &stderr)
	if err != nil {
		t.Fatalf("runLayerWithIO -json failed: %v\nstderr: %s", err, stderr.String())
	}

	var summary buildSummary
	if err := json.Unmarshal(stdout.Bytes(), &summary); err != nil {
		t.Fatalf("stdout is not valid JSON: %v\nstdout: %q", err, stdout.String())
	}
	if summary.SchemaVersion != 1 {
		t.Fatalf("schema_version = %d, want 1", summary.SchemaVersion)
	}
	if summary.Command != "layer" {
		t.Fatalf("command = %q, want layer", summary.Command)
	}
	wantTarget := regHost + "/layer-demo-json:1.0.0"
	if summary.TargetRef != wantTarget {
		t.Fatalf("target_ref = %q, want %q", summary.TargetRef, wantTarget)
	}
	if !strings.HasPrefix(summary.Digest, "sha256:") || len(summary.Digest) != 71 {
		t.Fatalf("unexpected digest %q", summary.Digest)
	}
	wantPinned := regHost + "/layer-demo-json@" + summary.Digest
	if summary.PinnedRef != wantPinned {
		t.Fatalf("pinned_ref = %q, want %q", summary.PinnedRef, wantPinned)
	}
	if summary.Platform != "linux/amd64" {
		t.Fatalf("platform = %q, want linux/amd64", summary.Platform)
	}
	if summary.LayerCount != 1 {
		t.Fatalf("layer_count = %d, want 1", summary.LayerCount)
	}
	if summary.TotalBytes <= 0 {
		t.Fatalf("total_bytes = %d, want > 0", summary.TotalBytes)
	}
	if !strings.Contains(stderr.String(), "pushed "+wantTarget+"@"+summary.Digest) {
		t.Fatalf("expected progress logs on stderr, got: %q", stderr.String())
	}
	if strings.Contains(stdout.String(), "download ") {
		t.Fatalf("progress logs leaked to stdout: %q", stdout.String())
	}

	// Second run (idempotent rerun) must emit identical JSON output.
	var stdout2, stderr2 bytes.Buffer
	err = runLayerWithIO([]string{
		"-spec", specPath,
		"-work", filepath.Join(dir, "work"),
		"-registry", regHost,
		"-insecure",
		"-json",
	}, &stdout2, &stderr2)
	if err != nil {
		t.Fatalf("second runLayerWithIO -json failed: %v", err)
	}
	if stdout2.String() != stdout.String() {
		t.Fatalf("JSON output not deterministic:\nfirst:  %s\nsecond: %s", stdout.String(), stdout2.String())
	}
}

func TestRunAppendJSONOutput(t *testing.T) {
	f := newFixture(t)

	var stdout, stderr bytes.Buffer
	err := runAppendWithIO([]string{
		"-spec", f.specPath,
		"-list", f.listPath,
		"-registry", f.host,
		"-insecure",
		"-json",
	}, &stdout, &stderr)
	if err != nil {
		t.Fatalf("runAppendWithIO -json failed: %v\nstderr: %s", err, stderr.String())
	}

	var summary buildSummary
	if err := json.Unmarshal(stdout.Bytes(), &summary); err != nil {
		t.Fatalf("stdout is not valid JSON: %v\nstdout: %q", err, stdout.String())
	}
	if summary.SchemaVersion != 1 {
		t.Fatalf("schema_version = %d, want 1", summary.SchemaVersion)
	}
	if summary.Command != "append" {
		t.Fatalf("command = %q, want append", summary.Command)
	}
	wantTarget := f.host + "/data-image:" + f.spec.Tag
	if summary.TargetRef != wantTarget {
		t.Fatalf("target_ref = %q, want %q", summary.TargetRef, wantTarget)
	}
	if !strings.HasPrefix(summary.Digest, "sha256:") || len(summary.Digest) != 71 {
		t.Fatalf("unexpected digest %q", summary.Digest)
	}
	wantPinned := f.host + "/data-image@" + summary.Digest
	if summary.PinnedRef != wantPinned {
		t.Fatalf("pinned_ref = %q, want %q", summary.PinnedRef, wantPinned)
	}
	if summary.Platform != "linux/amd64" {
		t.Fatalf("platform = %q, want linux/amd64", summary.Platform)
	}
	if summary.LayerCount != 3 {
		t.Fatalf("layer_count = %d, want 3 (2 base + 1 appended)", summary.LayerCount)
	}
	if summary.TotalBytes <= 0 {
		t.Fatalf("total_bytes = %d, want > 0", summary.TotalBytes)
	}
	if !strings.Contains(stderr.String(), "pushed "+wantTarget+"@"+summary.Digest) {
		t.Fatalf("expected progress logs on stderr, got: %q", stderr.String())
	}
	if strings.Contains(stdout.String(), "append ") {
		t.Fatalf("progress logs leaked to stdout: %q", stdout.String())
	}
}
