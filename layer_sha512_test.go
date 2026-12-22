package main

import (
	"crypto/sha512"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDownloadChecksSHA512(t *testing.T) {
	body := []byte("payload")
	sum := sha512.Sum512(body)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write(body) }))
	defer srv.Close()
	dst := filepath.Join(t.TempDir(), "f")
	if err := download(srv.Client(), srv.URL, dst, hex.EncodeToString(sum[:])); err != nil {
		t.Fatal(err)
	}
	if err := download(srv.Client(), srv.URL, dst, strings.Repeat("0", 128)); err == nil || !strings.Contains(err.Error(), "checksum mismatch") {
		t.Fatalf("want a checksum error, got %v", err)
	}
	if _, err := os.Stat(dst); err == nil {
		t.Fatal("a file with a wrong checksum was kept")
	}
}

func TestSourceValidateChecksums(t *testing.T) {
	h256, h512 := strings.Repeat("a", 64), strings.Repeat("b", 128)
	u := "https://example.com/x.tar.gz"
	ok := []layerSource{{URL: u, SHA256: h256}, {URL: u, SHA512: h512}}
	for _, s := range ok {
		if err := s.validate(); err != nil {
			t.Errorf("%+v: %v", s, err)
		}
	}
	bad := []layerSource{
		{URL: u},
		{URL: u, SHA256: h256, SHA512: h512},
		{URL: u, SHA512: h256},
		{URL: u, SHA256: h512},
		{URL: u, SHA512: strings.ToUpper(h512)},
	}
	for _, s := range bad {
		if err := s.validate(); err == nil {
			t.Errorf("%+v: want an error", s)
		}
	}
	if got := (layerSource{SHA512: h512}).sum(); got != h512 {
		t.Errorf("sum = %q", got)
	}
}

func TestUnpackArchiveStrip(t *testing.T) {
	arc := writeTemp(t, "a.tgz", tgzOf(t, map[string]string{"dotnet": "x", "sdk/f": "y"}))
	dst := t.TempDir()
	root, err := os.OpenRoot(dst)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	if err := unpackArchiveStrip(arc, root, "", 0, defaultUnpackState()); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{"dotnet", "sdk/f"} {
		if _, err := os.Stat(filepath.Join(dst, f)); err != nil {
			t.Errorf("%s: %v", f, err)
		}
	}
}
