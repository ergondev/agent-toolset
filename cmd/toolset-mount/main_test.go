package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ergondev/agent-toolset/mountspec"
)

const testDigest = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

func writeTempCatalogue(t *testing.T, cat mountspec.Catalogue) string {
	t.Helper()
	dir := t.TempDir()
	p := filepath.Join(dir, "catalogue.json")
	b, err := json.MarshalIndent(cat, "", "  ")
	if err != nil {
		t.Fatalf("marshal catalogue: %v", err)
	}
	if err := os.WriteFile(p, b, 0o600); err != nil {
		t.Fatalf("write catalogue: %v", err)
	}
	return p
}

func sampleCatalogue() mountspec.Catalogue {
	return mountspec.Catalogue{
		Layers: map[string]mountspec.LayerSpec{
			"cli": {
				Reference: "ghcr.io/example/layer-cli:1.0.0@sha256:" + testDigest,
				MountPath: "/opt/cli",
				Path:      []string{"bin"},
				Env:       map[string]string{"CLI_HOME": "${LAYER}"},
			},
			"extra": {
				Reference: "ghcr.io/example/layer-extra@sha256:" + testDigest,
				MountPath: "/opt/extra",
				Path:      []string{"bin"},
			},
		},
		Toolsets: map[string]mountspec.ToolsetSpec{
			"base": {
				Layers:   []string{"cli"},
				BasePath: "/usr/local/bin:/usr/bin:/bin",
			},
		},
		ReservedEnv: []string{"PATH"},
	}
}

func TestValidateCommand(t *testing.T) {
	catFile := writeTempCatalogue(t, sampleCatalogue())
	var out, errBuf bytes.Buffer
	if err := run([]string{"validate", "-catalogue", catFile}, &out, &errBuf); err != nil {
		t.Fatalf("validate failed: %v", err)
	}
	var res map[string]any
	if err := json.Unmarshal(out.Bytes(), &res); err != nil {
		t.Fatalf("parse output: %v", err)
	}
	if res["valid"] != true {
		t.Fatalf("expected valid=true, got %+v", res)
	}

	// Invalid catalogue.
	bad := sampleCatalogue()
	bad.Layers["bad"] = mountspec.LayerSpec{Reference: "ghcr.io/example/bad:1.0", MountPath: "/opt/bad"}
	badFile := writeTempCatalogue(t, bad)
	out.Reset()
	errBuf.Reset()
	if err := run([]string{"validate", "-catalogue", badFile}, &out, &errBuf); err == nil {
		t.Fatal("expected validate error for unpinned layer")
	}
}

func TestComposeCommand(t *testing.T) {
	catFile := writeTempCatalogue(t, sampleCatalogue())
	var out, errBuf bytes.Buffer
	if err := run([]string{"compose", "-catalogue", catFile, "-toolset", "base", "-layer", "extra"}, &out, &errBuf); err != nil {
		t.Fatalf("compose failed: %v", err)
	}
	var res mountspec.ComposeResult
	if err := json.Unmarshal(out.Bytes(), &res); err != nil {
		t.Fatalf("parse compose output: %v", err)
	}
	wantPath := "/opt/cli/bin:/usr/local/bin:/opt/extra/bin:/usr/bin:/bin"
	if res.Path != wantPath {
		t.Fatalf("PATH mismatch: got %q want %q", res.Path, wantPath)
	}
	if res.Env["CLI_HOME"] != "/opt/cli" {
		t.Fatalf("expected CLI_HOME=/opt/cli, got %q", res.Env["CLI_HOME"])
	}
	if res.AgentLayers != "cli@1.0.0,extra@sha256-0123456789ab" {
		t.Fatalf("unexpected AgentLayers: %q", res.AgentLayers)
	}

	// Unknown toolset.
	if err := run([]string{"compose", "-catalogue", catFile, "-toolset", "missing"}, &out, &errBuf); err == nil || !strings.Contains(err.Error(), "unknown toolset") {
		t.Fatalf("expected unknown toolset error, got %v", err)
	}

	// L5: Extra positional arguments rejected.
	if err := run([]string{"compose", "-catalogue", catFile, "extra-arg"}, &out, &errBuf); err == nil || !strings.Contains(err.Error(), "unexpected positional arguments") {
		t.Fatalf("expected unexpected positional arguments error, got %v", err)
	}
}

func TestStrictJSONDecoding(t *testing.T) {
	dir := t.TempDir()
	// M1: Unknown field rejected.
	unknownField := filepath.Join(dir, "unknown.json")
	if err := os.WriteFile(unknownField, []byte(`{"fixedMount":["/etc"]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	var out, errBuf bytes.Buffer
	if err := run([]string{"validate", "-catalogue", unknownField}, &out, &errBuf); err == nil || !strings.Contains(err.Error(), "unknown field") {
		t.Fatalf("expected unknown field error, got %v", err)
	}

	// M1: Top-level null rejected.
	nullFile := filepath.Join(dir, "null.json")
	if err := os.WriteFile(nullFile, []byte(`null`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := run([]string{"validate", "-catalogue", nullFile}, &out, &errBuf); err == nil || !strings.Contains(err.Error(), "JSON object") {
		t.Fatalf("expected JSON object error for null, got %v", err)
	}

	// M1: Trailing JSON rejected.
	trailingFile := filepath.Join(dir, "trailing.json")
	if err := os.WriteFile(trailingFile, []byte(`{} {}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := run([]string{"validate", "-catalogue", trailingFile}, &out, &errBuf); err == nil || !strings.Contains(err.Error(), "trailing data") {
		t.Fatalf("expected trailing data error, got %v", err)
	}
}
