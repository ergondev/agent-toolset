package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ergondev/agent-toolset/hotload"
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

func TestUpsertCommand(t *testing.T) {
	catFile := writeTempCatalogue(t, sampleCatalogue())
	pinnedRef := "ghcr.io/example/baked-data@sha256:" + strings.Repeat("b", 64)

	// Upsert a new toolset with a digest-pinned imageVolume reference.
	var out, errBuf bytes.Buffer
	if err := run([]string{
		"upsert",
		"-catalogue", catFile,
		"-toolset", "baked",
		"-reference", pinnedRef,
		"-mount-path", "/opt/baked",
		"-layer", "cli",
	}, &out, &errBuf); err != nil {
		t.Fatalf("upsert failed: %v", err)
	}

	var res map[string]any
	if err := json.Unmarshal(out.Bytes(), &res); err != nil {
		t.Fatalf("parse upsert output: %v", err)
	}
	if res["updated"] != true || res["toolset"] != "baked" {
		t.Fatalf("unexpected upsert result: %+v", res)
	}

	// Verify output file ends with newline and is deterministic on re-run.
	firstBytes, err := os.ReadFile(catFile)
	if err != nil {
		t.Fatal(err)
	}
	if len(firstBytes) == 0 || firstBytes[len(firstBytes)-1] != '\n' {
		t.Fatal("updated catalogue missing trailing newline")
	}

	// Re-run with a new digest-pinned reference updates existing imageVolume in place.
	pinnedRef2 := "ghcr.io/example/baked-data@sha256:" + strings.Repeat("c", 64)
	out.Reset()
	errBuf.Reset()
	if err := run([]string{
		"upsert",
		"-catalogue", catFile,
		"-toolset", "baked",
		"-reference", pinnedRef2,
	}, &out, &errBuf); err != nil {
		t.Fatalf("second upsert failed: %v", err)
	}

	secondBytes, err := os.ReadFile(catFile)
	if err != nil {
		t.Fatal(err)
	}
	var cat mountspec.Catalogue
	if err := json.Unmarshal(secondBytes, &cat); err != nil {
		t.Fatalf("parse updated catalogue: %v", err)
	}
	if err := cat.Validate(); err != nil {
		t.Fatalf("updated catalogue invalid: %v", err)
	}
	gotIV := cat.Toolsets["baked"].ImageVolumes
	if len(gotIV) != 1 || gotIV[0].Reference != pinnedRef2 || gotIV[0].MountPath != "/opt/baked" {
		t.Fatalf("unexpected imageVolumes after update: %+v", gotIV)
	}

	// Reject unpinned reference.
	out.Reset()
	errBuf.Reset()
	if err := run([]string{
		"upsert",
		"-catalogue", catFile,
		"-toolset", "baked",
		"-reference", "ghcr.io/example/baked-data:latest",
	}, &out, &errBuf); err == nil || !strings.Contains(err.Error(), "@sha256:") {
		t.Fatalf("expected digest-pinning error, got %v", err)
	}

	// Reject invalid digest / malformed ref and leave catalogue untouched.
	out.Reset()
	errBuf.Reset()
	if err := run([]string{
		"upsert",
		"-catalogue", catFile,
		"-toolset", "baked",
		"-reference", "ghcr.io/example/baked-data@sha256:NOTHEX",
	}, &out, &errBuf); err == nil {
		t.Fatal("expected error for invalid digest")
	}
	afterReject, err := os.ReadFile(catFile)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(afterReject, secondBytes) {
		t.Fatal("catalogue was modified despite failed upsert")
	}

	// Upsert via -entry JSON file to a separate -out path.
	entryFile := filepath.Join(t.TempDir(), "entry.json")
	if err := os.WriteFile(entryFile, []byte(`{"layers":["cli","extra"],"gpu":"none"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	outFile := filepath.Join(t.TempDir(), "out.json")
	out.Reset()
	errBuf.Reset()
	if err := run([]string{
		"upsert",
		"-catalogue", catFile,
		"-out", outFile,
		"-toolset", "custom",
		"-entry", entryFile,
	}, &out, &errBuf); err != nil {
		t.Fatalf("upsert -entry failed: %v", err)
	}
	outBytes, err := os.ReadFile(outFile)
	if err != nil {
		t.Fatal(err)
	}
	var outCat mountspec.Catalogue
	if err := json.Unmarshal(outBytes, &outCat); err != nil {
		t.Fatal(err)
	}
	if err := outCat.Validate(); err != nil {
		t.Fatalf("out catalogue invalid: %v", err)
	}
	if len(outCat.Toolsets["custom"].Layers) != 2 {
		t.Fatalf("unexpected custom toolset: %+v", outCat.Toolsets["custom"])
	}
}

func TestAddCommand(t *testing.T) {
	catFile := writeTempCatalogue(t, sampleCatalogue())
	var out, errBuf bytes.Buffer
	if err := run([]string{"add", "-catalogue", catFile, "-toolset", "base", "extra"}, &out, &errBuf); err != nil {
		t.Fatalf("add failed: %v", err)
	}
	var plan map[string]any
	if err := json.Unmarshal(out.Bytes(), &plan); err != nil {
		t.Fatalf("parse add output: %v", err)
	}
	// Plan-only add without -staging-dir must report atomic=false and disruptsExisting=true.
	if plan["status"] != "added" || plan["package"] != "extra" || plan["atomic"] != false || plan["disruptsExisting"] != true {
		t.Fatalf("unexpected plan-only add output: %+v", plan)
	}

	// Idempotent re-add when already attached WITH matching mounted digest.
	out.Reset()
	errBuf.Reset()
	if err := run([]string{"add", "-catalogue", catFile, "-toolset", "base", "-attached", "extra@sha256:" + testDigest, "extra"}, &out, &errBuf); err != nil {
		t.Fatalf("idempotent add failed: %v", err)
	}
	if err := json.Unmarshal(out.Bytes(), &plan); err != nil {
		t.Fatalf("parse idempotent add output: %v", err)
	}
	if plan["status"] != "already_attached" || plan["idempotent"] != true {
		t.Fatalf("expected already_attached plan, got %+v", plan)
	}

	// Bare attached name without digest fails closed.
	out.Reset()
	errBuf.Reset()
	if err := run([]string{"add", "-catalogue", catFile, "-toolset", "base", "-attached", "extra", "extra"}, &out, &errBuf); err == nil || !strings.Contains(err.Error(), "digest conflict") {
		t.Fatalf("expected digest conflict for bare attached name, got %v", err)
	}

	// Digest mismatch rejected fail-closed.
	out.Reset()
	errBuf.Reset()
	wrongDigest := "sha256:" + strings.Repeat("f", 64)
	if err := run([]string{"add", "-catalogue", catFile, "-toolset", "base", "-expected-digest", wrongDigest, "extra"}, &out, &errBuf); err == nil || !strings.Contains(err.Error(), "digest mismatch") {
		t.Fatalf("expected digest mismatch error, got %v", err)
	}

	// Unknown package rejected.
	if err := run([]string{"add", "-catalogue", catFile, "-toolset", "base", "missing"}, &out, &errBuf); err == nil || !strings.Contains(err.Error(), "unknown package") {
		t.Fatalf("expected unknown package error, got %v", err)
	}

	// Real POSIX staging via -staging-dir and -layer-dir sets atomic=true, disruptsExisting=false.
	layerDir := filepath.Join(t.TempDir(), "extra-src")
	if err := os.MkdirAll(filepath.Join(layerDir, "bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(layerDir, "bin", "tool"), []byte("#!/bin/sh\necho ok\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	dirDigest, err := hotload.HashDir(layerDir)
	if err != nil {
		t.Fatal(err)
	}
	stagedCat := sampleCatalogue()
	extraLayer := stagedCat.Layers["extra"]
	extraLayer.Reference = "ghcr.io/example/layer-extra@" + dirDigest
	stagedCat.Layers["extra"] = extraLayer
	stagedCatFile := writeTempCatalogue(t, stagedCat)
	stagingDir := filepath.Join(t.TempDir(), "staging")

	out.Reset()
	errBuf.Reset()
	if err := run([]string{
		"add",
		"-catalogue", stagedCatFile,
		"-toolset", "base",
		"-staging-dir", stagingDir,
		"-layer-dir", layerDir,
		"extra",
	}, &out, &errBuf); err != nil {
		t.Fatalf("staged add failed: %v", err)
	}
	plan = nil
	if err := json.Unmarshal(out.Bytes(), &plan); err != nil {
		t.Fatalf("parse staged add output: %v", err)
	}
	if plan["status"] != "added" || plan["atomic"] != true || plan["disruptsExisting"] != false {
		t.Fatalf("expected atomic non-disruptive staged add, got %+v", plan)
	}
	if _, err := os.Stat(filepath.Join(stagingDir, "env.d", "extra.env")); err != nil {
		t.Fatalf("expected env.d/extra.env to exist: %v", err)
	}
}
