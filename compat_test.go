package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

type compatibilityManifest struct {
	SchemaVersion string                       `json:"schemaVersion"`
	Repository    string                       `json:"repository"`
	Version       string                       `json:"version"`
	NextVersion   string                       `json:"nextVersion"`
	Contracts     map[string]contractEntry     `json:"contracts"`
	Peers         map[string]peerCompatibility `json:"peers"`
}

type contractEntry struct {
	SchemaVersion string  `json:"schemaVersion"`
	Version       string  `json:"version"`
	SchemaPath    string  `json:"schemaPath"`
	SpecPath      *string `json:"specPath"`
}

type peerCompatibility struct {
	Repository   string   `json:"repository"`
	VersionRange string   `json:"versionRange"`
	Contracts    []string `json:"contracts"`
}

var (
	compatRepoPattern   = regexp.MustCompile(`^[a-z0-9-]+/[a-z0-9._-]+$`)
	compatSemverPattern = regexp.MustCompile(`^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(?:-[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?$`)
	compatCompPattern   = regexp.MustCompile(`^(>=|<=|>|<|=|\^|~)?(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(?:-[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?$`)
)

func TestCompatibilitySchemaWellFormed(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("schemas", "compatibility-v1.schema.json"))
	if err != nil {
		t.Fatalf("read compatibility schema: %v", err)
	}

	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("unmarshal compatibility schema: %v", err)
	}

	if got, _ := doc["$schema"].(string); got != "https://json-schema.org/draft/2020-12/schema" {
		t.Errorf("schema $schema = %q, want Draft 2020-12 URI", got)
	}
	if got, _ := doc["$ref"].(string); got != "#/$defs/CompatibilityManifestV1" {
		t.Errorf("schema $ref = %q, want #/$defs/CompatibilityManifestV1", got)
	}

	defs, ok := doc["$defs"].(map[string]any)
	if !ok {
		t.Fatalf("schema missing $defs object")
	}
	manifestDef, ok := defs["CompatibilityManifestV1"].(map[string]any)
	if !ok {
		t.Fatalf("schema missing $defs.CompatibilityManifestV1")
	}
	if ap, ok := manifestDef["additionalProperties"].(bool); !ok || ap {
		t.Errorf("CompatibilityManifestV1 additionalProperties = %v, want false", manifestDef["additionalProperties"])
	}

	wantRequired := []string{"schemaVersion", "repository", "version", "nextVersion", "contracts", "peers"}
	reqRaw, ok := manifestDef["required"].([]any)
	if !ok {
		t.Fatalf("CompatibilityManifestV1 missing required array")
	}
	reqSet := make(map[string]bool, len(reqRaw))
	for _, r := range reqRaw {
		if s, ok := r.(string); ok {
			reqSet[s] = true
		}
	}
	for _, field := range wantRequired {
		if !reqSet[field] {
			t.Errorf("CompatibilityManifestV1 required missing %q", field)
		}
	}
}

func TestCompatibilityManifestValid(t *testing.T) {
	raw, err := os.ReadFile("compatibility.json")
	if err != nil {
		t.Fatalf("read compatibility.json: %v", err)
	}

	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var manifest compatibilityManifest
	if err := dec.Decode(&manifest); err != nil {
		t.Fatalf("decode compatibility.json: %v", err)
	}

	if manifest.SchemaVersion != "agent-foundry.compatibility.v1" {
		t.Errorf("schemaVersion = %q, want agent-foundry.compatibility.v1", manifest.SchemaVersion)
	}
	if manifest.Repository != "ergondev/agent-toolset" {
		t.Errorf("repository = %q, want ergondev/agent-toolset", manifest.Repository)
	}
	if !compatRepoPattern.MatchString(manifest.Repository) {
		t.Errorf("repository %q does not match pattern", manifest.Repository)
	}
	if !compatSemverPattern.MatchString(manifest.Version) {
		t.Errorf("version %q is not valid semver", manifest.Version)
	}
	if !compatSemverPattern.MatchString(manifest.NextVersion) {
		t.Errorf("nextVersion %q is not valid semver", manifest.NextVersion)
	}
	if compareSemver(t, manifest.NextVersion, manifest.Version) <= 0 {
		t.Errorf("nextVersion %q must be greater than version %q", manifest.NextVersion, manifest.Version)
	}

	if len(manifest.Contracts) == 0 {
		t.Fatalf("contracts must not be empty")
	}
	for id, c := range manifest.Contracts {
		if strings.TrimSpace(c.SchemaVersion) == "" {
			t.Errorf("contract %q: schemaVersion is empty", id)
		}
		if !compatSemverPattern.MatchString(c.Version) {
			t.Errorf("contract %q: invalid semver version %q", id, c.Version)
		}
		if strings.TrimSpace(c.SchemaPath) == "" {
			t.Errorf("contract %q: schemaPath is empty", id)
		} else {
			assertLocalPathExists(t, "contract "+id+" schemaPath", c.SchemaPath)
		}
		if c.SpecPath != nil {
			if strings.TrimSpace(*c.SpecPath) == "" {
				t.Errorf("contract %q: non-null specPath is empty", id)
			} else {
				assertLocalPathExists(t, "contract "+id+" specPath", *c.SpecPath)
			}
		}
	}

	for _, requiredContract := range []string{"catalogue-v1", "compatibility-v1"} {
		if _, ok := manifest.Contracts[requiredContract]; !ok {
			t.Errorf("contracts missing expected entry %q", requiredContract)
		}
	}

	if len(manifest.Peers) == 0 {
		t.Fatalf("peers must not be empty")
	}
	for peerKey, p := range manifest.Peers {
		if !compatRepoPattern.MatchString(p.Repository) {
			t.Errorf("peer %q: repository %q does not match owner/repo pattern", peerKey, p.Repository)
		}
		if p.Repository == manifest.Repository {
			t.Errorf("peer %q: manifest must not list itself as a peer", peerKey)
		}
		if err := validateCargoVersionReq(p.VersionRange); err != nil {
			t.Errorf("peer %q: invalid versionRange %q: %v", peerKey, p.VersionRange, err)
		}
		if len(p.Contracts) == 0 {
			t.Errorf("peer %q: contracts must not be empty", peerKey)
		}
		for _, cid := range p.Contracts {
			if _, ok := manifest.Contracts[cid]; !ok {
				t.Errorf("peer %q: references unknown contract %q", peerKey, cid)
			}
		}
	}

	for _, requiredPeer := range []string{"agent-foundry", "agent-resource", "agent-depot", "ergon"} {
		if _, ok := manifest.Peers[requiredPeer]; !ok {
			t.Errorf("peers missing %s", requiredPeer)
		}
	}
}

func assertLocalPathExists(t *testing.T, label, relPath string) {
	t.Helper()
	if filepath.IsAbs(relPath) || strings.HasPrefix(filepath.Clean(relPath), "..") {
		t.Errorf("%s %q must be a repo-relative path", label, relPath)
		return
	}
	info, err := os.Stat(relPath)
	if err != nil {
		t.Errorf("%s %q does not exist: %v", label, relPath, err)
		return
	}
	if info.IsDir() {
		t.Errorf("%s %q is a directory, want file", label, relPath)
	}
}

func validateCargoVersionReq(req string) error {
	req = strings.TrimSpace(req)
	if req == "" {
		return errInvalidRange("empty range")
	}
	parts := strings.Split(req, ",")
	for _, raw := range parts {
		part := strings.TrimSpace(raw)
		if part == "" {
			return errInvalidRange("empty comparator in " + req)
		}
		if !compatCompPattern.MatchString(part) {
			return errInvalidRange("invalid comparator " + part)
		}
	}
	return nil
}

type errInvalidRange string

func (e errInvalidRange) Error() string { return string(e) }

func compareSemver(t *testing.T, a, b string) int {
	t.Helper()
	pa := parseCoreSemver(t, a)
	pb := parseCoreSemver(t, b)
	for i := 0; i < 3; i++ {
		if pa[i] < pb[i] {
			return -1
		}
		if pa[i] > pb[i] {
			return 1
		}
	}
	return 0
}

func parseCoreSemver(t *testing.T, v string) [3]int {
	t.Helper()
	core := strings.SplitN(strings.SplitN(v, "+", 2)[0], "-", 2)[0]
	parts := strings.Split(core, ".")
	if len(parts) != 3 {
		t.Fatalf("invalid semver %q", v)
	}
	var out [3]int
	for i, p := range parts {
		n, err := strconv.Atoi(p)
		if err != nil {
			t.Fatalf("invalid semver component %q in %q: %v", p, v, err)
		}
		out[i] = n
	}
	return out
}
