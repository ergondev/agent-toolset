package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

const (
	compatibilityManifestPath = "compatibility.json"
	compatibilitySchemaPath   = "schemas/compatibility-v1.schema.json"
	compatibilitySchemaDraft  = "https://json-schema.org/draft/2020-12/schema"
)

type compatibilityManifest struct {
	SchemaVersion         *int                       `json:"schema_version"`
	Repository            string                     `json:"repository"`
	Version               string                     `json:"version"`
	IndependentVersioning *bool                      `json:"independent_versioning"`
	Contracts             map[string]contractEntry   `json:"contracts"`
	Peers                 map[string]peerEntry       `json:"peers"`
}

type contractEntry struct {
	Version   string `json:"version"`
	Schema    string `json:"schema,omitempty"`
	Stability string `json:"stability"`
}

type peerEntry struct {
	VersionRange  string `json:"version_range"`
	TestedVersion string `json:"tested_version,omitempty"`
	Role          string `json:"role"`
	Required      *bool  `json:"required"`
}

var (
	repoNameRe    = regexp.MustCompile(`^[a-z0-9-]+/[a-z0-9._-]+$`)
	contractIDRe  = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]*[a-z0-9])?$`)
	semverRe      = regexp.MustCompile(`^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?:-((?:0|[1-9]\d*|\d*[a-zA-Z-][0-9a-zA-Z-]*)(?:\.(?:0|[1-9]\d*|\d*[a-zA-Z-][0-9a-zA-Z-]*))*))?(?:\+([0-9a-zA-Z-]+(?:\.[0-9a-zA-Z-]+)*))?$`)
	comparatorRe  = regexp.MustCompile(`^(>=|<=|>|<|=|\^|~)?(.+)$`)
	validStabs    = map[string]bool{
		"stable":       true,
		"beta":         true,
		"alpha":        true,
		"experimental": true,
		"deprecated":   true,
	}
)

type parsedSemver struct {
	major int
	minor int
	patch int
	pre   string
}

func parseSemver(v string) (parsedSemver, error) {
	m := semverRe.FindStringSubmatch(v)
	if m == nil {
		return parsedSemver{}, fmt.Errorf("invalid semver %q", v)
	}
	major, err := strconv.Atoi(m[1])
	if err != nil {
		return parsedSemver{}, fmt.Errorf("invalid major version in %q: %w", v, err)
	}
	minor, err := strconv.Atoi(m[2])
	if err != nil {
		return parsedSemver{}, fmt.Errorf("invalid minor version in %q: %w", v, err)
	}
	patch, err := strconv.Atoi(m[3])
	if err != nil {
		return parsedSemver{}, fmt.Errorf("invalid patch version in %q: %w", v, err)
	}
	return parsedSemver{
		major: major,
		minor: minor,
		patch: patch,
		pre:   m[4],
	}, nil
}

func compareSemver(a, b parsedSemver) int {
	if a.major != b.major {
		if a.major < b.major {
			return -1
		}
		return 1
	}
	if a.minor != b.minor {
		if a.minor < b.minor {
			return -1
		}
		return 1
	}
	if a.patch != b.patch {
		if a.patch < b.patch {
			return -1
		}
		return 1
	}
	if a.pre == b.pre {
		return 0
	}
	if a.pre == "" {
		return 1
	}
	if b.pre == "" {
		return -1
	}
	if a.pre < b.pre {
		return -1
	}
	return 1
}

func validateVersionRange(r string) error {
	trimmed := strings.TrimSpace(r)
	if trimmed == "" {
		return fmt.Errorf("version_range must not be empty")
	}
	if trimmed != r {
		return fmt.Errorf("version_range %q has leading or trailing whitespace", r)
	}
	if trimmed == "*" {
		return nil
	}
	parts := strings.Split(trimmed, " ")
	for _, part := range parts {
		if part == "" {
			return fmt.Errorf("version_range %q contains empty comparator", r)
		}
		m := comparatorRe.FindStringSubmatch(part)
		if m == nil {
			return fmt.Errorf("invalid comparator %q in version_range %q", part, r)
		}
		if _, err := parseSemver(m[2]); err != nil {
			return fmt.Errorf("invalid version in comparator %q of range %q: %w", part, r, err)
		}
	}
	return nil
}

func versionSatisfiesRange(version, versionRange string) (bool, error) {
	v, err := parseSemver(version)
	if err != nil {
		return false, err
	}
	if versionRange == "*" {
		return true, nil
	}
	for _, part := range strings.Split(versionRange, " ") {
		m := comparatorRe.FindStringSubmatch(part)
		if m == nil {
			return false, fmt.Errorf("invalid comparator %q", part)
		}
		op := m[1]
		target, err := parseSemver(m[2])
		if err != nil {
			return false, err
		}
		cmp := compareSemver(v, target)
		switch op {
		case "", "=":
			if cmp != 0 {
				return false, nil
			}
		case ">":
			if cmp <= 0 {
				return false, nil
			}
		case ">=":
			if cmp < 0 {
				return false, nil
			}
		case "<":
			if cmp >= 0 {
				return false, nil
			}
		case "<=":
			if cmp > 0 {
				return false, nil
			}
		case "^":
			if cmp < 0 {
				return false, nil
			}
			var upper parsedSemver
			if target.major > 0 {
				upper = parsedSemver{major: target.major + 1}
			} else if target.minor > 0 {
				upper = parsedSemver{minor: target.minor + 1}
			} else {
				upper = parsedSemver{patch: target.patch + 1}
			}
			if compareSemver(v, upper) >= 0 {
				return false, nil
			}
		case "~":
			if cmp < 0 {
				return false, nil
			}
			upper := parsedSemver{major: target.major, minor: target.minor + 1}
			if compareSemver(v, upper) >= 0 {
				return false, nil
			}
		default:
			return false, fmt.Errorf("unsupported operator %q", op)
		}
	}
	return true, nil
}

func TestCompatibilitySchema(t *testing.T) {
	data, err := os.ReadFile(compatibilitySchemaPath)
	if err != nil {
		t.Fatalf("read %s: %v", compatibilitySchemaPath, err)
	}
	var schema map[string]any
	if err := json.Unmarshal(data, &schema); err != nil {
		t.Fatalf("parse %s: %v", compatibilitySchemaPath, err)
	}
	if got, _ := schema["$schema"].(string); got != compatibilitySchemaDraft {
		t.Fatalf("expected $schema %q, got %q", compatibilitySchemaDraft, got)
	}
	if additional, ok := schema["additionalProperties"].(bool); !ok || additional {
		t.Fatalf("expected root additionalProperties=false, got %v", schema["additionalProperties"])
	}

	requiredRaw, ok := schema["required"].([]any)
	if !ok {
		t.Fatalf("expected required array in %s", compatibilitySchemaPath)
	}
	required := make(map[string]bool, len(requiredRaw))
	for _, item := range requiredRaw {
		s, ok := item.(string)
		if !ok {
			t.Fatalf("non-string item in required: %v", item)
		}
		required[s] = true
	}
	for _, key := range []string{"schema_version", "repository", "version", "independent_versioning", "contracts", "peers"} {
		if !required[key] {
			t.Errorf("schema missing required property %q", key)
		}
	}

	props, ok := schema["properties"].(map[string]any)
	if !ok {
		t.Fatalf("expected properties object in %s", compatibilitySchemaPath)
	}
	svProp, ok := props["schema_version"].(map[string]any)
	if !ok {
		t.Fatalf("missing properties.schema_version")
	}
	if c, ok := svProp["const"].(float64); !ok || c != 1 {
		t.Errorf("expected properties.schema_version.const == 1, got %v", svProp["const"])
	}
	ivProp, ok := props["independent_versioning"].(map[string]any)
	if !ok {
		t.Fatalf("missing properties.independent_versioning")
	}
	if typ, _ := ivProp["type"].(string); typ != "boolean" {
		t.Errorf("expected properties.independent_versioning.type == boolean, got %q", typ)
	}

	defs, ok := schema["$defs"].(map[string]any)
	if !ok {
		t.Fatalf("missing $defs in %s", compatibilitySchemaPath)
	}
	for _, defName := range []string{"repoName", "semver"} {
		def, ok := defs[defName].(map[string]any)
		if !ok {
			t.Fatalf("missing $defs.%s", defName)
		}
		pattern, ok := def["pattern"].(string)
		if !ok || pattern == "" {
			t.Fatalf("missing pattern in $defs.%s", defName)
		}
		if _, err := regexp.Compile(pattern); err != nil {
			t.Fatalf("invalid regexp in $defs.%s: %v", defName, err)
		}
	}
}

func TestCompatibilityManifest(t *testing.T) {
	data, err := os.ReadFile(compatibilityManifestPath)
	if err != nil {
		t.Fatalf("read %s: %v", compatibilityManifestPath, err)
	}

	var manifest compatibilityManifest
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&manifest); err != nil {
		t.Fatalf("decode %s: %v", compatibilityManifestPath, err)
	}

	if manifest.SchemaVersion == nil || *manifest.SchemaVersion != 1 {
		t.Fatalf("expected schema_version 1, got %v", manifest.SchemaVersion)
	}
	if !repoNameRe.MatchString(manifest.Repository) {
		t.Errorf("invalid repository %q", manifest.Repository)
	}
	if _, err := parseSemver(manifest.Version); err != nil {
		t.Errorf("invalid version: %v", err)
	}
	if manifest.IndependentVersioning == nil {
		t.Errorf("missing independent_versioning")
	}
	if len(manifest.Contracts) == 0 {
		t.Errorf("contracts must not be empty")
	}
	for id, c := range manifest.Contracts {
		if !contractIDRe.MatchString(id) {
			t.Errorf("invalid contract id %q", id)
		}
		if _, err := parseSemver(c.Version); err != nil {
			t.Errorf("contract %q invalid version: %v", id, err)
		}
		if !validStabs[c.Stability] {
			t.Errorf("contract %q invalid stability %q", id, c.Stability)
		}
		if c.Schema != "" {
			if filepath.IsAbs(c.Schema) || strings.Contains(c.Schema, "..") {
				t.Errorf("contract %q schema path %q must be a clean relative path", id, c.Schema)
				continue
			}
			schemaBytes, err := os.ReadFile(c.Schema)
			if err != nil {
				t.Errorf("contract %q schema file %q not readable: %v", id, c.Schema, err)
				continue
			}
			if !json.Valid(schemaBytes) {
				t.Errorf("contract %q schema file %q is not valid JSON", id, c.Schema)
			}
		}
	}

	if len(manifest.Peers) == 0 {
		t.Errorf("peers must not be empty")
	}
	for repo, p := range manifest.Peers {
		if !repoNameRe.MatchString(repo) {
			t.Errorf("invalid peer repository %q", repo)
		}
		if err := validateVersionRange(p.VersionRange); err != nil {
			t.Errorf("peer %q invalid version_range: %v", repo, err)
		}
		if p.TestedVersion != "" {
			if _, err := parseSemver(p.TestedVersion); err != nil {
				t.Errorf("peer %q invalid tested_version: %v", repo, err)
			} else if ok, err := versionSatisfiesRange(p.TestedVersion, p.VersionRange); err != nil {
				t.Errorf("peer %q range check failed: %v", repo, err)
			} else if !ok {
				t.Errorf("peer %q tested_version %q does not satisfy version_range %q", repo, p.TestedVersion, p.VersionRange)
			}
		}
		if strings.TrimSpace(p.Role) == "" {
			t.Errorf("peer %q role must not be empty", repo)
		}
		if p.Required == nil {
			t.Errorf("peer %q missing required boolean", repo)
		}
	}
}

func TestVersionRangeValidation(t *testing.T) {
	valid := []string{
		"*",
		">=0.1.0 <1.0.0",
		"^0.2.0",
		"~1.4.0",
		"=1.0.0",
		"1.2.3-alpha.1+build.2",
	}
	for _, r := range valid {
		if err := validateVersionRange(r); err != nil {
			t.Errorf("expected range %q to be valid, got error: %v", r, err)
		}
	}

	invalid := []string{
		"",
		" >=0.1.0",
		">=0.1.0  <1.0.0",
		">=0.1",
		"!=1.0.0",
		">=bad",
	}
	for _, r := range invalid {
		if err := validateVersionRange(r); err == nil {
			t.Errorf("expected range %q to be invalid", r)
		}
	}

	ok, err := versionSatisfiesRange("0.1.0", ">=0.1.0 <1.0.0")
	if err != nil || !ok {
		t.Errorf("expected 0.1.0 to satisfy >=0.1.0 <1.0.0 (ok=%v, err=%v)", ok, err)
	}
	ok, err = versionSatisfiesRange("1.0.0", ">=0.1.0 <1.0.0")
	if err != nil || ok {
		t.Errorf("expected 1.0.0 not to satisfy >=0.1.0 <1.0.0 (ok=%v, err=%v)", ok, err)
	}
}
