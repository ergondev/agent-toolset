package mountspec

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

func TestUpsertToolset(t *testing.T) {
	cat := &Catalogue{
		Layers: map[string]LayerSpec{
			"cli": {
				Reference: "ghcr.io/example/layer-cli:1.0.0@sha256:" + strings.Repeat("a", 64),
				MountPath: "/opt/cli",
				Path:      []string{"bin"},
			},
		},
		Toolsets: map[string]ToolsetSpec{
			"alpha": {
				Layers:   []string{"cli"},
				BasePath: "/usr/local/bin:/usr/bin:/bin",
			},
		},
	}

	// Insert a new valid toolset.
	beta := ToolsetSpec{
		Layers: []string{"cli"},
		ImageVolumes: []ImageVolumeSpec{
			{
				Name:      "beta-data",
				Reference: "ghcr.io/example/beta-data@sha256:" + strings.Repeat("b", 64),
				MountPath: "/opt/beta-data",
			},
		},
		GPU: "none",
	}
	if err := UpsertToolset(cat, "beta", beta); err != nil {
		t.Fatalf("UpsertToolset insert failed: %v", err)
	}
	if len(cat.Toolsets) != 2 {
		t.Fatalf("expected 2 toolsets, got %d", len(cat.Toolsets))
	}

	// Replace existing toolset.
	betaUpdated := beta
	betaUpdated.GPU = "optional"
	if err := UpsertToolset(cat, "beta", betaUpdated); err != nil {
		t.Fatalf("UpsertToolset update failed: %v", err)
	}
	if cat.Toolsets["beta"].GPU != "optional" {
		t.Fatalf("expected updated GPU=optional, got %q", cat.Toolsets["beta"].GPU)
	}

	// Invalid insert must fail and roll back cleanly.
	bad := ToolsetSpec{
		Layers: []string{"missing-layer"},
	}
	if err := UpsertToolset(cat, "gamma", bad); err == nil {
		t.Fatal("expected error for unknown layer")
	}
	if _, exists := cat.Toolsets["gamma"]; exists {
		t.Fatal("invalid toolset gamma should have been rolled back")
	}

	// Invalid replacement must preserve the previous entry.
	badUpdate := ToolsetSpec{
		ImageVolumes: []ImageVolumeSpec{
			{
				Name:      "beta-data",
				Reference: "not a valid ref",
				MountPath: "/opt/beta-data",
			},
		},
	}
	if err := UpsertToolset(cat, "beta", badUpdate); err == nil {
		t.Fatal("expected error for invalid imageVolume reference")
	}
	if cat.Toolsets["beta"].GPU != "optional" {
		t.Fatalf("expected previous beta toolset to be preserved after rollback, got %+v", cat.Toolsets["beta"])
	}

	// Nil catalogue rejected.
	if err := UpsertToolset(nil, "x", ToolsetSpec{}); err == nil {
		t.Fatal("expected error for nil catalogue")
	}
}

func TestMarshalCatalogueDeterministic(t *testing.T) {
	cat := &Catalogue{
		Layers: map[string]LayerSpec{
			"zeta": {
				Reference: "ghcr.io/example/layer-zeta@sha256:" + strings.Repeat("c", 64),
				MountPath: "/opt/zeta",
			},
			"alpha": {
				Reference: "ghcr.io/example/layer-alpha@sha256:" + strings.Repeat("a", 64),
				MountPath: "/opt/alpha",
			},
		},
		Toolsets: map[string]ToolsetSpec{
			"z-tool": {Layers: []string{"zeta"}},
			"a-tool": {Layers: []string{"alpha"}},
		},
	}

	first, err := MarshalCatalogue(cat)
	if err != nil {
		t.Fatalf("MarshalCatalogue failed: %v", err)
	}
	if len(first) == 0 || first[len(first)-1] != '\n' {
		t.Fatal("expected trailing newline")
	}
	second, err := MarshalCatalogue(cat)
	if err != nil {
		t.Fatalf("second MarshalCatalogue failed: %v", err)
	}
	if !bytes.Equal(first, second) {
		t.Fatal("MarshalCatalogue output is not deterministic")
	}

	// Verify sorted key order for both layers and toolsets.
	alphaIdx := bytes.Index(first, []byte(`"alpha"`))
	zetaIdx := bytes.Index(first, []byte(`"zeta"`))
	if alphaIdx < 0 || zetaIdx < 0 || alphaIdx > zetaIdx {
		t.Fatalf("layers keys not sorted:\n%s", first)
	}
	aToolIdx := bytes.Index(first, []byte(`"a-tool"`))
	zToolIdx := bytes.Index(first, []byte(`"z-tool"`))
	if aToolIdx < 0 || zToolIdx < 0 || aToolIdx > zToolIdx {
		t.Fatalf("toolsets keys not sorted:\n%s", first)
	}

	// Output must round-trip cleanly back into Catalogue.
	var decoded Catalogue
	if err := json.Unmarshal(first, &decoded); err != nil {
		t.Fatalf("unmarshal marshalled catalogue: %v", err)
	}
	if err := decoded.Validate(); err != nil {
		t.Fatalf("round-tripped catalogue failed validation: %v", err)
	}

	// Invalid catalogue must fail MarshalCatalogue.
	bad := &Catalogue{
		Layers: map[string]LayerSpec{
			"bad": {Reference: "ghcr.io/example/bad:latest", MountPath: "/opt/bad"},
		},
	}
	if _, err := MarshalCatalogue(bad); err == nil {
		t.Fatal("expected error when marshalling invalid catalogue")
	}
}
