package mountspec

import (
	"strings"
	"testing"
)

const testDigestPin = "ghcr.io/ergondev/layer-example@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

func TestApplyErgonStorageDefaultsIdempotent(t *testing.T) {
	ApplyErgonStorageDefaults(nil) // must not panic

	cat := &Catalogue{
		FixedMounts: []string{"/workspace", "/custom"},
		ReservedEnv: []string{"ERGON_SCRATCH_DIR", "CUSTOM_RESERVED"},
	}
	ApplyErgonStorageDefaults(cat)
	firstFixed := len(cat.FixedMounts)
	firstEnv := len(cat.ReservedEnv)

	ApplyErgonStorageDefaults(cat)
	if len(cat.FixedMounts) != firstFixed {
		t.Fatalf("FixedMounts grew on second call: %d -> %d", firstFixed, len(cat.FixedMounts))
	}
	if len(cat.ReservedEnv) != firstEnv {
		t.Fatalf("ReservedEnv grew on second call: %d -> %d", firstEnv, len(cat.ReservedEnv))
	}

	if err := ValidateCatalogue(cat); err != nil {
		t.Fatalf("ValidateCatalogue failed on preset defaults: %v", err)
	}
}

func TestErgonStorageDefaultsRejectMountOverlaps(t *testing.T) {
	overlapPaths := []string{
		"/workspace",
		"/workspace/repo",
		"/scratch",
		"/scratch/tmp",
		"/cache",
		"/cache/cargo",
		"/artefacts",
		"/artefacts/reports",
		"/var/cache/ergon",
		"/var/cache/ergon/cargo",
		"/var/lib/ergon/artefacts",
		"/var/lib/ergon/artefacts/reports",
		"/run/ergon/cache",
	}

	for _, mp := range overlapPaths {
		t.Run("layer:"+mp, func(t *testing.T) {
			cat := &Catalogue{
				Layers: map[string]LayerSpec{
					"tools": {
						Reference: testDigestPin,
						MountPath: mp,
					},
				},
				Toolsets: map[string]ToolsetSpec{
					"dev": {Layers: []string{"tools"}},
				},
			}
			ApplyErgonStorageDefaults(cat)

			err := ValidateCatalogue(cat)
			if err == nil {
				t.Fatalf("expected overlap error for layer mountPath %q, got nil", mp)
			}
			if !strings.Contains(err.Error(), "overlaps") {
				t.Fatalf("expected overlap error for %q, got: %v", mp, err)
			}
		})

		t.Run("cachePath:"+mp, func(t *testing.T) {
			cat := &Catalogue{
				Layers: map[string]LayerSpec{
					"tools": {
						Reference: testDigestPin,
						MountPath: "/opt/tools",
					},
				},
				Toolsets: map[string]ToolsetSpec{
					"dev": {
						Layers:    []string{"tools"},
						CachePath: mp,
					},
				},
			}
			ApplyErgonStorageDefaults(cat)

			err := ValidateCatalogue(cat)
			if err == nil {
				t.Fatalf("expected overlap error for cachePath %q, got nil", mp)
			}
			if !strings.Contains(err.Error(), "overlaps") {
				t.Fatalf("expected overlap error for %q, got: %v", mp, err)
			}
		})
	}
}

func TestErgonStorageDefaultsAllowsToolsetPrivateCachePath(t *testing.T) {
	cat := &Catalogue{
		Layers: map[string]LayerSpec{
			"tools": {
				Reference: testDigestPin,
				MountPath: "/opt/tools",
				Path:      []string{"bin"},
			},
		},
		Toolsets: map[string]ToolsetSpec{
			"media-gpu": {
				Layers:    []string{"tools"},
				CachePath: "/var/cache/media-gpu",
			},
		},
	}
	ApplyErgonStorageDefaults(cat)

	if err := ValidateCatalogue(cat); err != nil {
		t.Fatalf("expected valid catalogue with /var/cache/media-gpu, got: %v", err)
	}
}

func TestErgonStorageDefaultsRejectReservedEnv(t *testing.T) {
	for _, key := range ErgonStorageReservedEnv {
		t.Run("layer:"+key, func(t *testing.T) {
			cat := &Catalogue{
				Layers: map[string]LayerSpec{
					"tools": {
						Reference: testDigestPin,
						MountPath: "/opt/tools",
						Env:       map[string]string{key: "override"},
					},
				},
			}
			ApplyErgonStorageDefaults(cat)

			err := ValidateCatalogue(cat)
			if err == nil {
				t.Fatalf("expected reserved env error for %q, got nil", key)
			}
			if !strings.Contains(err.Error(), "reserved") {
				t.Fatalf("expected reserved env error for %q, got: %v", key, err)
			}
		})

		t.Run("toolset:"+key, func(t *testing.T) {
			cat := &Catalogue{
				Layers: map[string]LayerSpec{
					"tools": {
						Reference: testDigestPin,
						MountPath: "/opt/tools",
					},
				},
				Toolsets: map[string]ToolsetSpec{
					"dev": {
						Layers: []string{"tools"},
						Env:    map[string]string{key: "override"},
					},
				},
			}
			ApplyErgonStorageDefaults(cat)

			err := ValidateCatalogue(cat)
			if err == nil {
				t.Fatalf("expected reserved env error for toolset env %q, got nil", key)
			}
			if !strings.Contains(err.Error(), "reserved") {
				t.Fatalf("expected reserved env error for toolset env %q, got: %v", key, err)
			}
		})
	}
}
