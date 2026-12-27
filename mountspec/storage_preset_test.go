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
		"/external",
		"/external/plex-media",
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
	for _, pattern := range ErgonStorageReservedEnv {
		key := pattern
		if strings.HasSuffix(pattern, "*") {
			key = strings.TrimSuffix(pattern, "*") + "EXAMPLE"
		}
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
				t.Fatalf("expected reserved env error for %q (pattern %q), got nil", key, pattern)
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
				t.Fatalf("expected reserved env error for toolset env %q (pattern %q), got nil", key, pattern)
			}
			if !strings.Contains(err.Error(), "reserved") {
				t.Fatalf("expected reserved env error for toolset env %q, got: %v", key, err)
			}
		})
	}
}

func TestReservedEnvPrefixPatterns(t *testing.T) {
	t.Run("rejects matching layer default and toolset env", func(t *testing.T) {
		for _, key := range []string{
			"FILEDECK_URL",
			"FILEDECK_TOKEN",
			"FILEDECK_TOKEN_FILE",
			"FILEDECK_MOUNT_ROOT",
			"AGENT_DEPOT_EXTERNAL_MOUNTS",
			"AGENT_DEPOT_EXTERNAL_ROOT",
			"AGENT_DEPOT_FILEDECK_URL",
		} {
			cat := &Catalogue{
				Layers: map[string]LayerSpec{
					"tools": {
						Reference: testDigestPin,
						MountPath: "/opt/tools",
						Default:   map[string]string{key: "val"},
					},
				},
			}
			ApplyErgonStorageDefaults(cat)
			err := ValidateCatalogue(cat)
			if err == nil || !strings.Contains(err.Error(), "reserved") {
				t.Fatalf("expected reserved error for layer default %q, got: %v", key, err)
			}
		}
	})

	t.Run("allows non-matching env keys", func(t *testing.T) {
		cat := &Catalogue{
			Layers: map[string]LayerSpec{
				"tools": {
					Reference: testDigestPin,
					MountPath: "/opt/tools",
					Env: map[string]string{
						"FILEDECK":             "1",
						"MY_FILEDECK_URL":      "http://example.invalid",
						"AGENT_DEPOT_EXTERNAL": "1",
					},
				},
			},
		}
		ApplyErgonStorageDefaults(cat)
		if err := ValidateCatalogue(cat); err != nil {
			t.Fatalf("expected non-matching keys to pass validation, got: %v", err)
		}
	})

	t.Run("rejects malformed wildcard patterns in reservedEnv", func(t *testing.T) {
		for _, bad := range []string{"*", "FOO*BAR", "FOO_**", "123_*", ""} {
			cat := &Catalogue{
				ReservedEnv: []string{bad},
			}
			if err := ValidateCatalogue(cat); err == nil {
				t.Fatalf("expected ValidateCatalogue to reject reservedEnv %q, got nil", bad)
			}
		}
	})
}
