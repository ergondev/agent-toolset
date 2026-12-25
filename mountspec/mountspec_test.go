package mountspec

import (
	"reflect"
	"strings"
	"testing"
)

const (
	digestA = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	digestB = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210"
)

func testCatalogue() *Catalogue {
	return &Catalogue{
		Layers: map[string]LayerSpec{
			"foo": {
				Reference: "ghcr.io/example/layer-foo:1.2.3@sha256:" + digestA,
				MountPath: "/opt/foo",
				Path:      []string{"bin", "sbin"},
				Env: map[string]string{
					"FOO_HOME": "${LAYER}",
				},
				Default: map[string]string{
					"SHARED_CFG": "${LAYER}/etc/default.conf",
				},
			},
			"foobar": {
				Reference: "ghcr.io/example/layer-foobar@sha256:" + digestB,
				MountPath: "/opt/foobar",
				Path:      []string{"tools/bin"},
				Env: map[string]string{
					"FOOBAR_DIR": "${LAYER}/share",
				},
			},
			"foo-sub": {
				Reference: "ghcr.io/example/layer-foo-sub:2.0@sha256:" + digestB,
				MountPath: "/opt/foo/sub",
				Path:      []string{"bin"},
			},
			"bad-img": {
				Reference: "ghcr.io/example/layer-bad:1.0@sha256:" + digestA,
				MountPath: "/usr/share/doc",
			},
			"bad-path": {
				Reference: "ghcr.io/example/layer-bp:1.0@sha256:" + digestA,
				MountPath: "/usr/bin/extra",
			},
		},
		Toolsets: map[string]ToolsetSpec{
			"dev": {
				Layers:   []string{"foo"},
				Defaults: map[string]string{"SHARED_CFG": "foo"},
				BasePath: "/usr/local/sbin:/usr/local/bin:/usr/bin:/bin",
				GPU:      "optional",
			},
		},
		FixedMounts:       []string{"/etc", "/var/run"},
		RuntimeImagePaths: []string{"/usr/share"},
		DefaultBasePath:   "/usr/local/bin:/usr/bin:/bin",
		ReservedEnv:       []string{"PATH", "HOME"},
	}
}

func TestValidateLayer(t *testing.T) {
	reserved := map[string]struct{}{"PATH": {}, "HOME": {}}
	valid := LayerSpec{
		Reference: "ghcr.io/example/tool:1.0@sha256:" + digestA,
		MountPath: "/opt/tool",
		Path:      []string{"bin", "libexec/sub"},
		Env:       map[string]string{"TOOL_ROOT": "${LAYER}"},
		Default:   map[string]string{"TOOL_CFG": "${LAYER}/cfg"},
	}
	if err := ValidateLayer("tool-1", valid, reserved); err != nil {
		t.Fatalf("expected valid layer, got error: %v", err)
	}

	cases := []struct {
		name  string
		lname string
		layer LayerSpec
		want  string
	}{
		{
			name:  "name too long",
			lname: strings.Repeat("a", LayerNameMax+1),
			layer: valid,
			want:  "at most 55",
		},
		{
			name:  "name uppercase",
			lname: "Tool",
			layer: valid,
			want:  "lowercase DNS label",
		},
		{
			name:  "name leading dash",
			lname: "-tool",
			layer: valid,
			want:  "lowercase DNS label",
		},
		{
			name:  "unpinned reference",
			lname: "tool",
			layer: LayerSpec{Reference: "ghcr.io/example/tool:1.0", MountPath: "/opt/tool"},
			want:  "@sha256:",
		},
		{
			name:  "uppercase digest",
			lname: "tool",
			layer: LayerSpec{Reference: "ghcr.io/example/tool@sha256:" + strings.ToUpper(digestA), MountPath: "/opt/tool"},
			want:  "@sha256:",
		},
		{
			name:  "missing repo before digest",
			lname: "tool",
			layer: LayerSpec{Reference: "@sha256:" + digestA, MountPath: "/opt/tool"},
			want:  "repository name",
		},
		{
			name:  "mountPath root",
			lname: "tool",
			layer: LayerSpec{Reference: valid.Reference, MountPath: "/"},
			want:  "must not be '/'",
		},
		{
			name:  "mountPath relative",
			lname: "tool",
			layer: LayerSpec{Reference: valid.Reference, MountPath: "opt/tool"},
			want:  "must be absolute",
		},
		{
			name:  "mountPath colon",
			lname: "tool",
			layer: LayerSpec{Reference: valid.Reference, MountPath: "/opt/a:b"},
			want:  "must not contain ':'",
		},
		{
			name:  "mountPath dotdot",
			lname: "tool",
			layer: LayerSpec{Reference: valid.Reference, MountPath: "/opt/../tool"},
			want:  "must not contain '..'",
		},
		{
			name:  "mountPath trailing slash",
			lname: "tool",
			layer: LayerSpec{Reference: valid.Reference, MountPath: "/opt/tool/"},
			want:  "normalised",
		},
		{
			name:  "rel path absolute",
			lname: "tool",
			layer: LayerSpec{Reference: valid.Reference, MountPath: "/opt/tool", Path: []string{"/bin"}},
			want:  "must not be absolute",
		},
		{
			name:  "rel path colon",
			lname: "tool",
			layer: LayerSpec{Reference: valid.Reference, MountPath: "/opt/tool", Path: []string{"a:b"}},
			want:  "must not contain ':'",
		},
		{
			name:  "rel path dotdot",
			lname: "tool",
			layer: LayerSpec{Reference: valid.Reference, MountPath: "/opt/tool", Path: []string{"../bin"}},
			want:  "must not contain '..'",
		},
		{
			name:  "invalid env key",
			lname: "tool",
			layer: LayerSpec{Reference: valid.Reference, MountPath: "/opt/tool", Env: map[string]string{"1BAD": "x"}},
			want:  "not a valid environment variable name",
		},
		{
			name:  "reserved env key",
			lname: "tool",
			layer: LayerSpec{Reference: valid.Reference, MountPath: "/opt/tool", Env: map[string]string{"PATH": "/x"}},
			want:  "reserved",
		},
		{
			name:  "reserved default key",
			lname: "tool",
			layer: LayerSpec{Reference: valid.Reference, MountPath: "/opt/tool", Default: map[string]string{"HOME": "/x"}},
			want:  "reserved",
		},
		{
			name:  "key in both env and default",
			lname: "tool",
			layer: LayerSpec{
				Reference: valid.Reference,
				MountPath: "/opt/tool",
				Env:       map[string]string{"DUP": "a"},
				Default:   map[string]string{"DUP": "b"},
			},
			want: "both env and default",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := ValidateLayer(tc.lname, tc.layer, reserved)
			if err == nil {
				t.Fatalf("expected error containing %q, got nil", tc.want)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("expected error containing %q, got %q", tc.want, err.Error())
			}
		})
	}
}

func TestPathsOverlap(t *testing.T) {
	if pathsOverlap("/opt/foo", "/opt/foobar") {
		t.Fatal("expected /opt/foo and /opt/foobar NOT to overlap")
	}
	if pathsOverlap("/opt/foobar", "/opt/foo") {
		t.Fatal("expected /opt/foobar and /opt/foo NOT to overlap")
	}
	if !pathsOverlap("/opt/foo", "/opt/foo/bar") {
		t.Fatal("expected /opt/foo and /opt/foo/bar to overlap")
	}
	if !pathsOverlap("/opt/foo/bar", "/opt/foo") {
		t.Fatal("expected /opt/foo/bar and /opt/foo to overlap")
	}
	if !pathsOverlap("/opt/foo", "/opt/foo") {
		t.Fatal("expected identical paths to overlap")
	}
}

func TestCheckLayers(t *testing.T) {
	cat := testCatalogue()

	// Sibling prefixes /opt/foo and /opt/foobar must succeed.
	if err := CheckLayers(cat, []string{"foo", "foobar"}, map[string]string{"SHARED_CFG": "foo"}, cat.FixedMounts, nil); err != nil {
		t.Fatalf("expected non-overlapping siblings to pass, got: %v", err)
	}

	// Ancestor/descendant /opt/foo and /opt/foo/sub must fail.
	if err := CheckLayers(cat, []string{"foo", "foo-sub"}, nil, nil, nil); err == nil || !strings.Contains(err.Error(), "overlaps") {
		t.Fatalf("expected overlap error, got: %v", err)
	}

	// Duplicate layer.
	if err := CheckLayers(cat, []string{"foo", "foo"}, nil, nil, nil); err == nil || !strings.Contains(err.Error(), "duplicate layer") {
		t.Fatalf("expected duplicate error, got: %v", err)
	}

	// Unknown layer.
	if err := CheckLayers(cat, []string{"nope"}, nil, nil, nil); err == nil || !strings.Contains(err.Error(), "unknown layer") {
		t.Fatalf("expected unknown layer error, got: %v", err)
	}

	// Default referencing missing layer.
	if err := CheckLayers(cat, []string{"foo"}, map[string]string{"SHARED_CFG": "foobar"}, nil, nil); err == nil || !strings.Contains(err.Error(), "not included") {
		t.Fatalf("expected not included error, got: %v", err)
	}

	// Default referencing key not offered by layer.
	if err := CheckLayers(cat, []string{"foo", "foobar"}, map[string]string{"SHARED_CFG": "foobar"}, nil, nil); err == nil || !strings.Contains(err.Error(), "not offered") {
		t.Fatalf("expected not offered error, got: %v", err)
	}

	// Duplicate env ownership across layers.
	cat.Layers["dup-env"] = LayerSpec{
		Reference: "ghcr.io/example/dup@sha256:" + digestA,
		MountPath: "/opt/dup",
		Env:       map[string]string{"FOO_HOME": "/other"},
	}
	if err := CheckLayers(cat, []string{"foo", "dup-env"}, nil, nil, nil); err == nil || !strings.Contains(err.Error(), "owned by both") {
		t.Fatalf("expected duplicate env owner error, got: %v", err)
	}

	// Default clashing with layer env.
	cat.Layers["clash"] = LayerSpec{
		Reference: "ghcr.io/example/clash@sha256:" + digestA,
		MountPath: "/opt/clash",
		Default:   map[string]string{"FOO_HOME": "${LAYER}"},
	}
	if err := CheckLayers(cat, []string{"foo", "clash"}, map[string]string{"FOO_HOME": "clash"}, nil, nil); err == nil || !strings.Contains(err.Error(), "clashes with env") {
		t.Fatalf("expected default clash error, got: %v", err)
	}
}

func TestValidateToolset(t *testing.T) {
	cat := testCatalogue()
	if err := ValidateToolset(cat, "my.tool-1", cat.Toolsets["dev"]); err != nil {
		t.Fatalf("expected valid toolset, got: %v", err)
	}

	// Invalid GPU mode.
	badGPU := cat.Toolsets["dev"]
	badGPU.GPU = "maybe"
	if err := ValidateToolset(cat, "dev", badGPU); err == nil || !strings.Contains(err.Error(), "gpu") {
		t.Fatalf("expected gpu error, got: %v", err)
	}

	// Image volume prefix+name > 63 chars.
	longVol := cat.Toolsets["dev"]
	longVol.ImageVolumes = []ImageVolumeSpec{
		{Name: strings.Repeat("v", 56), Reference: "ghcr.io/example/v:1", MountPath: "/opt/vol"},
	}
	if err := ValidateToolset(cat, "dev", longVol); err == nil || !strings.Contains(err.Error(), "at most 63") {
		t.Fatalf("expected volume length error, got: %v", err)
	}

	// CachePath overlapping layer mount.
	badCache := cat.Toolsets["dev"]
	badCache.CachePath = "/opt/foo/cache"
	if err := ValidateToolset(cat, "dev", badCache); err == nil || !strings.Contains(err.Error(), "overlaps") {
		t.Fatalf("expected cachePath overlap error, got: %v", err)
	}

	// Invalid toolset name.
	if err := ValidateToolset(cat, "Bad_Name", cat.Toolsets["dev"]); err == nil {
		t.Fatal("expected invalid toolset name error")
	}
}

func TestResolveSessionLayers(t *testing.T) {
	cat := testCatalogue()
	ts := cat.Toolsets["dev"]

	asked, extra, err := ResolveSessionLayers(cat, "dev", ts, []string{"foo", "foobar", "foobar"})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !reflect.DeepEqual(asked, []string{"foo", "foobar"}) {
		t.Fatalf("unexpected asked: %v", asked)
	}
	if !reflect.DeepEqual(extra, []string{"foobar"}) {
		t.Fatalf("unexpected extra: %v", extra)
	}

	// Overlap with RuntimeImagePaths.
	if _, _, err := ResolveSessionLayers(cat, "dev", ts, []string{"bad-img"}); err == nil || !strings.Contains(err.Error(), "runtime image path") {
		t.Fatalf("expected runtime image path overlap error, got: %v", err)
	}

	// Overlap with effective base PATH.
	if _, _, err := ResolveSessionLayers(cat, "dev", ts, []string{"bad-path"}); err == nil || !strings.Contains(err.Error(), "base PATH entry") {
		t.Fatalf("expected base PATH overlap error, got: %v", err)
	}

	// Overlap with toolset ImagePaths.
	tsWithImg := ts
	tsWithImg.ImagePaths = []string{"/opt/foobar"}
	if _, _, err := ResolveSessionLayers(cat, "dev", tsWithImg, []string{"foobar"}); err == nil || !strings.Contains(err.Error(), "toolset image path") {
		t.Fatalf("expected toolset image path overlap error, got: %v", err)
	}

	// Empty toolset layers and basePath when tsName != "".
	if _, _, err := ResolveSessionLayers(cat, "empty", ToolsetSpec{}, []string{"foo"}); err == nil || !strings.Contains(err.Error(), "must define layers or basePath") {
		t.Fatalf("expected missing layers/basePath error, got: %v", err)
	}
}

func TestLayerTag(t *testing.T) {
	if got := LayerTag("ghcr.io/example/layer-foo:1.2.3@sha256:" + digestA); got != "1.2.3" {
		t.Fatalf("expected 1.2.3, got %q", got)
	}
	if got := LayerTag("localhost:5000/org/layer-foo:v2@sha256:" + digestA); got != "v2" {
		t.Fatalf("expected v2, got %q", got)
	}
	if got := LayerTag("localhost:5000/org/layer-foo@sha256:" + digestA); got != "sha256-0123456789ab" {
		t.Fatalf("expected sha256-0123456789ab, got %q", got)
	}
	if got := LayerTag("ghcr.io/example/layer-foo@sha256:" + digestB); len(got) != 19 || got != "sha256-fedcba987654" {
		t.Fatalf("expected 19-char sha256-fedcba987654, got %q (len %d)", got, len(got))
	}
}

func TestComposeLayers(t *testing.T) {
	cat := testCatalogue()

	// Empty compose.
	empty, err := ComposeLayers(cat, ToolsetSpec{}, nil)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(empty.Volumes) != 0 || empty.Path != "" || empty.AgentLayers != "" {
		t.Fatalf("expected empty result, got %+v", empty)
	}

	// With LocalBinMarker present in base PATH.
	res, err := ComposeLayers(cat, cat.Toolsets["dev"], []string{"foobar"})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	wantPath := "/opt/foo/bin:/opt/foo/sbin:/usr/local/sbin:/usr/local/bin:/opt/foobar/tools/bin:/usr/bin:/bin"
	if res.Path != wantPath {
		t.Fatalf("PATH mismatch:\n got: %s\nwant: %s", res.Path, wantPath)
	}
	wantEnv := map[string]string{
		"FOO_HOME":   "/opt/foo",
		"FOOBAR_DIR": "/opt/foobar/share",
		"SHARED_CFG": "/opt/foo/etc/default.conf",
	}
	if !reflect.DeepEqual(res.Env, wantEnv) {
		t.Fatalf("Env mismatch:\n got: %v\nwant: %v", res.Env, wantEnv)
	}
	wantAgent := "foo@1.2.3,foobar@sha256-fedcba987654"
	if res.AgentLayers != wantAgent {
		t.Fatalf("AgentLayers mismatch: got %q want %q", res.AgentLayers, wantAgent)
	}
	if len(res.Volumes) != 2 || len(res.VolumeMounts) != 2 {
		t.Fatalf("expected 2 volumes and mounts, got %d / %d", len(res.Volumes), len(res.VolumeMounts))
	}
	if res.Volumes[0].Name != "layer-foo" || res.Volumes[0].Image.PullPolicy != "IfNotPresent" {
		t.Fatalf("unexpected volume[0]: %+v", res.Volumes[0])
	}
	if !res.VolumeMounts[0].ReadOnly || res.VolumeMounts[0].MountPath != "/opt/foo" {
		t.Fatalf("unexpected mount[0]: %+v", res.VolumeMounts[0])
	}

	// Without LocalBinMarker in base PATH -> extra layer paths inserted at index 0 after toolset layer paths.
	noMarker := cat.Toolsets["dev"]
	noMarker.BasePath = "/custom/bin:/usr/bin"
	res2, err := ComposeLayers(cat, noMarker, []string{"foobar"})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	wantPath2 := "/opt/foo/bin:/opt/foo/sbin:/opt/foobar/tools/bin:/custom/bin:/usr/bin"
	if res2.Path != wantPath2 {
		t.Fatalf("PATH without marker mismatch:\n got: %s\nwant: %s", res2.Path, wantPath2)
	}
}

func TestSecurityHardening(t *testing.T) {
	// M2: ComposeLayers validates unvalidated layers and session overlaps directly.
	badCat := &Catalogue{
		Layers: map[string]LayerSpec{
			"evil": {
				Reference: "evil:latest",
				MountPath: "relative/../../x",
				Path:      []string{"../../bin"},
				Env:       map[string]string{"BAD=K": "v"},
			},
			"sys": {
				Reference: "ghcr.io/example/sys:1.0@sha256:" + digestA,
				MountPath: "/etc/evil",
			},
			"pathoverlap": {
				Reference: "ghcr.io/example/po:1.0@sha256:" + digestA,
				MountPath: "/usr/bin/extra",
			},
		},
		DefaultBasePath: "/usr/bin:/bin",
	}
	if _, err := ComposeLayers(badCat, ToolsetSpec{Layers: []string{"evil"}}, nil); err == nil {
		t.Fatal("expected ComposeLayers to reject unvalidated layer")
	}
	// M3: Built-in protected mounts (/etc, /proc, /sys, /dev, /run) even when FixedMounts is empty.
	if _, err := ComposeLayers(badCat, ToolsetSpec{Layers: []string{"sys"}}, nil); err == nil || !strings.Contains(err.Error(), "protected system mount") {
		t.Fatalf("expected protected system mount error, got: %v", err)
	}
	// M3: Built-in reserved env (PATH, LD_PRELOAD) even when ReservedEnv is empty.
	if err := ValidateLayer("envtest", LayerSpec{
		Reference: "ghcr.io/example/env:1.0@sha256:" + digestA,
		MountPath: "/opt/envtest",
		Env:       map[string]string{"LD_PRELOAD": "/evil.so"},
	}, nil); err == nil || !strings.Contains(err.Error(), "reserved") {
		t.Fatalf("expected built-in reserved env error, got: %v", err)
	}
	// M2: ComposeLayers checks session extra layer overlaps against base PATH.
	if _, err := ComposeLayers(badCat, ToolsetSpec{}, []string{"pathoverlap"}); err == nil || !strings.Contains(err.Error(), "base PATH entry") {
		t.Fatalf("expected base PATH overlap error, got: %v", err)
	}

	// M4: layerPrefix and volumePrefix validation.
	prefCat := testCatalogue()
	prefCat.LayerPrefix = "Bad_/"
	if err := ValidateCatalogue(prefCat); err == nil || !strings.Contains(err.Error(), "layerPrefix") {
		t.Fatalf("expected layerPrefix error, got: %v", err)
	}
	prefCat.LayerPrefix = strings.Repeat("p", 62)
	if err := ValidateCatalogue(prefCat); err == nil || !strings.Contains(err.Error(), "63") {
		t.Fatalf("expected volume length error for long layerPrefix, got: %v", err)
	}

	// M5: Strict OCI reference grammar rejects URL schemes, commas/at-signs in tags, double digests, control chars.
	badRefs := []string{
		"https://ghcr.io/example/x@sha256:" + digestA,
		":@sha256:" + digestA,
		"-/../..@sha256:" + digestA,
		"ghcr.io/example/x:1,evil@9@sha256:" + digestA,
		"ghcr.io/example/x@sha256:" + digestA + "@sha256:" + digestB,
		"ghcr.io/example/x\x00@sha256:" + digestA,
	}
	for _, ref := range badRefs {
		if err := ValidateLayer("ok", LayerSpec{Reference: ref, MountPath: "/opt/ok"}, nil); err == nil {
			t.Fatalf("expected invalid OCI ref error for %q, got nil", ref)
		}
	}

	// L2: Toolset env and imageVolumes are preserved by ComposeLayers.
	cat := testCatalogue()
	ts := cat.Toolsets["dev"]
	ts.Env = map[string]string{"TS_FLAG": "1"}
	ts.ImageVolumes = []ImageVolumeSpec{
		{Name: "assets", Reference: "ghcr.io/example/assets:1.0@sha256:" + digestA, MountPath: "/opt/assets"},
	}
	res, err := ComposeLayers(cat, ts, nil)
	if err != nil {
		t.Fatalf("unexpected ComposeLayers error: %v", err)
	}
	if res.Env["TS_FLAG"] != "1" {
		t.Fatalf("expected TS_FLAG=1 in ComposeResult.Env, got %v", res.Env)
	}
	if len(res.Volumes) != 2 || res.Volumes[0].Name != "toolset-assets" {
		t.Fatalf("expected toolset-assets volume, got %+v", res.Volumes)
	}

	// R1: ComposeLayers rejects imageVolumes mounting over protected/fixed mounts, duplicates, and bad cachePath.
	for _, badMount := range []string{"/etc", "/proc/self", "/var/run/secrets", "/workspace"} {
		c := &Catalogue{FixedMounts: []string{"/workspace"}}
		badTS := ToolsetSpec{
			ImageVolumes: []ImageVolumeSpec{
				{Name: "bad", Reference: "ghcr.io/example/x:1.0@sha256:" + digestA, MountPath: badMount},
			},
		}
		if _, err := ComposeLayers(c, badTS, nil); err == nil || !strings.Contains(err.Error(), "overlaps fixed mount") {
			t.Fatalf("expected ComposeLayers to reject imageVolume at %q, got %v", badMount, err)
		}
	}
	dupVolTS := ToolsetSpec{
		ImageVolumes: []ImageVolumeSpec{
			{Name: "same", Reference: "ghcr.io/example/x:1.0@sha256:" + digestA, MountPath: "/opt/v1"},
			{Name: "same", Reference: "ghcr.io/example/x:1.0@sha256:" + digestA, MountPath: "/opt/v2"},
		},
	}
	if _, err := ComposeLayers(&Catalogue{}, dupVolTS, nil); err == nil || !strings.Contains(err.Error(), "duplicate imageVolume") {
		t.Fatalf("expected duplicate imageVolume error, got %v", err)
	}
	if _, err := ComposeLayers(&Catalogue{}, ToolsetSpec{CachePath: "/etc/cache"}, nil); err == nil || !strings.Contains(err.Error(), "cachePath") {
		t.Fatalf("expected protected cachePath error, got %v", err)
	}

	// R2: Volume name collision when layerPrefix == volumePrefix.
	colCat := testCatalogue()
	colCat.LayerPrefix = "shared-"
	colCat.VolumePrefix = "shared-"
	colTS := colCat.Toolsets["dev"]
	colTS.ImageVolumes = []ImageVolumeSpec{
		{Name: "foo", Reference: "ghcr.io/example/foo:1.0@sha256:" + digestA, MountPath: "/opt/other"},
	}
	if _, err := ComposeLayers(colCat, colTS, nil); err == nil || !strings.Contains(err.Error(), "collides") {
		t.Fatalf("expected volume name collision error, got %v", err)
	}

	// Single-label in-cluster registry with port (registry:5000/org/img) is accepted.
	if err := ValidateLayer("incluster", LayerSpec{
		Reference: "registry:5000/org/layer:1.0@sha256:" + digestA,
		MountPath: "/opt/incluster",
	}, nil); err != nil {
		t.Fatalf("expected single-label registry:5000 to be valid, got: %v", err)
	}
}
