package hotload

import (
	"errors"
	"strings"
	"testing"

	"github.com/ergondev/agent-toolset/mountspec"
)

const (
	digestA = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	digestB = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210"
	digestC = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
)

func sampleCatalogue() *mountspec.Catalogue {
	return &mountspec.Catalogue{
		Layers: map[string]mountspec.LayerSpec{
			"cli": {
				Reference: "ghcr.io/example/layer-cli:1.0.0@sha256:" + digestA,
				MountPath: "/opt/cli",
				Path:      []string{"bin"},
				Env:       map[string]string{"CLI_HOME": "${LAYER}"},
			},
			"jq": {
				Reference: "ghcr.io/example/layer-jq:1.7.1@sha256:" + digestB,
				MountPath: "/opt/jq",
				Path:      []string{"bin"},
				Env:       map[string]string{"JQ_ROOT": "${LAYER}"},
			},
			"yq": {
				Reference: "ghcr.io/example/layer-yq:4.0.0@sha256:" + digestC,
				MountPath: "/opt/yq",
				Path:      []string{"bin"},
			},
			"collide-cli": {
				Reference: "ghcr.io/example/layer-collide@sha256:" + digestB,
				MountPath: "/opt/cli/sub",
			},
			"collide-fixed": {
				Reference: "ghcr.io/example/layer-fixed@sha256:" + digestB,
				MountPath: "/workspace/tools",
			},
			"collide-env": {
				Reference: "ghcr.io/example/layer-env@sha256:" + digestB,
				MountPath: "/opt/envclash",
				Env:       map[string]string{"CLI_HOME": "${LAYER}"},
			},
			"collide-runtime": {
				Reference: "ghcr.io/example/layer-rt@sha256:" + digestB,
				MountPath: "/usr/share/tools",
			},
		},
		Toolsets: map[string]mountspec.ToolsetSpec{
			"base": {
				Layers:   []string{"cli"},
				BasePath: "/usr/local/bin:/usr/bin:/bin",
			},
		},
		FixedMounts:       []string{"/workspace"},
		RuntimeImagePaths: []string{"/usr/share"},
	}
}

func TestResolveMidTurnAdd(t *testing.T) {
	cat := sampleCatalogue()
	plan, err := Resolve(Request{
		Catalogue:   cat,
		ToolsetName: "base",
		Package:     "jq",
	})
	if err != nil {
		t.Fatalf("Resolve jq failed: %v", err)
	}
	if plan.Status != StatusAdded || plan.Idempotent {
		t.Fatalf("expected added non-idempotent plan, got status=%q idempotent=%v", plan.Status, plan.Idempotent)
	}
	if !plan.Atomic || plan.DisruptsExisting {
		t.Fatalf("expected atomic non-disruptive plan, got atomic=%v disrupts=%v", plan.Atomic, plan.DisruptsExisting)
	}
	if plan.Digest != "sha256:"+digestB {
		t.Fatalf("unexpected digest: %q", plan.Digest)
	}
	if plan.Volume == nil || plan.VolumeMount == nil || !plan.VolumeMount.ReadOnly {
		t.Fatalf("expected read-only OCI image volume mount, got vol=%+v vm=%+v", plan.Volume, plan.VolumeMount)
	}
	if plan.Volume.Image.PullPolicy != mountspec.PullPolicyIfNotPresent {
		t.Fatalf("unexpected pullPolicy: %q", plan.Volume.Image.PullPolicy)
	}
	if plan.PathDelta != "/opt/jq/bin" {
		t.Fatalf("unexpected PathDelta: %q", plan.PathDelta)
	}
	wantPath := "/opt/cli/bin:/usr/local/bin:/opt/jq/bin:/usr/bin:/bin"
	if plan.ComposedPath != wantPath {
		t.Fatalf("ComposedPath mismatch: got %q want %q", plan.ComposedPath, wantPath)
	}
	if plan.EnvDelta["JQ_ROOT"] != "/opt/jq" {
		t.Fatalf("unexpected EnvDelta: %+v", plan.EnvDelta)
	}
	if _, leaked := plan.EnvDelta["CLI_HOME"]; leaked {
		t.Fatalf("EnvDelta should only contain newly added keys, got %+v", plan.EnvDelta)
	}
	if strings.Join(plan.AlreadyAttached, ",") != "cli" {
		t.Fatalf("AlreadyAttached mutated: %+v", plan.AlreadyAttached)
	}
	if strings.Join(plan.ActiveLayers, ",") != "cli,jq" {
		t.Fatalf("unexpected ActiveLayers: %+v", plan.ActiveLayers)
	}

	// Sequential second add preserves both cli and jq without disrupting them.
	plan2, err := Resolve(Request{
		Catalogue:      cat,
		ToolsetName:    "base",
		AttachedLayers: []string{"jq"},
		Package:        "yq",
	})
	if err != nil {
		t.Fatalf("Resolve yq failed: %v", err)
	}
	wantPath2 := "/opt/cli/bin:/usr/local/bin:/opt/jq/bin:/opt/yq/bin:/usr/bin:/bin"
	if plan2.ComposedPath != wantPath2 {
		t.Fatalf("second ComposedPath mismatch: got %q want %q", plan2.ComposedPath, wantPath2)
	}
	if strings.Join(plan2.AlreadyAttached, ",") != "cli,jq" {
		t.Fatalf("unexpected AlreadyAttached on second add: %+v", plan2.AlreadyAttached)
	}
}

func TestResolveIdempotentWhenAlreadyAttached(t *testing.T) {
	cat := sampleCatalogue()

	// Base layer already attached.
	plan, err := Resolve(Request{
		Catalogue:   cat,
		ToolsetName: "base",
		Package:     "cli",
	})
	if err != nil {
		t.Fatalf("expected idempotent success for cli, got %v", err)
	}
	if plan.Status != StatusAlreadyAttached || !plan.Idempotent {
		t.Fatalf("expected already_attached idempotent plan, got %+v", plan)
	}
	if len(plan.EnvDelta) != 0 || len(plan.PathEntries) != 0 || plan.Volume != nil {
		t.Fatalf("idempotent plan must not emit new mounts or deltas: %+v", plan)
	}

	// Session extra layer already attached.
	plan2, err := Resolve(Request{
		Catalogue:      cat,
		ToolsetName:    "base",
		AttachedLayers: []string{"jq"},
		Package:        "jq",
	})
	if err != nil {
		t.Fatalf("expected idempotent success for jq, got %v", err)
	}
	if plan2.Status != StatusAlreadyAttached || !plan2.Idempotent {
		t.Fatalf("expected already_attached for jq, got %+v", plan2)
	}

	// Still fail-closed if caller supplies mismatched expected digest on already-attached layer.
	_, err = Resolve(Request{
		Catalogue:      cat,
		ToolsetName:    "base",
		AttachedLayers: []string{"jq"},
		Package:        "jq",
		ExpectedDigest: "sha256:" + digestC,
	})
	if !errors.Is(err, ErrDigestMismatch) {
		t.Fatalf("expected ErrDigestMismatch on already-attached digest mismatch, got %v", err)
	}
}

func TestResolveFailureModes(t *testing.T) {
	cat := sampleCatalogue()

	tests := []struct {
		name    string
		req     Request
		wantErr error
	}{
		{
			name:    "unknown package",
			req:     Request{Catalogue: cat, ToolsetName: "base", Package: "nonexistent"},
			wantErr: ErrUnknownPackage,
		},
		{
			name:    "empty package",
			req:     Request{Catalogue: cat, ToolsetName: "base", Package: "   "},
			wantErr: ErrUnknownPackage,
		},
		{
			name: "expected digest mismatch",
			req: Request{
				Catalogue:      cat,
				ToolsetName:    "base",
				Package:        "jq",
				ExpectedDigest: "sha256:" + digestC,
			},
			wantErr: ErrDigestMismatch,
		},
		{
			name: "observed digest mismatch",
			req: Request{
				Catalogue:      cat,
				ToolsetName:    "base",
				Package:        "jq",
				ObservedDigest: "sha256:" + digestA,
			},
			wantErr: ErrDigestMismatch,
		},
		{
			name: "malformed expected digest",
			req: Request{
				Catalogue:      cat,
				ToolsetName:    "base",
				Package:        "jq",
				ExpectedDigest: "sha256:not-valid",
			},
			wantErr: ErrDigestMismatch,
		},
		{
			name: "verifier rejects digest",
			req: Request{
				Catalogue:   cat,
				ToolsetName: "base",
				Package:     "jq",
				VerifyDigest: func(reference, pinnedDigest string) error {
					return errors.New("manifest digest tampered")
				},
			},
			wantErr: ErrDigestMismatch,
		},
		{
			name:    "collision with attached layer",
			req:     Request{Catalogue: cat, ToolsetName: "base", Package: "collide-cli"},
			wantErr: ErrMountCollision,
		},
		{
			name:    "collision with fixed mount",
			req:     Request{Catalogue: cat, ToolsetName: "base", Package: "collide-fixed"},
			wantErr: ErrMountCollision,
		},
		{
			name:    "collision with runtime image path",
			req:     Request{Catalogue: cat, ToolsetName: "base", Package: "collide-runtime"},
			wantErr: ErrMountCollision,
		},
		{
			name:    "env collision with attached layer",
			req:     Request{Catalogue: cat, ToolsetName: "base", Package: "collide-env"},
			wantErr: ErrEnvCollision,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Resolve(tc.req)
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("expected error %v, got %v", tc.wantErr, err)
			}
		})
	}
}
