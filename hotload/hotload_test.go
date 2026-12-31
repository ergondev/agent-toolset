package hotload

import (
	"archive/tar"
	"compress/gzip"
	"errors"
	"os"
	"path/filepath"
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
	// Plan-only Resolve is not backed by POSIX staging, so Atomic must be false and DisruptsExisting true.
	if plan.Atomic || !plan.DisruptsExisting {
		t.Fatalf("plan-only Resolve must report atomic=false disruptsExisting=true, got atomic=%v disrupts=%v", plan.Atomic, plan.DisruptsExisting)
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
		AttachedLayers: []string{"jq@sha256:" + digestB},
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

func TestResolveIdempotentVerifiesMountedDigest(t *testing.T) {
	cat := sampleCatalogue()

	// Base layer already attached WITH matching mounted digest.
	plan, err := Resolve(Request{
		Catalogue:       cat,
		ToolsetName:     "base",
		AttachedDigests: map[string]string{"cli": "sha256:" + digestA},
		Package:         "cli",
	})
	if err != nil {
		t.Fatalf("expected idempotent success for cli with matching digest, got %v", err)
	}
	if plan.Status != StatusAlreadyAttached || !plan.Idempotent {
		t.Fatalf("expected already_attached idempotent plan, got %+v", plan)
	}
	if len(plan.EnvDelta) != 0 || len(plan.PathEntries) != 0 || plan.Volume != nil {
		t.Fatalf("idempotent plan must not emit new mounts or deltas: %+v", plan)
	}

	// Session extra layer already attached using name@sha256:... syntax.
	plan2, err := Resolve(Request{
		Catalogue:      cat,
		ToolsetName:    "base",
		AttachedLayers: []string{"jq@sha256:" + digestB},
		Package:        "jq",
	})
	if err != nil {
		t.Fatalf("expected idempotent success for jq with matching digest, got %v", err)
	}
	if plan2.Status != StatusAlreadyAttached || !plan2.Idempotent {
		t.Fatalf("expected already_attached for jq, got %+v", plan2)
	}

	// Missing mounted digest MUST fail closed (never blindly return already_attached).
	_, err = Resolve(Request{
		Catalogue:      cat,
		ToolsetName:    "base",
		AttachedLayers: []string{"jq"},
		Package:        "jq",
	})
	if !errors.Is(err, ErrDigestConflict) {
		t.Fatalf("expected ErrDigestConflict when attached digest is omitted, got %v", err)
	}

	// Re-pinned catalogue digest MUST fail closed with ErrDigestConflict.
	repinned := sampleCatalogue()
	l := repinned.Layers["jq"]
	l.Reference = "ghcr.io/example/layer-jq:1.8@sha256:" + digestC
	repinned.Layers["jq"] = l
	_, err = Resolve(Request{
		Catalogue:      repinned,
		ToolsetName:    "base",
		AttachedLayers: []string{"jq@sha256:" + digestB},
		Package:        "jq",
	})
	if !errors.Is(err, ErrDigestConflict) {
		t.Fatalf("expected ErrDigestConflict when catalogue re-pins attached package, got %v", err)
	}

	// Caller-supplied mismatched ExpectedDigest on already-attached layer fails closed.
	_, err = Resolve(Request{
		Catalogue:      cat,
		ToolsetName:    "base",
		AttachedLayers: []string{"jq@sha256:" + digestB},
		Package:        "jq",
		ExpectedDigest: "sha256:" + digestC,
	})
	if !errors.Is(err, ErrDigestMismatch) {
		t.Fatalf("expected ErrDigestMismatch on already-attached digest mismatch, got %v", err)
	}
}

func TestResolveInjectionAndProtectedPaths(t *testing.T) {
	badPaths := []string{
		"/opt/../etc",
		"/etc/x",
		"/opt/a:b",
		"/opt/$(id)",
		"/opt/${LAYER}",
		"/var/run/x",
		"/root",
		"/home",
		"/var/lib/kubelet",
		"/lib64",
		"/usr",
	}
	for _, mp := range badPaths {
		c := &mountspec.Catalogue{
			DefaultBasePath: "/usr/local/bin:/usr/bin:/bin",
			Layers: map[string]mountspec.LayerSpec{
				"x": {
					Reference: "ghcr.io/e/x@sha256:" + digestA,
					MountPath: mp,
					Env:       map[string]string{"X": "${LAYER}/y"},
				},
			},
		}
		if _, err := Resolve(Request{Catalogue: c, Package: "x"}); err == nil {
			t.Errorf("expected mountPath %q to be rejected, but it succeeded", mp)
		}
	}

	badEnvKeys := []string{"PATH", "LD_PRELOAD", "BASH_ENV", "NODE_OPTIONS", "HOME", "FILEDECK_X"}
	for _, k := range badEnvKeys {
		c := &mountspec.Catalogue{
			ReservedEnv: []string{"FILEDECK_*"},
			Layers: map[string]mountspec.LayerSpec{
				"x": {
					Reference: "ghcr.io/e/x@sha256:" + digestA,
					MountPath: "/opt/x",
					Env:       map[string]string{k: "v"},
				},
			},
		}
		if _, err := Resolve(Request{Catalogue: c, Package: "x"}); err == nil {
			t.Errorf("expected reserved env key %q to be rejected, but it succeeded", k)
		}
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

func makeTestTarGz(t *testing.T, files map[string]string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "layer.tar.gz")
	f, err := os.Create(p)
	if err != nil {
		t.Fatal(err)
	}
	gw := gzip.NewWriter(f)
	tw := tar.NewWriter(gw)
	for name, body := range files {
		hdr := &tar.Header{
			Name:     name,
			Mode:     0o755,
			Size:     int64(len(body)),
			Typeflag: tar.TypeReg,
		}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write([]byte(body)); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestStageAndActivateMidTurnChaosE2E09(t *testing.T) {
	// Create real tar.gz payloads for jq v1 and jq v2, and a real directory payload for yq.
	jqV1Tar := makeTestTarGz(t, map[string]string{
		"bin/jq": "#!/bin/sh\necho jq-v1\n",
	})
	jqV1Digest, err := HashFile(jqV1Tar)
	if err != nil {
		t.Fatal(err)
	}

	jqV2Tar := makeTestTarGz(t, map[string]string{
		"bin/jq": "#!/bin/sh\necho jq-v2\n",
	})
	jqV2Digest, err := HashFile(jqV2Tar)
	if err != nil {
		t.Fatal(err)
	}

	yqSrcDir := filepath.Join(t.TempDir(), "yq-src")
	if err := os.MkdirAll(filepath.Join(yqSrcDir, "bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(yqSrcDir, "bin", "yq"), []byte("#!/bin/sh\necho yq-v4\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	yqDigest, err := HashDir(yqSrcDir)
	if err != nil {
		t.Fatal(err)
	}

	cat := &mountspec.Catalogue{
		Layers: map[string]mountspec.LayerSpec{
			"cli": {
				Reference: "ghcr.io/example/layer-cli:1.0.0@sha256:" + digestA,
				MountPath: "/opt/cli",
				Path:      []string{"bin"},
				Env:       map[string]string{"CLI_HOME": "${LAYER}"},
			},
			"jq": {
				Reference: "ghcr.io/example/layer-jq:1.7.1@" + jqV1Digest,
				MountPath: "/opt/jq",
				Path:      []string{"bin"},
				Env:       map[string]string{"JQ_ROOT": "${LAYER}"},
			},
			"yq": {
				Reference: "ghcr.io/example/layer-yq:4.0.0@" + yqDigest,
				MountPath: "/opt/yq",
				Path:      []string{"bin"},
				Env:       map[string]string{"YQ_ROOT": "${LAYER}"},
			},
		},
		Toolsets: map[string]mountspec.ToolsetSpec{
			"base": {
				Layers:   []string{"cli"},
				BasePath: "/usr/local/bin:/usr/bin:/bin",
			},
		},
	}

	stagingDir := filepath.Join(t.TempDir(), "staging")

	// 1. Tampered archive digest fails closed before touching stagingDir.
	_, err = StageAndActivate(StageRequest{
		Request:    Request{Catalogue: cat, ToolsetName: "base", Package: "jq"},
		StagingDir: stagingDir,
		LayerTar:   jqV2Tar, // does not match jqV1Digest!
	})
	if !errors.Is(err, ErrDigestMismatch) {
		t.Fatalf("expected ErrDigestMismatch for tampered tar, got %v", err)
	}

	// 2. Real mid-turn staging and atomic activation of jq v1.
	plan, err := StageAndActivate(StageRequest{
		Request:    Request{Catalogue: cat, ToolsetName: "base", Package: "jq"},
		StagingDir: stagingDir,
		LayerTar:   jqV1Tar,
	})
	if err != nil {
		t.Fatalf("StageAndActivate jq v1 failed: %v", err)
	}
	if plan.Status != StatusAdded || !plan.Atomic || plan.DisruptsExisting {
		t.Fatalf("expected atomic non-disruptive added plan, got %+v", plan)
	}
	wantTarget := "../layers/" + strings.TrimPrefix(jqV1Digest, "sha256:")
	gotTarget, err := os.Readlink(plan.ActiveLink)
	if err != nil || gotTarget != wantTarget {
		t.Fatalf("active symlink mismatch: got %q (err=%v), want %q", gotTarget, err, wantTarget)
	}
	gotBin, err := os.ReadFile(filepath.Join(plan.ActiveLink, "bin", "jq"))
	if err != nil || !strings.Contains(string(gotBin), "jq-v1") {
		t.Fatalf("staged jq binary mismatch: %q (err=%v)", string(gotBin), err)
	}
	envBytes, err := os.ReadFile(plan.EnvFile)
	if err != nil {
		t.Fatalf("read env.d file: %v", err)
	}
	if !strings.Contains(string(envBytes), "export JQ_ROOT='"+plan.ActiveLink+"'") {
		t.Fatalf("unexpected env.d contents:\n%s", string(envBytes))
	}

	// 3. Re-running with same digest is idempotent and atomic.
	planIdem, err := StageAndActivate(StageRequest{
		Request:    Request{Catalogue: cat, ToolsetName: "base", Package: "jq"},
		StagingDir: stagingDir,
		LayerTar:   jqV1Tar,
	})
	if err != nil {
		t.Fatalf("idempotent StageAndActivate failed: %v", err)
	}
	if planIdem.Status != StatusAlreadyAttached || !planIdem.Idempotent || !planIdem.Atomic || planIdem.DisruptsExisting {
		t.Fatalf("unexpected idempotent staged plan: %+v", planIdem)
	}

	// 4. Add a second package (yq) via LayerDir without disrupting jq.
	planYQ, err := StageAndActivate(StageRequest{
		Request:    Request{Catalogue: cat, ToolsetName: "base", Package: "yq"},
		StagingDir: stagingDir,
		LayerDir:   yqSrcDir,
	})
	if err != nil {
		t.Fatalf("StageAndActivate yq dir failed: %v", err)
	}
	if planYQ.Status != StatusAdded || !planYQ.Atomic || planYQ.DisruptsExisting {
		t.Fatalf("unexpected yq staged plan: %+v", planYQ)
	}
	// Verify jq symlink is untouched.
	gotTargetAfterYQ, err := os.Readlink(plan.ActiveLink)
	if err != nil || gotTargetAfterYQ != wantTarget {
		t.Fatalf("jq symlink disrupted after adding yq: %q (err=%v)", gotTargetAfterYQ, err)
	}

	// 5. Re-pin jq to v2 in catalogue: without AllowUpgrade it MUST fail closed with ErrDigestConflict.
	jqLayer := cat.Layers["jq"]
	jqLayer.Reference = "ghcr.io/example/layer-jq:1.8.0@" + jqV2Digest
	cat.Layers["jq"] = jqLayer

	_, err = StageAndActivate(StageRequest{
		Request:    Request{Catalogue: cat, ToolsetName: "base", Package: "jq"},
		StagingDir: stagingDir,
		LayerTar:   jqV2Tar,
	})
	if !errors.Is(err, ErrDigestConflict) {
		t.Fatalf("expected ErrDigestConflict on re-pinned staged package without AllowUpgrade, got %v", err)
	}
	// Active symlink must still point to v1.
	gotTargetStillV1, _ := os.Readlink(plan.ActiveLink)
	if gotTargetStillV1 != wantTarget {
		t.Fatalf("failed upgrade mutated active symlink: got %q want %q", gotTargetStillV1, wantTarget)
	}

	// 6. With AllowUpgrade=true, atomically flip symlink and env file to v2.
	planUpgraded, err := StageAndActivate(StageRequest{
		Request:      Request{Catalogue: cat, ToolsetName: "base", Package: "jq"},
		StagingDir:   stagingDir,
		LayerTar:     jqV2Tar,
		AllowUpgrade: true,
	})
	if err != nil {
		t.Fatalf("AllowUpgrade StageAndActivate failed: %v", err)
	}
	if planUpgraded.Status != StatusUpgraded || planUpgraded.PreviousDigest != jqV1Digest || planUpgraded.Digest != jqV2Digest || !planUpgraded.Atomic || planUpgraded.DisruptsExisting {
		t.Fatalf("unexpected upgraded plan: %+v", planUpgraded)
	}
	gotBinV2, err := os.ReadFile(filepath.Join(planUpgraded.ActiveLink, "bin", "jq"))
	if err != nil || !strings.Contains(string(gotBinV2), "jq-v2") {
		t.Fatalf("upgraded jq binary mismatch: %q (err=%v)", string(gotBinV2), err)
	}
}

func TestStageRejectsTarTraversal(t *testing.T) {
	badTar := makeTestTarGz(t, map[string]string{
		"../escape.txt": "pwned",
	})
	badDigest, err := HashFile(badTar)
	if err != nil {
		t.Fatal(err)
	}
	cat := &mountspec.Catalogue{
		Layers: map[string]mountspec.LayerSpec{
			"evil": {
				Reference: "ghcr.io/example/evil@" + badDigest,
				MountPath: "/opt/evil",
			},
		},
	}
	_, err = StageAndActivate(StageRequest{
		Request:    Request{Catalogue: cat, Package: "evil"},
		StagingDir: t.TempDir(),
		LayerTar:   badTar,
	})
	if err == nil || !strings.Contains(err.Error(), "unsafe archive path") {
		t.Fatalf("expected unsafe archive path error, got %v", err)
	}
}
