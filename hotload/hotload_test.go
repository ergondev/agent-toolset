package hotload

import (
	"archive/tar"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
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

type tarEntrySpec struct {
	name     string
	typeflag byte
	mode     int64
	body     string
	linkname string
}

func makeOrderedTarGz(t *testing.T, entries []tarEntrySpec) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "custom.tar.gz")
	f, err := os.Create(p)
	if err != nil {
		t.Fatal(err)
	}
	gw := gzip.NewWriter(f)
	tw := tar.NewWriter(gw)
	for _, e := range entries {
		mode := e.mode
		if mode == 0 {
			mode = 0o755
		}
		hdr := &tar.Header{
			Name:     e.name,
			Mode:     mode,
			Typeflag: e.typeflag,
			Linkname: e.linkname,
			Size:     int64(len(e.body)),
		}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatal(err)
		}
		if len(e.body) > 0 {
			if _, err := tw.Write([]byte(e.body)); err != nil {
				t.Fatal(err)
			}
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

func TestStageRejectsChainedSymlinkTarEscape(t *testing.T) {
	cases := []struct {
		name    string
		entries []tarEntrySpec
		wantSub string
	}{
		{
			name: "parent path traverses existing symlink",
			entries: []tarEntrySpec{
				{name: "sub", typeflag: tar.TypeDir},
				{name: "sub/link", typeflag: tar.TypeSymlink, linkname: ".."},
				{name: "sub/link/escaped.txt", typeflag: tar.TypeReg, body: "pwned"},
			},
			wantSub: "traverses existing symlink",
		},
		{
			name: "chained symlink creates escaping symlink via parent",
			entries: []tarEntrySpec{
				{name: "a", typeflag: tar.TypeDir},
				{name: "a/hop", typeflag: tar.TypeSymlink, linkname: ".."},
				{name: "a/hop/evil", typeflag: tar.TypeSymlink, linkname: "../outside"},
			},
			wantSub: "traverses existing symlink",
		},
		{
			name: "multi-hop symlink escapes root without parent traversal",
			entries: []tarEntrySpec{
				{name: "a", typeflag: tar.TypeDir},
				{name: "a/hop", typeflag: tar.TypeSymlink, linkname: ".."},
				{name: "escape", typeflag: tar.TypeSymlink, linkname: "a/hop/.."},
			},
			wantSub: "escapes layer root",
		},
		{
			name: "symlink loop rejected",
			entries: []tarEntrySpec{
				{name: "loop1", typeflag: tar.TypeSymlink, linkname: "loop2"},
				{name: "loop2", typeflag: tar.TypeSymlink, linkname: "loop1"},
			},
			wantSub: "max symlink hops",
		},
		{
			name: "hardlink rejected",
			entries: []tarEntrySpec{
				{name: "bin/jq", typeflag: tar.TypeReg, body: "ok"},
				{name: "bin/hard", typeflag: tar.TypeLink, linkname: "../outside"},
			},
			wantSub: "hardlink",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tarPath := makeOrderedTarGz(t, tc.entries)
			dig, err := HashFile(tarPath)
			if err != nil {
				t.Fatal(err)
			}
			cat := &mountspec.Catalogue{
				Layers: map[string]mountspec.LayerSpec{
					"evil": {
						Reference: "ghcr.io/example/evil@" + dig,
						MountPath: "/opt/evil",
					},
				},
			}
			stagingDir := t.TempDir()
			_, err = StageAndActivate(StageRequest{
				Request:    Request{Catalogue: cat, Package: "evil"},
				StagingDir: stagingDir,
				LayerTar:   tarPath,
			})
			if err == nil || !strings.Contains(err.Error(), tc.wantSub) {
				t.Fatalf("expected error containing %q, got %v", tc.wantSub, err)
			}
		})
	}
}

func TestStageConcurrentStageAndActivateLock(t *testing.T) {
	jqV1Tar := makeTestTarGz(t, map[string]string{"bin/jq": "v1"})
	jqV1Digest, err := HashFile(jqV1Tar)
	if err != nil {
		t.Fatal(err)
	}
	jqV2Tar := makeTestTarGz(t, map[string]string{"bin/jq": "v2"})
	jqV2Digest, err := HashFile(jqV2Tar)
	if err != nil {
		t.Fatal(err)
	}

	catV1 := &mountspec.Catalogue{
		Layers: map[string]mountspec.LayerSpec{
			"jq": {
				Reference: "ghcr.io/example/jq:1@" + jqV1Digest,
				MountPath: "/opt/jq",
				Path:      []string{"bin"},
			},
		},
	}
	catV2 := &mountspec.Catalogue{
		Layers: map[string]mountspec.LayerSpec{
			"jq": {
				Reference: "ghcr.io/example/jq:2@" + jqV2Digest,
				MountPath: "/opt/jq",
				Path:      []string{"bin"},
			},
		},
	}

	stagingDir := filepath.Join(t.TempDir(), "staging")

	// 1. Concurrent identical adds must serialize cleanly via .stage.lock.
	const workers = 8
	var wg sync.WaitGroup
	errs := make(chan error, workers)
	statuses := make(chan string, workers)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			plan, err := StageAndActivate(StageRequest{
				Request:    Request{Catalogue: catV1, Package: "jq"},
				StagingDir: stagingDir,
				LayerTar:   jqV1Tar,
			})
			if err != nil {
				errs <- err
				return
			}
			statuses <- plan.Status
		}()
	}
	wg.Wait()
	close(errs)
	close(statuses)
	for err := range errs {
		t.Fatalf("concurrent identical StageAndActivate failed: %v", err)
	}
	addedCount := 0
	alreadyCount := 0
	for st := range statuses {
		switch st {
		case StatusAdded:
			addedCount++
		case StatusAlreadyAttached:
			alreadyCount++
		default:
			t.Fatalf("unexpected status %q", st)
		}
	}
	if addedCount != 1 || alreadyCount != workers-1 {
		t.Fatalf("expected 1 added and %d already_attached, got added=%d already=%d", workers-1, addedCount, alreadyCount)
	}

	// 2. Concurrent v1 and v2 (AllowUpgrade=false) must never bypass AllowUpgrade.
	var wg2 sync.WaitGroup
	v2Errs := make(chan error, workers)
	for i := 0; i < workers; i++ {
		wg2.Add(1)
		go func() {
			defer wg2.Done()
			_, err := StageAndActivate(StageRequest{
				Request:      Request{Catalogue: catV2, Package: "jq"},
				StagingDir:   stagingDir,
				LayerTar:     jqV2Tar,
				AllowUpgrade: false,
			})
			v2Errs <- err
		}()
	}
	wg2.Wait()
	close(v2Errs)
	for err := range v2Errs {
		if !errors.Is(err, ErrDigestConflict) {
			t.Fatalf("expected ErrDigestConflict without AllowUpgrade, got %v", err)
		}
	}
	// Verify lock file exists and active symlink still points to v1.
	if _, err := os.Stat(filepath.Join(stagingDir, ".stage.lock")); err != nil {
		t.Fatalf("expected .stage.lock to exist: %v", err)
	}
	gotTarget, err := os.Readlink(filepath.Join(stagingDir, "active", "jq"))
	wantTarget := "../layers/" + strings.TrimPrefix(jqV1Digest, "sha256:")
	if err != nil || gotTarget != wantTarget {
		t.Fatalf("active symlink mutated: got %q (err=%v), want %q", gotTarget, err, wantTarget)
	}
}

func TestStageVerifiesExistingStagedContent(t *testing.T) {
	jqTar := makeTestTarGz(t, map[string]string{"bin/jq": "legit-jq"})
	jqDigest, err := HashFile(jqTar)
	if err != nil {
		t.Fatal(err)
	}
	cat := &mountspec.Catalogue{
		Layers: map[string]mountspec.LayerSpec{
			"jq": {
				Reference: "ghcr.io/example/jq:1@" + jqDigest,
				MountPath: "/opt/jq",
				Path:      []string{"bin"},
			},
		},
	}
	stagingDir := filepath.Join(t.TempDir(), "staging")

	plan, err := StageAndActivate(StageRequest{
		Request:    Request{Catalogue: cat, Package: "jq"},
		StagingDir: stagingDir,
		LayerTar:   jqTar,
	})
	if err != nil {
		t.Fatalf("initial StageAndActivate failed: %v", err)
	}

	// Tamper with staged binary on disk.
	if err := os.WriteFile(filepath.Join(plan.StagedPath, "bin", "jq"), []byte("tampered-jq"), 0o755); err != nil {
		t.Fatal(err)
	}

	// Re-running StageAndActivate MUST fail closed instead of reporting already_attached.
	if _, err := StageAndActivate(StageRequest{
		Request:    Request{Catalogue: cat, Package: "jq"},
		StagingDir: stagingDir,
		LayerTar:   jqTar,
	}); !errors.Is(err, ErrDigestMismatch) {
		t.Fatalf("expected ErrDigestMismatch on tampered staged layer, got %v", err)
	}

	// Removing active symlink and trying to reuse tampered layers/<hex> must ALSO fail closed.
	if err := os.Remove(plan.ActiveLink); err != nil {
		t.Fatal(err)
	}
	if _, err := StageAndActivate(StageRequest{
		Request:    Request{Catalogue: cat, Package: "jq"},
		StagingDir: stagingDir,
		LayerTar:   jqTar,
	}); !errors.Is(err, ErrDigestMismatch) {
		t.Fatalf("expected ErrDigestMismatch when reusing tampered staged layer, got %v", err)
	}
}

func TestStageHealsStaleEnvOnInterruptedUpgrade(t *testing.T) {
	jqV1Tar := makeTestTarGz(t, map[string]string{"bin/jq": "v1"})
	jqV1Digest, err := HashFile(jqV1Tar)
	if err != nil {
		t.Fatal(err)
	}
	jqV2Tar := makeTestTarGz(t, map[string]string{"bin/jq": "v2"})
	jqV2Digest, err := HashFile(jqV2Tar)
	if err != nil {
		t.Fatal(err)
	}

	cat := &mountspec.Catalogue{
		Layers: map[string]mountspec.LayerSpec{
			"jq": {
				Reference: "ghcr.io/example/jq:1@" + jqV1Digest,
				MountPath: "/opt/jq",
				Path:      []string{"bin"},
				Env:       map[string]string{"JQ_VER": "v1"},
			},
		},
	}
	stagingDir := filepath.Join(t.TempDir(), "staging")

	planV1, err := StageAndActivate(StageRequest{
		Request:    Request{Catalogue: cat, Package: "jq"},
		StagingDir: stagingDir,
		LayerTar:   jqV1Tar,
	})
	if err != nil {
		t.Fatal(err)
	}
	v1EnvBytes, err := os.ReadFile(planV1.EnvFile)
	if err != nil {
		t.Fatal(err)
	}

	// Upgrade to v2.
	jqLayer := cat.Layers["jq"]
	jqLayer.Reference = "ghcr.io/example/jq:2@" + jqV2Digest
	jqLayer.Env = map[string]string{"JQ_VER": "v2"}
	cat.Layers["jq"] = jqLayer

	planV2, err := StageAndActivate(StageRequest{
		Request:      Request{Catalogue: cat, Package: "jq"},
		StagingDir:   stagingDir,
		LayerTar:     jqV2Tar,
		AllowUpgrade: true,
	})
	if err != nil {
		t.Fatal(err)
	}

	// Simulate an interrupted upgrade: symlink points to v2, but env.d/jq.env still has v1 contents.
	if err := os.WriteFile(planV2.EnvFile, v1EnvBytes, 0o644); err != nil {
		t.Fatal(err)
	}

	// Retry StageAndActivate for v2: must heal env.d/jq.env atomically before returning idempotent.
	healed, err := StageAndActivate(StageRequest{
		Request:    Request{Catalogue: cat, Package: "jq"},
		StagingDir: stagingDir,
		LayerTar:   jqV2Tar,
	})
	if err != nil {
		t.Fatalf("healing StageAndActivate failed: %v", err)
	}
	if healed.Status != StatusAlreadyAttached || !healed.Idempotent {
		t.Fatalf("expected idempotent healed plan, got %+v", healed)
	}
	gotEnv, err := os.ReadFile(healed.EnvFile)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(gotEnv), jqV2Digest) || !strings.Contains(string(gotEnv), "export JQ_VER='v2'") {
		t.Fatalf("env.d file was not healed after interrupted upgrade:\n%s", string(gotEnv))
	}
}

func writeOCIBlob(t *testing.T, layoutDir string, data []byte) (string, int64) {
	t.Helper()
	sum := sha256.Sum256(data)
	hexStr := hex.EncodeToString(sum[:])
	blobDir := filepath.Join(layoutDir, "blobs", "sha256")
	if err := os.MkdirAll(blobDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(blobDir, hexStr), data, 0o644); err != nil {
		t.Fatal(err)
	}
	return "sha256:" + hexStr, int64(len(data))
}

func makeMultiLayerOCILayout(t *testing.T, layers [][]tarEntrySpec) (layoutDir, manifestDigest, configBlobPath string, layerBlobPaths []string) {
	t.Helper()
	layoutDir = filepath.Join(t.TempDir(), "oci-layout-dir")
	if err := os.MkdirAll(layoutDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(layoutDir, "oci-layout"), []byte(`{"imageLayoutVersion":"1.0.0"}`), 0o644); err != nil {
		t.Fatal(err)
	}

	layerDescs := make([]ociDescriptor, 0, len(layers))
	layerBlobPaths = make([]string, 0, len(layers))
	for _, entries := range layers {
		tarPath := makeOrderedTarGz(t, entries)
		tarBytes, err := os.ReadFile(tarPath)
		if err != nil {
			t.Fatal(err)
		}
		layerDigest, layerSize := writeOCIBlob(t, layoutDir, tarBytes)
		layerBlobPaths = append(layerBlobPaths, filepath.Join(layoutDir, "blobs", "sha256", strings.TrimPrefix(layerDigest, "sha256:")))
		layerDescs = append(layerDescs, ociDescriptor{
			MediaType: "application/vnd.oci.image.layer.v1.tar+gzip",
			Digest:    layerDigest,
			Size:      layerSize,
		})
	}

	configBytes := []byte(`{"architecture":"amd64","os":"linux"}`)
	configDigest, configSize := writeOCIBlob(t, layoutDir, configBytes)
	configBlobPath = filepath.Join(layoutDir, "blobs", "sha256", strings.TrimPrefix(configDigest, "sha256:"))

	manifest := ociManifest{
		SchemaVersion: 2,
		Config: ociDescriptor{
			MediaType: "application/vnd.oci.image.config.v1+json",
			Digest:    configDigest,
			Size:      configSize,
		},
		Layers: layerDescs,
	}
	manifestBytes, err := json.Marshal(manifest)
	if err != nil {
		t.Fatal(err)
	}
	manifestDigest, manifestSize := writeOCIBlob(t, layoutDir, manifestBytes)

	idx := ociIndex{
		SchemaVersion: 2,
		Manifests: []ociDescriptor{
			{
				MediaType: "application/vnd.oci.image.manifest.v1+json",
				Digest:    manifestDigest,
				Size:      manifestSize,
			},
		},
	}
	idxBytes, err := json.Marshal(idx)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(layoutDir, "index.json"), idxBytes, 0o644); err != nil {
		t.Fatal(err)
	}
	return layoutDir, manifestDigest, configBlobPath, layerBlobPaths
}

func TestStageOCILayoutAndCataloguePinEnforcement(t *testing.T) {
	// 1. Valid OCI image layout with manifest + config + layer blob verification.
	ociDir, manifestDigest, configBlobPath, layerBlobPaths := makeMultiLayerOCILayout(t, [][]tarEntrySpec{
		{
			{name: "bin/ripgrep", typeflag: tar.TypeReg, mode: 0o755, body: "#!/bin/sh\necho rg-14\n"},
		},
	})
	cat := &mountspec.Catalogue{
		Layers: map[string]mountspec.LayerSpec{
			"rg": {
				Reference: "ghcr.io/example/layer-rg:14@" + manifestDigest,
				MountPath: "/opt/rg",
				Path:      []string{"bin"},
				Env:       map[string]string{"RG_HOME": "${LAYER}"},
			},
		},
	}
	stagingDir := filepath.Join(t.TempDir(), "staging-oci")
	plan, err := StageAndActivate(StageRequest{
		Request:    Request{Catalogue: cat, Package: "rg"},
		StagingDir: stagingDir,
		LayerDir:   ociDir,
	})
	if err != nil {
		t.Fatalf("OCI layout StageAndActivate failed: %v", err)
	}
	if plan.Status != StatusAdded || plan.Digest != manifestDigest || !plan.Atomic {
		t.Fatalf("unexpected OCI layout plan: %+v", plan)
	}
	gotBin, err := os.ReadFile(filepath.Join(plan.ActiveLink, "bin", "ripgrep"))
	if err != nil || !strings.Contains(string(gotBin), "rg-14") {
		t.Fatalf("unexpected extracted OCI binary: %q (err=%v)", string(gotBin), err)
	}

	// 2. Pre-extracted directory whose HashDir does not match the catalogue pin MUST fail closed (no bypass).
	preDir := filepath.Join(t.TempDir(), "pre-extracted")
	if err := os.MkdirAll(filepath.Join(preDir, "bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(preDir, "bin", "rg"), []byte("pre-extracted-rg"), 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := StageAndActivate(StageRequest{
		Request:    Request{Catalogue: cat, Package: "rg"},
		StagingDir: filepath.Join(t.TempDir(), "staging-pre-mismatch"),
		LayerDir:   preDir,
	}); !errors.Is(err, ErrDigestMismatch) {
		t.Fatalf("expected ErrDigestMismatch for pre-extracted dir not matching catalogue pin, got %v", err)
	}

	// 3. Mismatched catalogue pin against OCI layout MUST fail closed.
	wrongCat := &mountspec.Catalogue{
		Layers: map[string]mountspec.LayerSpec{
			"rg": {
				Reference: "ghcr.io/example/layer-rg:14@sha256:" + digestA,
				MountPath: "/opt/rg",
			},
		},
	}
	if _, err := StageAndActivate(StageRequest{
		Request:    Request{Catalogue: wrongCat, Package: "rg"},
		StagingDir: filepath.Join(t.TempDir(), "staging-oci-wrong-pin"),
		LayerDir:   ociDir,
	}); !errors.Is(err, ErrDigestMismatch) {
		t.Fatalf("expected ErrDigestMismatch for mismatched OCI manifest pin, got %v", err)
	}

	// 4. Tampered config blob inside OCI layout MUST fail closed with ErrDigestMismatch.
	origConfig, err := os.ReadFile(configBlobPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(configBlobPath, []byte(`{"tampered":true}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := StageAndActivate(StageRequest{
		Request:    Request{Catalogue: cat, Package: "rg"},
		StagingDir: filepath.Join(t.TempDir(), "staging-oci-bad-cfg"),
		LayerDir:   ociDir,
	}); !errors.Is(err, ErrDigestMismatch) {
		t.Fatalf("expected ErrDigestMismatch for tampered OCI config blob, got %v", err)
	}
	if err := os.WriteFile(configBlobPath, origConfig, 0o644); err != nil {
		t.Fatal(err)
	}

	// 5. Tampered layer blob inside OCI layout MUST fail closed with ErrDigestMismatch.
	if err := os.WriteFile(layerBlobPaths[0], []byte("corrupted-layer-blob"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := StageAndActivate(StageRequest{
		Request:    Request{Catalogue: cat, Package: "rg"},
		StagingDir: filepath.Join(t.TempDir(), "staging-oci-bad-layer"),
		LayerDir:   ociDir,
	}); !errors.Is(err, ErrDigestMismatch) {
		t.Fatalf("expected ErrDigestMismatch for tampered OCI layer blob, got %v", err)
	}
}

func TestStagePreservesStandardPOSIXModes(t *testing.T) {
	// 1. Directory payload containing 0555 dir, 0775 dir, and 0664 file.
	srcDir := filepath.Join(t.TempDir(), "mode-src")
	t.Cleanup(func() { _ = removeAllWritable(srcDir) })

	roDir := filepath.Join(srcDir, "ro-dir")
	grpDir := filepath.Join(srcDir, "grp-dir")
	if err := os.MkdirAll(roDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(grpDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(roDir, "config.txt"), []byte("readonly-child\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Join(roDir, "config.txt"), 0o664); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(grpDir, "data.txt"), []byte("group-writable\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Join(grpDir, "data.txt"), 0o664); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(grpDir, 0o775); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(roDir, 0o555); err != nil {
		t.Fatal(err)
	}

	dirDigest, err := HashDir(srcDir)
	if err != nil {
		t.Fatalf("HashDir on 0555/0775/0664 tree failed: %v", err)
	}

	cat := &mountspec.Catalogue{
		Layers: map[string]mountspec.LayerSpec{
			"modes-dir": {
				Reference: "ghcr.io/example/modes-dir:1@" + dirDigest,
				MountPath: "/opt/modes-dir",
			},
		},
	}
	stagingDir := filepath.Join(t.TempDir(), "staging-modes")
	t.Cleanup(func() { _ = removeAllWritable(stagingDir) })

	plan, err := StageAndActivate(StageRequest{
		Request:    Request{Catalogue: cat, Package: "modes-dir"},
		StagingDir: stagingDir,
		LayerDir:   srcDir,
	})
	if err != nil {
		t.Fatalf("StageAndActivate directory payload with 0555/0775/0664 modes failed: %v", err)
	}

	checkPerm := func(p string, want os.FileMode) {
		t.Helper()
		fi, err := os.Lstat(p)
		if err != nil {
			t.Fatalf("lstat %q: %v", p, err)
		}
		if fi.Mode().Perm() != want {
			t.Fatalf("mode mismatch for %q: got %04o, want %04o", p, fi.Mode().Perm(), want)
		}
	}
	checkPerm(filepath.Join(plan.StagedPath, "ro-dir"), 0o555)
	checkPerm(filepath.Join(plan.StagedPath, "grp-dir"), 0o775)
	checkPerm(filepath.Join(plan.StagedPath, "ro-dir", "config.txt"), 0o664)
	checkPerm(filepath.Join(plan.StagedPath, "grp-dir", "data.txt"), 0o664)

	// Idempotent re-run must also succeed.
	plan2, err := StageAndActivate(StageRequest{
		Request:    Request{Catalogue: cat, Package: "modes-dir"},
		StagingDir: stagingDir,
		LayerDir:   srcDir,
	})
	if err != nil || plan2.Status != StatusAlreadyAttached {
		t.Fatalf("idempotent StageAndActivate for 0555/0775/0664 dir failed: plan=%+v err=%v", plan2, err)
	}

	// 2. Tar.gz payload containing 0555 dir, 0775 dir, and 0664 file.
	modeTar := makeOrderedTarGz(t, []tarEntrySpec{
		{name: "ro-dir", typeflag: tar.TypeDir, mode: 0o555},
		{name: "ro-dir/config.txt", typeflag: tar.TypeReg, mode: 0o664, body: "tar-readonly-child\n"},
		{name: "grp-dir", typeflag: tar.TypeDir, mode: 0o775},
		{name: "grp-dir/data.txt", typeflag: tar.TypeReg, mode: 0o664, body: "tar-group-writable\n"},
	})
	tarDigest, err := HashFile(modeTar)
	if err != nil {
		t.Fatal(err)
	}
	catTar := &mountspec.Catalogue{
		Layers: map[string]mountspec.LayerSpec{
			"modes-tar": {
				Reference: "ghcr.io/example/modes-tar:1@" + tarDigest,
				MountPath: "/opt/modes-tar",
			},
		},
	}
	stagingDirTar := filepath.Join(t.TempDir(), "staging-modes-tar")
	t.Cleanup(func() { _ = removeAllWritable(stagingDirTar) })
	planTar, err := StageAndActivate(StageRequest{
		Request:    Request{Catalogue: catTar, Package: "modes-tar"},
		StagingDir: stagingDirTar,
		LayerTar:   modeTar,
	})
	if err != nil {
		t.Fatalf("StageAndActivate tar payload with 0555/0775/0664 modes failed: %v", err)
	}
	checkPerm(filepath.Join(planTar.StagedPath, "ro-dir"), 0o555)
	checkPerm(filepath.Join(planTar.StagedPath, "grp-dir"), 0o775)
	checkPerm(filepath.Join(planTar.StagedPath, "ro-dir", "config.txt"), 0o664)
	checkPerm(filepath.Join(planTar.StagedPath, "grp-dir", "data.txt"), 0o664)
}

func TestStageMultiLayerOCIWhiteouts(t *testing.T) {
	ociDir, manifestDigest, _, _ := makeMultiLayerOCILayout(t, [][]tarEntrySpec{
		// Lower layer: files to keep, delete via file whiteout, replace via opaque dir whiteout,
		// and a read-only directory whose child is whited out in the upper layer.
		{
			{name: "bin", typeflag: tar.TypeDir, mode: 0o755},
			{name: "bin/keep", typeflag: tar.TypeReg, mode: 0o755, body: "keep-me\n"},
			{name: "bin/delete-me", typeflag: tar.TypeReg, mode: 0o755, body: "remove-me\n"},
			{name: "conf", typeflag: tar.TypeDir, mode: 0o755},
			{name: "conf/old1.txt", typeflag: tar.TypeReg, mode: 0o644, body: "old1\n"},
			{name: "conf/old2.txt", typeflag: tar.TypeReg, mode: 0o644, body: "old2\n"},
			{name: "conf/sub", typeflag: tar.TypeDir, mode: 0o755},
			{name: "conf/sub/nested.txt", typeflag: tar.TypeReg, mode: 0o644, body: "nested\n"},
			{name: "readonly", typeflag: tar.TypeDir, mode: 0o555},
			{name: "readonly/old.txt", typeflag: tar.TypeReg, mode: 0o444, body: "old-ro\n"},
		},
		// Upper layer: file whiteout, opaque directory whiteout + new sibling, and whiteout inside 0555 dir.
		{
			{name: "bin/.wh.delete-me", typeflag: tar.TypeReg, mode: 0o644, body: ""},
			{name: "conf/.wh..wh..opq", typeflag: tar.TypeReg, mode: 0o644, body: ""},
			{name: "conf/fresh.txt", typeflag: tar.TypeReg, mode: 0o644, body: "fresh\n"},
			{name: "readonly/.wh.old.txt", typeflag: tar.TypeReg, mode: 0o644, body: ""},
			{name: "readonly/new.txt", typeflag: tar.TypeReg, mode: 0o644, body: "new-ro\n"},
		},
	})

	cat := &mountspec.Catalogue{
		Layers: map[string]mountspec.LayerSpec{
			"multi": {
				Reference: "ghcr.io/example/multi:1@" + manifestDigest,
				MountPath: "/opt/multi",
				Path:      []string{"bin"},
			},
		},
	}
	stagingDir := filepath.Join(t.TempDir(), "staging-whiteout")
	t.Cleanup(func() { _ = removeAllWritable(stagingDir) })

	plan, err := StageAndActivate(StageRequest{
		Request:    Request{Catalogue: cat, Package: "multi"},
		StagingDir: stagingDir,
		LayerDir:   ociDir,
	})
	if err != nil {
		t.Fatalf("multi-layer OCI whiteout StageAndActivate failed: %v", err)
	}

	assertExists := func(rel, wantBody string) {
		t.Helper()
		b, err := os.ReadFile(filepath.Join(plan.StagedPath, filepath.FromSlash(rel)))
		if err != nil {
			t.Fatalf("expected %q to exist: %v", rel, err)
		}
		if string(b) != wantBody {
			t.Fatalf("content mismatch for %q: got %q, want %q", rel, string(b), wantBody)
		}
	}
	assertMissing := func(rel string) {
		t.Helper()
		if _, err := os.Lstat(filepath.Join(plan.StagedPath, filepath.FromSlash(rel))); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("expected %q to be deleted/absent, got err=%v", rel, err)
		}
	}

	assertExists("bin/keep", "keep-me\n")
	assertMissing("bin/delete-me")
	assertMissing("bin/.wh.delete-me")

	assertMissing("conf/old1.txt")
	assertMissing("conf/old2.txt")
	assertMissing("conf/sub")
	assertMissing("conf/sub/nested.txt")
	assertMissing("conf/.wh..wh..opq")
	assertExists("conf/fresh.txt", "fresh\n")

	assertMissing("readonly/old.txt")
	assertMissing("readonly/.wh.old.txt")
	assertExists("readonly/new.txt", "new-ro\n")

	fi, err := os.Lstat(filepath.Join(plan.StagedPath, "readonly"))
	if err != nil {
		t.Fatalf("lstat readonly dir: %v", err)
	}
	if fi.Mode().Perm() != 0o555 {
		t.Fatalf("expected readonly dir mode 0555 after multi-layer extraction, got %04o", fi.Mode().Perm())
	}

	// Whiteout traversing a symlink MUST be rejected fail-closed.
	evilOCI, evilDigest, _, _ := makeMultiLayerOCILayout(t, [][]tarEntrySpec{
		{
			{name: "sub", typeflag: tar.TypeDir, mode: 0o755},
			{name: "sub/link", typeflag: tar.TypeSymlink, linkname: ".."},
		},
		{
			{name: "sub/link/.wh.victim", typeflag: tar.TypeReg, mode: 0o644, body: ""},
		},
	})
	evilCat := &mountspec.Catalogue{
		Layers: map[string]mountspec.LayerSpec{
			"evil-wh": {
				Reference: "ghcr.io/example/evil-wh:1@" + evilDigest,
				MountPath: "/opt/evil-wh",
			},
		},
	}
	if _, err := StageAndActivate(StageRequest{
		Request:    Request{Catalogue: evilCat, Package: "evil-wh"},
		StagingDir: filepath.Join(t.TempDir(), "staging-evil-wh"),
		LayerDir:   evilOCI,
	}); err == nil || !strings.Contains(err.Error(), "traverses existing symlink") {
		t.Fatalf("expected symlink traversal error for whiteout, got %v", err)
	}
}

func TestStageMultiLayerOCIWhiteoutsMarkerLastAndCrossLayerReplacement(t *testing.T) {
	// Reproduces H1-a (marker-last opaque whiteout with nested lower file),
	// H1-b (marker-last file whiteout must only affect lower layer, not current layer),
	// M1 (layer root mode 0755), and M2 (cross-layer file<->symlink replacement).
	ociDir, manifestDigest, _, _ := makeMultiLayerOCILayout(t, [][]tarEntrySpec{
		{
			{name: "a", typeflag: tar.TypeDir, mode: 0o755},
			{name: "a/b", typeflag: tar.TypeDir, mode: 0o755},
			{name: "a/b/old", typeflag: tar.TypeReg, mode: 0o644, body: "lower-old\n"},
			{name: "a/x", typeflag: tar.TypeReg, mode: 0o644, body: "lower-x\n"},
			{name: "bin", typeflag: tar.TypeDir, mode: 0o755},
			{name: "bin/keep", typeflag: tar.TypeReg, mode: 0o755, body: "keep\n"},
			{name: "bin/sym-to-file", typeflag: tar.TypeSymlink, linkname: "keep"},
			{name: "bin/file-to-sym", typeflag: tar.TypeReg, mode: 0o644, body: "old-file\n"},
		},
		{
			// Normal entries BEFORE whiteout markers (marker-last order).
			{name: "a/b/new", typeflag: tar.TypeReg, mode: 0o644, body: "upper-new\n"},
			{name: "a/.wh..wh..opq", typeflag: tar.TypeReg, mode: 0o644, body: ""},
			{name: "a/x", typeflag: tar.TypeReg, mode: 0o644, body: "upper-x\n"},
			{name: "a/.wh.x", typeflag: tar.TypeReg, mode: 0o644, body: ""},
			// Cross-layer replacements (M2).
			{name: "bin/sym-to-file", typeflag: tar.TypeReg, mode: 0o755, body: "replaced-with-file\n"},
			{name: "bin/file-to-sym", typeflag: tar.TypeSymlink, linkname: "keep"},
		},
	})

	cat := &mountspec.Catalogue{
		Layers: map[string]mountspec.LayerSpec{
			"oci-order": {
				Reference: "ghcr.io/example/oci-order:1@" + manifestDigest,
				MountPath: "/opt/oci-order",
			},
		},
	}

	plan, err := StageAndActivate(StageRequest{
		Request:    Request{Catalogue: cat, Package: "oci-order"},
		StagingDir: filepath.Join(t.TempDir(), "staging-order"),
		LayerDir:   ociDir,
	})
	if err != nil {
		t.Fatalf("StageAndActivate marker-last OCI failed: %v", err)
	}

	// M1: layer root must be 0755 (not 0700).
	rootInfo, err := os.Lstat(plan.StagedPath)
	if err != nil {
		t.Fatalf("lstat staged root: %v", err)
	}
	if rootInfo.Mode().Perm() != 0o755 {
		t.Fatalf("expected staged layer root mode 0755, got %04o", rootInfo.Mode().Perm())
	}

	// H1-a: lower a/b/old MUST be removed, upper a/b/new MUST survive.
	if _, err := os.Lstat(filepath.Join(plan.StagedPath, "a/b/old")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("H1-a regression: lower a/b/old survived opaque whiteout (err=%v)", err)
	}
	if got, err := os.ReadFile(filepath.Join(plan.StagedPath, "a/b/new")); err != nil || string(got) != "upper-new\n" {
		t.Fatalf("expected upper a/b/new, got %q (err=%v)", string(got), err)
	}

	// H1-b: upper a/x MUST survive its own layer's marker-last .wh.x.
	if got, err := os.ReadFile(filepath.Join(plan.StagedPath, "a/x")); err != nil || string(got) != "upper-x\n" {
		t.Fatalf("H1-b regression: upper a/x missing or wrong content %q (err=%v)", string(got), err)
	}

	// M2: cross-layer symlink->file and file->symlink replacements succeed.
	if got, err := os.ReadFile(filepath.Join(plan.StagedPath, "bin/sym-to-file")); err != nil || string(got) != "replaced-with-file\n" {
		t.Fatalf("M2 symlink->file replacement failed: %q (err=%v)", string(got), err)
	}
	if target, err := os.Readlink(filepath.Join(plan.StagedPath, "bin/file-to-sym")); err != nil || target != "keep" {
		t.Fatalf("M2 file->symlink replacement failed: target=%q (err=%v)", target, err)
	}
}
