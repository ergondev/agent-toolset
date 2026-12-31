package hotload

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"syscall"

	"github.com/ergondev/agent-toolset/mountspec"
)

const maxSymlinkHops = 40

// StageRequest describes a non-disruptive POSIX mid-turn staging and atomic
// activation operation.
type StageRequest struct {
	Request
	// StagingDir is the root directory for POSIX hot-load staging:
	//   <StagingDir>/layers/<sha256-hex>
	//   <StagingDir>/active/<pkg> -> ../layers/<sha256-hex>
	//   <StagingDir>/env.d/<pkg>.env
	StagingDir string
	// LayerTar is an optional path to a tar or tar.gz archive containing the layer payload.
	// Its raw file SHA-256 digest is verified against the pinned catalogue digest.
	// Mutually exclusive with LayerDir.
	LayerTar string
	// LayerDir is an optional path to a directory containing either:
	//   (a) a pre-extracted layer payload (verified via HashDir), or
	//   (b) an OCI image layout directory (oci-layout + index.json + blobs/sha256/*)
	//       whose manifest digest and every layer blob digest are verified before extraction.
	// Mutually exclusive with LayerTar.
	LayerDir string
	// PayloadDigest is an optional sha256:<64 lowercase hex> digest for verifying
	// a pre-extracted LayerDir or LayerTar payload when the catalogue pins an OCI
	// manifest digest that differs from the local payload digest.
	PayloadDigest string
	// AllowUpgrade permits atomically flipping an already-active package symlink and env file
	// when the catalogue pins a different digest than the currently active symlink.
	AllowUpgrade bool
}

// HashFile computes the sha256:<64 lowercase hex> digest of a file's bytes.
func HashFile(filePath string) (string, error) {
	f, err := os.Open(filePath)
	if err != nil {
		return "", fmt.Errorf("open layer archive %q: %w", filePath, err)
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", fmt.Errorf("hash layer archive %q: %w", filePath, err)
	}
	return "sha256:" + hex.EncodeToString(h.Sum(nil)), nil
}

// HashDir computes a deterministic sha256:<64 lowercase hex> digest over all
// directories, regular files, and relative symlinks under rootDir.
func HashDir(rootDir string) (string, error) {
	cleanRoot := filepath.Clean(rootDir)
	fi, err := os.Stat(cleanRoot)
	if err != nil {
		return "", fmt.Errorf("stat layer dir %q: %w", rootDir, err)
	}
	if !fi.IsDir() {
		return "", fmt.Errorf("layer dir %q is not a directory", rootDir)
	}

	var relPaths []string
	err = filepath.WalkDir(cleanRoot, func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if p == cleanRoot {
			return nil
		}
		rel, err := filepath.Rel(cleanRoot, p)
		if err != nil {
			return err
		}
		relPaths = append(relPaths, filepath.ToSlash(rel))
		return nil
	})
	if err != nil {
		return "", fmt.Errorf("walk layer dir %q: %w", rootDir, err)
	}
	sort.Strings(relPaths)

	h := sha256.New()
	for _, rel := range relPaths {
		full := filepath.Join(cleanRoot, filepath.FromSlash(rel))
		info, err := os.Lstat(full)
		if err != nil {
			return "", fmt.Errorf("lstat %q: %w", full, err)
		}
		mode := info.Mode()
		switch {
		case mode.IsDir():
			fmt.Fprintf(h, "d %s %04o\n", rel, mode.Perm())
		case mode.IsRegular():
			fmt.Fprintf(h, "f %s %04o %d\n", rel, mode.Perm(), info.Size())
			f, err := os.Open(full)
			if err != nil {
				return "", fmt.Errorf("open %q: %w", full, err)
			}
			if _, err := io.Copy(h, f); err != nil {
				_ = f.Close()
				return "", fmt.Errorf("hash %q: %w", full, err)
			}
			if err := f.Close(); err != nil {
				return "", fmt.Errorf("close %q: %w", full, err)
			}
			_, _ = h.Write([]byte{'\n'})
		case mode&os.ModeSymlink != 0:
			target, err := os.Readlink(full)
			if err != nil {
				return "", fmt.Errorf("readlink %q: %w", full, err)
			}
			if err := validateContainedSymlink(rel, target); err != nil {
				return "", err
			}
			fmt.Fprintf(h, "l %s %s\n", rel, target)
		default:
			return "", fmt.Errorf("unsupported file type in layer dir: %s (%s)", rel, mode)
		}
	}
	if err := verifyTreeSymlinksContained(cleanRoot); err != nil {
		return "", err
	}
	return "sha256:" + hex.EncodeToString(h.Sum(nil)), nil
}

type ociLayoutFile struct {
	ImageLayoutVersion string `json:"imageLayoutVersion"`
}

type ociDescriptor struct {
	MediaType string `json:"mediaType"`
	Digest    string `json:"digest"`
	Size      int64  `json:"size"`
}

type ociIndex struct {
	SchemaVersion int             `json:"schemaVersion"`
	Manifests     []ociDescriptor `json:"manifests"`
}

type ociManifest struct {
	SchemaVersion int             `json:"schemaVersion"`
	Config        ociDescriptor   `json:"config"`
	Layers        []ociDescriptor `json:"layers"`
}

func detectOCILayout(dir string) (bool, error) {
	layoutPath := filepath.Join(dir, "oci-layout")
	indexPath := filepath.Join(dir, "index.json")
	_, layoutErr := os.Stat(layoutPath)
	_, indexErr := os.Stat(indexPath)
	layoutExists := layoutErr == nil
	indexExists := indexErr == nil
	if !layoutExists && !indexExists {
		return false, nil
	}
	if !layoutExists || !indexExists {
		return false, fmt.Errorf("incomplete OCI layout in %q: both oci-layout and index.json are required", dir)
	}
	return true, nil
}

func verifyOCIBlob(layoutDir string, desc ociDescriptor, role string) (string, error) {
	if err := validateDigestFormat(desc.Digest); err != nil {
		return "", fmt.Errorf("OCI %s digest invalid: %w", role, err)
	}
	hexPart := strings.TrimPrefix(desc.Digest, "sha256:")
	blobPath := filepath.Join(layoutDir, "blobs", "sha256", hexPart)
	fi, err := os.Stat(blobPath)
	if err != nil {
		return "", fmt.Errorf("%w: OCI %s blob %s missing: %v", ErrDigestMismatch, role, desc.Digest, err)
	}
	if !fi.Mode().IsRegular() {
		return "", fmt.Errorf("%w: OCI %s blob %s is not a regular file", ErrDigestMismatch, role, desc.Digest)
	}
	if desc.Size > 0 && fi.Size() != desc.Size {
		return "", fmt.Errorf("%w: OCI %s blob %s size mismatch (got %d, want %d)", ErrDigestMismatch, role, desc.Digest, fi.Size(), desc.Size)
	}
	gotDigest, err := HashFile(blobPath)
	if err != nil {
		return "", err
	}
	if gotDigest != desc.Digest {
		return "", fmt.Errorf("%w: OCI %s blob digest mismatch (got %s, want %s)", ErrDigestMismatch, role, gotDigest, desc.Digest)
	}
	return blobPath, nil
}

func resolveOCILayoutBlobs(layoutDir, pinnedDigest string) ([]string, error) {
	layoutBytes, err := os.ReadFile(filepath.Join(layoutDir, "oci-layout"))
	if err != nil {
		return nil, fmt.Errorf("read oci-layout: %w", err)
	}
	var lf ociLayoutFile
	if err := json.Unmarshal(layoutBytes, &lf); err != nil {
		return nil, fmt.Errorf("parse oci-layout: %w", err)
	}
	if lf.ImageLayoutVersion != "1.0.0" {
		return nil, fmt.Errorf("unsupported oci-layout version %q", lf.ImageLayoutVersion)
	}

	indexBytes, err := os.ReadFile(filepath.Join(layoutDir, "index.json"))
	if err != nil {
		return nil, fmt.Errorf("read OCI index.json: %w", err)
	}
	var idx ociIndex
	if err := json.Unmarshal(indexBytes, &idx); err != nil {
		return nil, fmt.Errorf("parse OCI index.json: %w", err)
	}
	if len(idx.Manifests) == 0 {
		return nil, fmt.Errorf("%w: OCI index.json in %q contains no manifests", ErrDigestMismatch, layoutDir)
	}

	var matchedDesc *ociDescriptor
	for i := range idx.Manifests {
		if idx.Manifests[i].Digest == pinnedDigest {
			matchedDesc = &idx.Manifests[i]
			break
		}
	}
	if matchedDesc == nil {
		return nil, fmt.Errorf("%w: OCI index.json in %q does not contain pinned manifest %s", ErrDigestMismatch, layoutDir, pinnedDigest)
	}

	manifestPath, err := verifyOCIBlob(layoutDir, *matchedDesc, "manifest")
	if err != nil {
		return nil, err
	}
	manifestBytes, err := os.ReadFile(manifestPath)
	if err != nil {
		return nil, fmt.Errorf("read OCI manifest %s: %w", pinnedDigest, err)
	}
	var manifest ociManifest
	if err := json.Unmarshal(manifestBytes, &manifest); err != nil {
		return nil, fmt.Errorf("parse OCI manifest %s: %w", pinnedDigest, err)
	}
	if len(manifest.Layers) == 0 {
		return nil, fmt.Errorf("OCI manifest %s contains no layers", pinnedDigest)
	}
	if manifest.Config.Digest != "" {
		if _, err := verifyOCIBlob(layoutDir, manifest.Config, "config"); err != nil {
			return nil, err
		}
	}

	layerBlobs := make([]string, 0, len(manifest.Layers))
	for i, ld := range manifest.Layers {
		blobPath, err := verifyOCIBlob(layoutDir, ld, fmt.Sprintf("layer[%d]", i))
		if err != nil {
			return nil, err
		}
		layerBlobs = append(layerBlobs, blobPath)
	}
	return layerBlobs, nil
}

func acquireStageLock(stagingDir string) (func(), error) {
	if err := os.MkdirAll(stagingDir, 0o755); err != nil {
		return nil, fmt.Errorf("create staging directory %q: %w", stagingDir, err)
	}
	lockPath := filepath.Join(stagingDir, ".stage.lock")
	lf, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open stage lock %q: %w", lockPath, err)
	}
	if err := syscall.Flock(int(lf.Fd()), syscall.LOCK_EX); err != nil {
		_ = lf.Close()
		return nil, fmt.Errorf("acquire stage lock %q: %w", lockPath, err)
	}
	return func() {
		_ = syscall.Flock(int(lf.Fd()), syscall.LOCK_UN)
		_ = lf.Close()
	}, nil
}

type layerSeal struct {
	Version    int    `json:"version"`
	Digest     string `json:"digest"`
	TreeDigest string `json:"tree_digest"`
}

func layerSealPath(layersDir, hexDigest string) string {
	return filepath.Join(layersDir, "."+hexDigest+".seal")
}

func writeLayerSealAtomic(layersDir, digest, treeDigest string) error {
	hexDigest := strings.TrimPrefix(digest, "sha256:")
	seal := layerSeal{
		Version:    1,
		Digest:     digest,
		TreeDigest: treeDigest,
	}
	data, err := json.Marshal(seal)
	if err != nil {
		return fmt.Errorf("marshal layer seal: %w", err)
	}
	data = append(data, '\n')
	tmp, err := os.CreateTemp(layersDir, ".tmp-seal-"+hexDigest[:12]+"-*")
	if err != nil {
		return fmt.Errorf("create temp layer seal: %w", err)
	}
	tmpPath := tmp.Name()
	cleanup := func() { _ = os.Remove(tmpPath) }
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		cleanup()
		return fmt.Errorf("write temp layer seal: %w", err)
	}
	if err := tmp.Chmod(0o644); err != nil {
		_ = tmp.Close()
		cleanup()
		return fmt.Errorf("chmod temp layer seal: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		cleanup()
		return fmt.Errorf("sync temp layer seal: %w", err)
	}
	if err := tmp.Close(); err != nil {
		cleanup()
		return fmt.Errorf("close temp layer seal: %w", err)
	}
	if err := os.Rename(tmpPath, layerSealPath(layersDir, hexDigest)); err != nil {
		cleanup()
		return fmt.Errorf("rename temp layer seal: %w", err)
	}
	return fsyncDir(layersDir)
}

func verifyStagedLayerIntegrity(layersDir, layerDest, digest, expectedTreeDigest string) error {
	fi, err := os.Lstat(layerDest)
	if err != nil {
		return fmt.Errorf("%w: staged layer %q missing: %v", ErrDigestConflict, layerDest, err)
	}
	if fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() {
		return fmt.Errorf("%w: staged layer %q is not a real directory", ErrDigestMismatch, layerDest)
	}
	actualTree, err := HashDir(layerDest)
	if err != nil {
		return fmt.Errorf("%w: verify staged layer %q failed: %v", ErrDigestMismatch, layerDest, err)
	}
	if expectedTreeDigest != "" && actualTree != expectedTreeDigest {
		return fmt.Errorf("%w: staged layer %q content digest %s does not match expected payload digest %s", ErrDigestMismatch, layerDest, actualTree, expectedTreeDigest)
	}

	hexDigest := strings.TrimPrefix(digest, "sha256:")
	sealBytes, err := os.ReadFile(layerSealPath(layersDir, hexDigest))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) && actualTree == digest {
			return nil
		}
		return fmt.Errorf("%w: staged layer %q missing integrity seal: %v", ErrDigestMismatch, layerDest, err)
	}
	var seal layerSeal
	if err := json.Unmarshal(sealBytes, &seal); err != nil {
		return fmt.Errorf("%w: staged layer %q has corrupt integrity seal: %v", ErrDigestMismatch, layerDest, err)
	}
	if seal.Version != 1 || seal.Digest != digest || validateDigestFormat(seal.TreeDigest) != nil {
		return fmt.Errorf("%w: staged layer %q has invalid integrity seal", ErrDigestMismatch, layerDest)
	}
	if actualTree != seal.TreeDigest {
		return fmt.Errorf("%w: staged layer %q content tampered (got %s, sealed %s)", ErrDigestMismatch, layerDest, actualTree, seal.TreeDigest)
	}
	return nil
}

// StageAndActivate verifies a layer payload's SHA-256 digest against the pinned
// catalogue digest, stages it atomically into <StagingDir>/layers/<sha256>,
// atomically flips <StagingDir>/active/<pkg> -> ../layers/<sha256>, and
// atomically writes <StagingDir>/env.d/<pkg>.env with fsync on file and parent dir.
func StageAndActivate(req StageRequest) (*Plan, error) {
	stagingDir := strings.TrimSpace(req.StagingDir)
	if stagingDir == "" {
		return nil, errors.New("stagingDir must not be empty")
	}
	if req.LayerTar != "" && req.LayerDir != "" {
		return nil, errors.New("layerTar and layerDir are mutually exclusive")
	}
	if req.Catalogue == nil {
		return nil, errors.New("catalogue must not be nil")
	}
	if err := mountspec.ValidateCatalogue(req.Catalogue); err != nil {
		return nil, fmt.Errorf("invalid catalogue: %w", err)
	}
	pkg := strings.TrimSpace(req.Package)
	if pkg == "" {
		return nil, fmt.Errorf("%w: package name must not be empty", ErrUnknownPackage)
	}
	layer, ok := req.Catalogue.Layers[pkg]
	if !ok {
		return nil, fmt.Errorf("%w: %q", ErrUnknownPackage, pkg)
	}
	digest, err := ExtractDigest(layer.Reference)
	if err != nil {
		return nil, fmt.Errorf("package %q: %w", pkg, err)
	}

	// Verify payload digest fail-closed whenever a tar, OCI layout, or dir payload is supplied.
	if req.PayloadDigest != "" {
		if err := validateDigestFormat(req.PayloadDigest); err != nil {
			return nil, fmt.Errorf("package %q: invalid payloadDigest: %w", pkg, err)
		}
	}
	observed := req.ObservedDigest
	var ociLayerBlobs []string
	var expectedTreeDigest string
	if req.LayerTar != "" {
		fileDigest, err := HashFile(req.LayerTar)
		if err != nil {
			return nil, fmt.Errorf("package %q: %w", pkg, err)
		}
		if req.PayloadDigest != "" {
			if fileDigest != req.PayloadDigest {
				return nil, fmt.Errorf("%w: archive digest %s does not match payloadDigest %s", ErrDigestMismatch, fileDigest, req.PayloadDigest)
			}
		} else {
			if observed != "" && observed != fileDigest {
				return nil, fmt.Errorf("%w: observed digest %s does not match archive digest %s", ErrDigestMismatch, observed, fileDigest)
			}
			observed = fileDigest
		}
	} else if req.LayerDir != "" {
		isOCI, err := detectOCILayout(req.LayerDir)
		if err != nil {
			return nil, fmt.Errorf("package %q: %w", pkg, err)
		}
		if isOCI {
			ociLayerBlobs, err = resolveOCILayoutBlobs(req.LayerDir, digest)
			if err != nil {
				return nil, fmt.Errorf("package %q: %w", pkg, err)
			}
			if observed != "" && observed != digest {
				return nil, fmt.Errorf("%w: observed digest %s does not match OCI manifest digest %s", ErrDigestMismatch, observed, digest)
			}
			observed = digest
			if req.PayloadDigest != "" {
				expectedTreeDigest = req.PayloadDigest
			}
		} else {
			dirDigest, err := HashDir(req.LayerDir)
			if err != nil {
				return nil, fmt.Errorf("package %q: %w", pkg, err)
			}
			expectedTreeDigest = dirDigest
			if req.PayloadDigest != "" {
				if dirDigest != req.PayloadDigest {
					return nil, fmt.Errorf("%w: directory digest %s does not match payloadDigest %s", ErrDigestMismatch, dirDigest, req.PayloadDigest)
				}
			} else {
				if observed != "" && observed != dirDigest {
					return nil, fmt.Errorf("%w: observed digest %s does not match directory digest %s", ErrDigestMismatch, observed, dirDigest)
				}
				observed = dirDigest
			}
		}
	}

	if err := verifyDigestIntegrity(layer.Reference, digest, req.ExpectedDigest, observed, req.VerifyDigest); err != nil {
		return nil, fmt.Errorf("package %q: %w", pkg, err)
	}

	// Acquire an exclusive POSIX flock on <staging-root>/.stage.lock for the full
	// duration of staging and activation so concurrent adds cannot race or bypass AllowUpgrade.
	unlock, err := acquireStageLock(stagingDir)
	if err != nil {
		return nil, err
	}
	defer unlock()

	layersDir := filepath.Join(stagingDir, "layers")
	activeDir := filepath.Join(stagingDir, "active")
	envDir := filepath.Join(stagingDir, "env.d")
	for _, d := range []string{layersDir, activeDir, envDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			return nil, fmt.Errorf("create staging directory %q: %w", d, err)
		}
	}

	// Discover already-active staged layers from <StagingDir>/active/*.
	discoveredActive, err := readActiveStagedLayers(activeDir)
	if err != nil {
		return nil, err
	}

	hexDigest := strings.TrimPrefix(digest, "sha256:")
	layerDest := filepath.Join(layersDir, hexDigest)
	activeLink := filepath.Join(activeDir, pkg)
	envFile := filepath.Join(envDir, pkg+".env")

	// Merge caller-supplied AttachedLayers/AttachedDigests with on-disk active symlinks.
	mergedReq := req.Request
	mergedReq.ObservedDigest = observed
	mergedDigests := make(map[string]string, len(req.AttachedDigests)+len(discoveredActive))
	for k, v := range req.AttachedDigests {
		mergedDigests[k] = v
	}
	mergedAttached := slices.Clone(req.AttachedLayers)
	for name, d := range discoveredActive {
		if prev, ok := mergedDigests[name]; ok && prev != d {
			return nil, fmt.Errorf("%w: staged layer %q is active at %s but request claims %s", ErrDigestConflict, name, d, prev)
		}
		mergedDigests[name] = d
		mergedAttached = append(mergedAttached, name)
	}
	mergedReq.AttachedLayers = mergedAttached
	mergedReq.AttachedDigests = mergedDigests

	// Check if already active on disk.
	activeDigest, isActiveOnDisk := discoveredActive[pkg]
	if isActiveOnDisk {
		if activeDigest == digest {
			// Verify staged layer directory exists and its content matches its integrity seal.
			if err := verifyStagedLayerIntegrity(layersDir, layerDest, digest, expectedTreeDigest); err != nil {
				return nil, fmt.Errorf("package %q: %w", pkg, err)
			}
			plan, err := Resolve(mergedReq)
			if err != nil {
				return nil, err
			}
			// Verify env.d/<pkg>.env matches the expected digest/contents; heal atomically
			// if missing or stale (e.g. after an interrupted upgrade).
			wantEnv := renderEnvFile(pkg, digest, activeLink, layer)
			gotEnv, readErr := os.ReadFile(envFile)
			if readErr != nil || !bytes.Equal(gotEnv, []byte(wantEnv)) {
				if err := writeEnvFileAtomic(envFile, pkg, digest, activeLink, layer); err != nil {
					return nil, err
				}
			}
			plan.Atomic = true
			plan.DisruptsExisting = false
			plan.StagedPath = layerDest
			plan.ActiveLink = activeLink
			plan.EnvFile = envFile
			plan.PreviousDigest = activeDigest
			return plan, nil
		}

		// Catalogue digest differs from currently active digest.
		if !req.AllowUpgrade {
			return nil, fmt.Errorf("%w: package %q is active at %s but catalogue pins %s", ErrDigestConflict, pkg, activeDigest, digest)
		}
	}

	// Build plan for add or upgrade.
	planReq := mergedReq
	if isActiveOnDisk && req.AllowUpgrade {
		// Remove pkg from AttachedLayers/AttachedDigests so Resolve validates collisions
		// against all OTHER layers without colliding with the old version of pkg itself.
		filteredAttached := make([]string, 0, len(mergedReq.AttachedLayers))
		for _, entry := range mergedReq.AttachedLayers {
			name := entry
			if idx := strings.IndexByte(entry, '@'); idx >= 0 {
				name = entry[:idx]
			}
			if name != pkg {
				filteredAttached = append(filteredAttached, entry)
			}
		}
		filteredDigests := make(map[string]string, len(mergedReq.AttachedDigests))
		for k, v := range mergedReq.AttachedDigests {
			if k != pkg {
				filteredDigests[k] = v
			}
		}
		planReq.AttachedLayers = filteredAttached
		planReq.AttachedDigests = filteredDigests
	}

	plan, err := Resolve(planReq)
	if err != nil {
		return nil, err
	}

	// Stage payload into <StagingDir>/layers/<sha256-hex> if not already present (verifying integrity if present).
	if err := ensureLayerStaged(layersDir, layerDest, digest, req.LayerTar, req.LayerDir, ociLayerBlobs, expectedTreeDigest); err != nil {
		return nil, err
	}

	// Atomically flip <StagingDir>/active/<pkg> -> ../layers/<sha256-hex>.
	relTarget := path.Join("..", "layers", hexDigest)
	if err := flipSymlinkAtomic(activeDir, activeLink, pkg, relTarget); err != nil {
		return nil, err
	}

	// Atomically write <StagingDir>/env.d/<pkg>.env with fsync on file and parent dir.
	if err := writeEnvFileAtomic(envFile, pkg, digest, activeLink, layer); err != nil {
		return nil, err
	}

	if isActiveOnDisk && req.AllowUpgrade {
		plan.Status = StatusUpgraded
		plan.PreviousDigest = activeDigest
	}
	plan.Atomic = true
	plan.DisruptsExisting = false
	plan.StagedPath = layerDest
	plan.ActiveLink = activeLink
	plan.EnvFile = envFile
	return plan, nil
}

func readActiveStagedLayers(activeDir string) (map[string]string, error) {
	entries, err := os.ReadDir(activeDir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, fmt.Errorf("read active staging dir %q: %w", activeDir, err)
	}
	out := make(map[string]string)
	for _, entry := range entries {
		name := entry.Name()
		if strings.HasPrefix(name, ".") {
			continue
		}
		linkPath := filepath.Join(activeDir, name)
		info, err := os.Lstat(linkPath)
		if err != nil {
			return nil, fmt.Errorf("lstat active link %q: %w", linkPath, err)
		}
		if info.Mode()&os.ModeSymlink == 0 {
			continue
		}
		target, err := os.Readlink(linkPath)
		if err != nil {
			return nil, fmt.Errorf("readlink %q: %w", linkPath, err)
		}
		const prefix = "../layers/"
		slashTarget := filepath.ToSlash(target)
		if !strings.HasPrefix(slashTarget, prefix) {
			return nil, fmt.Errorf("%w: unexpected active symlink target %q for %q", ErrDigestConflict, target, name)
		}
		hexPart := strings.TrimPrefix(slashTarget, prefix)
		d := "sha256:" + hexPart
		if err := validateDigestFormat(d); err != nil {
			return nil, fmt.Errorf("%w: invalid active symlink digest for %q: %v", ErrDigestConflict, name, err)
		}
		out[name] = d
	}
	return out, nil
}

func ensureLayerStaged(layersDir, layerDest, digest, layerTar, layerDir string, ociLayerBlobs []string, expectedTreeDigest string) error {
	hexDigest := strings.TrimPrefix(digest, "sha256:")
	if _, err := os.Lstat(layerDest); err == nil {
		// Never blindly trust an existing staged directory; verify its integrity fail-closed.
		return verifyStagedLayerIntegrity(layersDir, layerDest, digest, expectedTreeDigest)
	}
	if layerTar == "" && layerDir == "" && len(ociLayerBlobs) == 0 {
		return fmt.Errorf("layer %s is not staged and neither layerTar nor layerDir was provided", hexDigest)
	}

	tmpDir, err := os.MkdirTemp(layersDir, ".stage-"+hexDigest[:12]+"-*")
	if err != nil {
		return fmt.Errorf("create temp staging dir: %w", err)
	}
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.RemoveAll(tmpDir)
		}
	}()

	switch {
	case len(ociLayerBlobs) > 0:
		for _, blobPath := range ociLayerBlobs {
			if err := extractTarSafe(blobPath, tmpDir); err != nil {
				return err
			}
		}
	case layerTar != "":
		if err := extractTarSafe(layerTar, tmpDir); err != nil {
			return err
		}
	default:
		if err := copyDirSafe(layerDir, tmpDir); err != nil {
			return err
		}
	}

	if err := verifyTreeSymlinksContained(tmpDir); err != nil {
		return err
	}
	treeDigest, err := HashDir(tmpDir)
	if err != nil {
		return err
	}
	if expectedTreeDigest != "" && treeDigest != expectedTreeDigest {
		return fmt.Errorf("%w: staged tree digest %s does not match expected payload digest %s", ErrDigestMismatch, treeDigest, expectedTreeDigest)
	}

	if err := fsyncTree(tmpDir); err != nil {
		return err
	}
	if err := writeLayerSealAtomic(layersDir, digest, treeDigest); err != nil {
		return err
	}

	if err := os.Rename(tmpDir, layerDest); err != nil {
		if _, statErr := os.Lstat(layerDest); statErr == nil {
			return verifyStagedLayerIntegrity(layersDir, layerDest, digest, expectedTreeDigest)
		}
		return fmt.Errorf("promote staged layer to %q: %w", layerDest, err)
	}
	cleanup = false
	return fsyncDir(layersDir)
}

func flipSymlinkAtomic(activeDir, activeLink, pkg, target string) error {
	var randBuf [8]byte
	if _, err := rand.Read(randBuf[:]); err != nil {
		return fmt.Errorf("generate symlink temp suffix: %w", err)
	}
	tmpLink := filepath.Join(activeDir, fmt.Sprintf(".tmp-%s-%s", pkg, hex.EncodeToString(randBuf[:])))
	if err := os.Symlink(target, tmpLink); err != nil {
		return fmt.Errorf("create temp symlink %q: %w", tmpLink, err)
	}
	if err := os.Rename(tmpLink, activeLink); err != nil {
		_ = os.Remove(tmpLink)
		return fmt.Errorf("atomically activate symlink %q: %w", activeLink, err)
	}
	return fsyncDir(activeDir)
}

func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

func renderEnvFile(pkg, digest, activeLink string, layer mountspec.LayerSpec) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# hotload package=%s digest=%s\n", pkg, digest)

	if len(layer.Path) > 0 {
		stagedPaths := make([]string, 0, len(layer.Path))
		for _, rel := range layer.Path {
			stagedPaths = append(stagedPaths, filepath.Join(activeLink, filepath.FromSlash(rel)))
		}
		fmt.Fprintf(&b, "export PATH=%s\"${PATH:+:$PATH}\"\n", shellQuote(strings.Join(stagedPaths, ":")))
	}

	for _, k := range sortedKeys(layer.Env) {
		val := strings.ReplaceAll(layer.Env[k], "${LAYER}", activeLink)
		fmt.Fprintf(&b, "export %s=%s\n", k, shellQuote(val))
	}
	return b.String()
}

func writeEnvFileAtomic(envFile, pkg, digest, activeLink string, layer mountspec.LayerSpec) error {
	content := renderEnvFile(pkg, digest, activeLink, layer)

	envDir := filepath.Dir(envFile)
	tmp, err := os.CreateTemp(envDir, ".tmp-"+pkg+"-*.env")
	if err != nil {
		return fmt.Errorf("create temp env file: %w", err)
	}
	tmpPath := tmp.Name()
	cleanup := func() { _ = os.Remove(tmpPath) }

	if _, err := io.WriteString(tmp, content); err != nil {
		_ = tmp.Close()
		cleanup()
		return fmt.Errorf("write temp env file: %w", err)
	}
	if err := tmp.Chmod(0o644); err != nil {
		_ = tmp.Close()
		cleanup()
		return fmt.Errorf("chmod temp env file: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		cleanup()
		return fmt.Errorf("sync temp env file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		cleanup()
		return fmt.Errorf("close temp env file: %w", err)
	}
	if err := os.Rename(tmpPath, envFile); err != nil {
		cleanup()
		return fmt.Errorf("rename temp env file to %q: %w", envFile, err)
	}
	return fsyncDir(envDir)
}

func validateSafeRelEntry(name string) (string, error) {
	cleaned := path.Clean(strings.TrimPrefix(name, "./"))
	if cleaned == "." || cleaned == "" {
		return "", nil
	}
	if strings.HasPrefix(cleaned, "/") || cleaned == ".." || strings.HasPrefix(cleaned, "../") {
		return "", fmt.Errorf("unsafe archive path %q", name)
	}
	return cleaned, nil
}

func validateContainedSymlink(relPath, target string) error {
	if target == "" || strings.HasPrefix(target, "/") {
		return fmt.Errorf("unsafe symlink target %q for %q", target, relPath)
	}
	resolved := path.Clean(path.Join(path.Dir(relPath), target))
	if resolved == ".." || strings.HasPrefix(resolved, "../") {
		return fmt.Errorf("symlink %q -> %q escapes layer root", relPath, target)
	}
	return nil
}

// ensureRealDirs verifies with os.Lstat that every component in relDir under rootDir
// is a real directory (never a symlink or non-directory), creating missing directories
// along the way.
func ensureRealDirs(rootDir, relDir string, perm os.FileMode) error {
	if relDir == "" || relDir == "." {
		return nil
	}
	parts := strings.Split(relDir, "/")
	cur := rootDir
	for i, part := range parts {
		if part == "" || part == "." {
			continue
		}
		cur = filepath.Join(cur, part)
		fi, err := os.Lstat(cur)
		if errors.Is(err, os.ErrNotExist) {
			mode := os.FileMode(0o755)
			if i == len(parts)-1 && perm != 0 {
				mode = perm | 0o700
			}
			if mkErr := os.Mkdir(cur, mode); mkErr != nil {
				return fmt.Errorf("mkdir %q: %w", cur, mkErr)
			}
			continue
		}
		if err != nil {
			return fmt.Errorf("lstat %q: %w", cur, err)
		}
		if fi.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("unsafe archive path %q: component %q traverses existing symlink", relDir, strings.Join(parts[:i+1], "/"))
		}
		if !fi.IsDir() {
			return fmt.Errorf("unsafe archive path %q: component %q is not a directory", relDir, strings.Join(parts[:i+1], "/"))
		}
	}
	return nil
}

// resolveSymlinkInRoot performs multi-hop virtual resolution of a symlink at relPath
// with target linkTarget inside rootDir, rejecting any escape outside rootDir or
// symlink loop exceeding maxSymlinkHops.
func resolveSymlinkInRoot(rootDir, relPath, linkTarget string) error {
	if err := validateContainedSymlink(relPath, linkTarget); err != nil {
		return err
	}
	var curParts []string
	if dir := path.Dir(relPath); dir != "." && dir != "" {
		curParts = strings.Split(dir, "/")
	}
	queue := strings.Split(linkTarget, "/")
	hops := 0

	for len(queue) > 0 {
		comp := queue[0]
		queue = queue[1:]
		if comp == "" || comp == "." {
			continue
		}
		if comp == ".." {
			if len(curParts) == 0 {
				return fmt.Errorf("symlink %q -> %q escapes layer root via chained resolution", relPath, linkTarget)
			}
			curParts = curParts[:len(curParts)-1]
			continue
		}
		curParts = append(curParts, comp)
		full := filepath.Join(append([]string{rootDir}, curParts...)...)
		fi, err := os.Lstat(full)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				// Dangling target component; continue validating remaining relative hops.
				continue
			}
			return fmt.Errorf("lstat %q while resolving symlink %q: %w", full, relPath, err)
		}
		if fi.Mode()&os.ModeSymlink != 0 {
			hops++
			if hops > maxSymlinkHops {
				return fmt.Errorf("symlink %q -> %q exceeds max symlink hops (%d)", relPath, linkTarget, maxSymlinkHops)
			}
			nextTarget, err := os.Readlink(full)
			if err != nil {
				return fmt.Errorf("readlink %q: %w", full, err)
			}
			if nextTarget == "" || strings.HasPrefix(nextTarget, "/") {
				return fmt.Errorf("chained symlink %q -> %q escapes layer root via %q", relPath, linkTarget, nextTarget)
			}
			curParts = curParts[:len(curParts)-1]
			nextParts := strings.Split(nextTarget, "/")
			queue = append(nextParts, queue...)
		}
	}
	return nil
}

// verifyTreeSymlinksContained validates that every symlink in rootDir resolves
// strictly within rootDir, even across multi-hop symlink chains.
func verifyTreeSymlinksContained(rootDir string) error {
	cleanRoot := filepath.Clean(rootDir)
	return filepath.WalkDir(cleanRoot, func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if p == cleanRoot {
			return nil
		}
		if d.Type()&os.ModeSymlink == 0 {
			return nil
		}
		rel, err := filepath.Rel(cleanRoot, p)
		if err != nil {
			return err
		}
		target, err := os.Readlink(p)
		if err != nil {
			return fmt.Errorf("readlink %q: %w", p, err)
		}
		return resolveSymlinkInRoot(cleanRoot, filepath.ToSlash(rel), target)
	})
}

func extractTarSafe(tarPath, destDir string) error {
	f, err := os.Open(tarPath)
	if err != nil {
		return fmt.Errorf("open layer archive %q: %w", tarPath, err)
	}
	defer f.Close()

	root, err := os.OpenRoot(destDir)
	if err != nil {
		return fmt.Errorf("open extraction root %q: %w", destDir, err)
	}
	defer root.Close()

	br := bufio.NewReader(f)
	var r io.Reader = br
	magic, err := br.Peek(2)
	if err == nil && len(magic) == 2 && magic[0] == 0x1f && magic[1] == 0x8b {
		gz, err := gzip.NewReader(br)
		if err != nil {
			return fmt.Errorf("open gzip layer archive %q: %w", tarPath, err)
		}
		defer gz.Close()
		r = gz
	}

	tr := tar.NewReader(r)
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return fmt.Errorf("read tar archive %q: %w", tarPath, err)
		}
		rel, err := validateSafeRelEntry(hdr.Name)
		if err != nil {
			return err
		}
		if rel == "" {
			continue
		}
		targetPath := filepath.Join(destDir, filepath.FromSlash(rel))
		parentRel := path.Dir(rel)
		safeMode := os.FileMode(hdr.Mode) & 0o777

		switch hdr.Typeflag {
		case tar.TypeDir:
			if err := ensureRealDirs(destDir, rel, safeMode); err != nil {
				return err
			}
		case tar.TypeReg, tar.TypeRegA:
			if err := ensureRealDirs(destDir, parentRel, 0o755); err != nil {
				return err
			}
			if fi, lerr := os.Lstat(targetPath); lerr == nil {
				if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
					return fmt.Errorf("unsafe archive path %q: target exists as non-regular entry", rel)
				}
			} else if !errors.Is(lerr, os.ErrNotExist) {
				return fmt.Errorf("lstat %q: %w", targetPath, lerr)
			}
			out, err := root.OpenFile(filepath.FromSlash(rel), os.O_CREATE|os.O_WRONLY|os.O_TRUNC, safeMode)
			if err != nil {
				return fmt.Errorf("create %q: %w", targetPath, err)
			}
			if _, err := io.Copy(out, tr); err != nil {
				_ = out.Close()
				return fmt.Errorf("extract %q: %w", targetPath, err)
			}
			if err := out.Sync(); err != nil {
				_ = out.Close()
				return fmt.Errorf("sync %q: %w", targetPath, err)
			}
			if err := out.Close(); err != nil {
				return fmt.Errorf("close %q: %w", targetPath, err)
			}
		case tar.TypeSymlink:
			if err := validateContainedSymlink(rel, hdr.Linkname); err != nil {
				return err
			}
			if err := ensureRealDirs(destDir, parentRel, 0o755); err != nil {
				return err
			}
			if _, lerr := os.Lstat(targetPath); lerr == nil {
				return fmt.Errorf("unsafe archive path %q: symlink target path already exists", rel)
			} else if !errors.Is(lerr, os.ErrNotExist) {
				return fmt.Errorf("lstat %q: %w", targetPath, lerr)
			}
			if err := os.Symlink(hdr.Linkname, targetPath); err != nil {
				return fmt.Errorf("symlink %q: %w", targetPath, err)
			}
		case tar.TypeLink:
			return fmt.Errorf("unsafe tar hardlink entry %q -> %q is rejected", hdr.Name, hdr.Linkname)
		default:
			return fmt.Errorf("unsupported tar entry type %d for %q", hdr.Typeflag, hdr.Name)
		}
	}
	return verifyTreeSymlinksContained(destDir)
}

func copyDirSafe(srcDir, destDir string) error {
	cleanSrc := filepath.Clean(srcDir)
	err := filepath.WalkDir(cleanSrc, func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if p == cleanSrc {
			return nil
		}
		rel, err := filepath.Rel(cleanSrc, p)
		if err != nil {
			return err
		}
		relSlash := filepath.ToSlash(rel)
		if _, err := validateSafeRelEntry(relSlash); err != nil {
			return err
		}
		info, err := os.Lstat(p)
		if err != nil {
			return err
		}
		dst := filepath.Join(destDir, rel)
		parentRel := path.Dir(relSlash)
		mode := info.Mode()
		safePerm := mode.Perm() & 0o777
		switch {
		case mode.IsDir():
			return ensureRealDirs(destDir, relSlash, safePerm)
		case mode.IsRegular():
			if err := ensureRealDirs(destDir, parentRel, 0o755); err != nil {
				return err
			}
			in, err := os.Open(p)
			if err != nil {
				return err
			}
			defer in.Close()
			out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, safePerm)
			if err != nil {
				return err
			}
			if _, err := io.Copy(out, in); err != nil {
				_ = out.Close()
				return err
			}
			if err := out.Sync(); err != nil {
				_ = out.Close()
				return err
			}
			return out.Close()
		case mode&os.ModeSymlink != 0:
			target, err := os.Readlink(p)
			if err != nil {
				return err
			}
			if err := validateContainedSymlink(relSlash, target); err != nil {
				return err
			}
			if err := ensureRealDirs(destDir, parentRel, 0o755); err != nil {
				return err
			}
			return os.Symlink(target, dst)
		default:
			return fmt.Errorf("unsupported file type %s at %q", mode, relSlash)
		}
	})
	if err != nil {
		return err
	}
	return verifyTreeSymlinksContained(destDir)
}

func fsyncTree(root string) error {
	var dirs []string
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() {
			dirs = append(dirs, p)
		}
		return nil
	})
	if err != nil {
		return err
	}
	for i := len(dirs) - 1; i >= 0; i-- {
		if err := fsyncDir(dirs[i]); err != nil {
			return err
		}
	}
	return nil
}

func fsyncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return fmt.Errorf("open dir %q for fsync: %w", dir, err)
	}
	syncErr := d.Sync()
	closeErr := d.Close()
	if syncErr != nil {
		return fmt.Errorf("fsync dir %q: %w", dir, syncErr)
	}
	if closeErr != nil {
		return fmt.Errorf("close dir %q: %w", dir, closeErr)
	}
	return nil
}
