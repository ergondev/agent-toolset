package hotload

import (
	"archive/tar"
	"bufio"
	"compress/gzip"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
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

	"github.com/ergondev/agent-toolset/mountspec"
)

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
	// LayerDir is an optional path to a directory containing the layer payload.
	// Its deterministic canonical SHA-256 digest (HashDir) is verified against the pinned digest.
	// Mutually exclusive with LayerTar.
	LayerDir string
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
	return "sha256:" + hex.EncodeToString(h.Sum(nil)), nil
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

	// Verify payload digest fail-closed whenever a tar or dir payload is supplied.
	observed := req.ObservedDigest
	if req.LayerTar != "" {
		fileDigest, err := HashFile(req.LayerTar)
		if err != nil {
			return nil, fmt.Errorf("package %q: %w", pkg, err)
		}
		if observed != "" && observed != fileDigest {
			return nil, fmt.Errorf("%w: observed digest %s does not match archive digest %s", ErrDigestMismatch, observed, fileDigest)
		}
		observed = fileDigest
	} else if req.LayerDir != "" {
		dirDigest, err := HashDir(req.LayerDir)
		if err != nil {
			return nil, fmt.Errorf("package %q: %w", pkg, err)
		}
		if observed != "" && observed != dirDigest {
			return nil, fmt.Errorf("%w: observed digest %s does not match directory digest %s", ErrDigestMismatch, observed, dirDigest)
		}
		observed = dirDigest
	}

	if err := verifyDigestIntegrity(layer.Reference, digest, req.ExpectedDigest, observed, req.VerifyDigest); err != nil {
		return nil, fmt.Errorf("package %q: %w", pkg, err)
	}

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
			// Verify staged layer directory exists.
			fi, err := os.Stat(layerDest)
			if err != nil || !fi.IsDir() {
				return nil, fmt.Errorf("%w: active symlink for %q points to missing layer %s", ErrDigestConflict, pkg, layerDest)
			}
			plan, err := Resolve(mergedReq)
			if err != nil {
				return nil, err
			}
			// Ensure env file exists atomically if missing.
			if _, err := os.Stat(envFile); errors.Is(err, os.ErrNotExist) {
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

	// Stage payload into <StagingDir>/layers/<sha256-hex> if not already present.
	if err := ensureLayerStaged(layersDir, layerDest, hexDigest, req.LayerTar, req.LayerDir); err != nil {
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

func ensureLayerStaged(layersDir, layerDest, hexDigest, layerTar, layerDir string) error {
	if fi, err := os.Stat(layerDest); err == nil && fi.IsDir() {
		return nil
	}
	if layerTar == "" && layerDir == "" {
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

	if layerTar != "" {
		if err := extractTarSafe(layerTar, tmpDir); err != nil {
			return err
		}
	} else {
		if err := copyDirSafe(layerDir, tmpDir); err != nil {
			return err
		}
	}

	if err := fsyncTree(tmpDir); err != nil {
		return err
	}

	if err := os.Rename(tmpDir, layerDest); err != nil {
		// Handle benign race where another process staged the exact same content-addressed digest.
		if fi, statErr := os.Stat(layerDest); statErr == nil && fi.IsDir() {
			return nil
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

func writeEnvFileAtomic(envFile, pkg, digest, activeLink string, layer mountspec.LayerSpec) error {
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

	envDir := filepath.Dir(envFile)
	tmp, err := os.CreateTemp(envDir, ".tmp-"+pkg+"-*.env")
	if err != nil {
		return fmt.Errorf("create temp env file: %w", err)
	}
	tmpPath := tmp.Name()
	cleanup := func() { _ = os.Remove(tmpPath) }

	if _, err := io.WriteString(tmp, b.String()); err != nil {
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

func extractTarSafe(tarPath, destDir string) error {
	f, err := os.Open(tarPath)
	if err != nil {
		return fmt.Errorf("open layer archive %q: %w", tarPath, err)
	}
	defer f.Close()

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
		safeMode := os.FileMode(hdr.Mode) & 0o777

		switch hdr.Typeflag {
		case tar.TypeDir:
			if err := os.MkdirAll(targetPath, safeMode|0o700); err != nil {
				return fmt.Errorf("mkdir %q: %w", targetPath, err)
			}
		case tar.TypeReg, tar.TypeRegA:
			if err := os.MkdirAll(filepath.Dir(targetPath), 0o755); err != nil {
				return fmt.Errorf("mkdir parent for %q: %w", targetPath, err)
			}
			out, err := os.OpenFile(targetPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, safeMode)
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
			if err := os.MkdirAll(filepath.Dir(targetPath), 0o755); err != nil {
				return fmt.Errorf("mkdir parent for symlink %q: %w", targetPath, err)
			}
			if err := os.Symlink(hdr.Linkname, targetPath); err != nil {
				return fmt.Errorf("symlink %q: %w", targetPath, err)
			}
		default:
			return fmt.Errorf("unsupported tar entry type %d for %q", hdr.Typeflag, hdr.Name)
		}
	}
	return nil
}

func copyDirSafe(srcDir, destDir string) error {
	cleanSrc := filepath.Clean(srcDir)
	return filepath.WalkDir(cleanSrc, func(p string, d fs.DirEntry, walkErr error) error {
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
		mode := info.Mode()
		safePerm := mode.Perm() & 0o777
		switch {
		case mode.IsDir():
			return os.MkdirAll(dst, safePerm|0o700)
		case mode.IsRegular():
			if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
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
			if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
				return err
			}
			return os.Symlink(target, dst)
		default:
			return fmt.Errorf("unsupported file type %s at %q", mode, relSlash)
		}
	})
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
