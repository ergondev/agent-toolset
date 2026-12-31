// Package hotload implements deterministic, fail-closed mid-turn package
// resolution and atomic hot-load planning for read-only OCI toolset layers.
package hotload

import (
	"errors"
	"fmt"
	"path"
	"regexp"
	"slices"
	"sort"
	"strings"

	"github.com/ergondev/agent-toolset/mountspec"
)

const (
	// StatusAdded indicates the package was resolved and planned for attachment.
	StatusAdded = "added"

	// StatusAlreadyAttached indicates the package is already attached to the session.
	StatusAlreadyAttached = "already_attached"
)

var (
	// ErrUnknownPackage is returned when the requested package does not exist in the catalogue.
	ErrUnknownPackage = errors.New("unknown package")

	// ErrDigestMismatch is returned when a reference is unpinned or a digest check fails.
	ErrDigestMismatch = errors.New("digest mismatch")

	// ErrMountCollision is returned when a package mount path overlaps an existing or protected mount.
	ErrMountCollision = errors.New("mount collision")

	// ErrEnvCollision is returned when a package env key clashes with an existing layer or reserved key.
	ErrEnvCollision = errors.New("env collision")

	sha256DigestRe = regexp.MustCompile(`^sha256:([0-9a-f]{64})$`)
	refDigestRe    = regexp.MustCompile(`@(sha256:[0-9a-f]{64})$`)
)

// DigestVerifier verifies that the resolved OCI reference matches the given pinned digest.
// Callers may inject a registry/content verifier; when nil, only reference pinning and
// ExpectedDigest / ObservedDigest checks run.
type DigestVerifier func(reference, pinnedDigest string) error

// Request describes a mid-turn `/agent-toolset add <pkg>` operation.
type Request struct {
	// Catalogue is the validated declarative layer/toolset catalogue.
	Catalogue *mountspec.Catalogue
	// ToolsetName is an optional toolset name from Catalogue.Toolsets.
	ToolsetName string
	// Toolset is the base toolset spec. When ToolsetName is set and Toolset has no
	// Layers/BasePath/ImageVolumes/ImagePaths/CachePath/Env/Defaults, it is loaded from Catalogue.
	Toolset mountspec.ToolsetSpec
	// AttachedLayers lists layer names already attached during this session
	// (in addition to Toolset.Layers).
	AttachedLayers []string
	// Package is the catalogue layer name requested via `add <pkg>`.
	Package string
	// ExpectedDigest is an optional caller-pinned digest (sha256:<64 lowercase hex>).
	ExpectedDigest string
	// ObservedDigest is an optional content/image digest observed when staging the layer.
	ObservedDigest string
	// VerifyDigest is an optional callback to verify digest integrity before planning.
	VerifyDigest DigestVerifier
}

// Plan is the immutable, atomic hot-load plan produced by Resolve.
// Applying a Plan adds a new read-only OCI layer and appends PATH/env deltas
// without mutating or disrupting already-mounted layers or active processes.
type Plan struct {
	Package          string                     `json:"package"`
	Status           string                     `json:"status"`
	Idempotent       bool                       `json:"idempotent"`
	Reference        string                     `json:"reference"`
	Digest           string                     `json:"digest"`
	MountPath        string                     `json:"mountPath"`
	Volume           *mountspec.VolumeSpec      `json:"volume,omitempty"`
	VolumeMount      *mountspec.VolumeMountSpec `json:"volumeMount,omitempty"`
	PathEntries      []string                   `json:"pathEntries,omitempty"`
	PathDelta        string                     `json:"pathDelta,omitempty"`
	ComposedPath     string                     `json:"composedPath,omitempty"`
	EnvDelta         map[string]string          `json:"envDelta,omitempty"`
	AlreadyAttached  []string                   `json:"alreadyAttached,omitempty"`
	ActiveLayers     []string                   `json:"activeLayers,omitempty"`
	AgentLayers      string                     `json:"agentLayers,omitempty"`
	Atomic           bool                       `json:"atomic"`
	DisruptsExisting bool                       `json:"disruptsExisting"`
}

// ExtractDigest extracts the trailing sha256:<64 lowercase hex> digest from a
// digest-pinned OCI reference.
func ExtractDigest(reference string) (string, error) {
	if err := mountspec.ValidateDigestPinnedRef(reference); err != nil {
		return "", fmt.Errorf("%w: %v", ErrDigestMismatch, err)
	}
	m := refDigestRe.FindStringSubmatch(reference)
	if len(m) != 2 {
		return "", fmt.Errorf("%w: reference %q missing @sha256 digest", ErrDigestMismatch, reference)
	}
	return m[1], nil
}

func validateDigestFormat(d string) error {
	if !sha256DigestRe.MatchString(d) {
		return fmt.Errorf("%w: digest %q must match sha256:<64 lowercase hex>", ErrDigestMismatch, d)
	}
	return nil
}

func isZeroToolset(ts mountspec.ToolsetSpec) bool {
	return len(ts.Layers) == 0 &&
		len(ts.Defaults) == 0 &&
		ts.BasePath == "" &&
		len(ts.ImageVolumes) == 0 &&
		len(ts.ImagePaths) == 0 &&
		ts.CachePath == "" &&
		len(ts.Env) == 0 &&
		ts.GPU == ""
}

func dedupePreserveOrder(names []string) []string {
	seen := make(map[string]struct{}, len(names))
	out := make([]string, 0, len(names))
	for _, n := range names {
		if n == "" {
			continue
		}
		if _, dup := seen[n]; dup {
			continue
		}
		seen[n] = struct{}{}
		out = append(out, n)
	}
	return out
}

func layerPrefixOrDefault(cat *mountspec.Catalogue) string {
	if cat != nil && cat.LayerPrefix != "" {
		return cat.LayerPrefix
	}
	return mountspec.DefaultLayerPrefix
}

func reservedEnvSet(cat *mountspec.Catalogue) map[string]struct{} {
	set := make(map[string]struct{}, len(mountspec.BuiltInReservedEnv)+len(cat.ReservedEnv))
	for _, k := range mountspec.BuiltInReservedEnv {
		set[k] = struct{}{}
	}
	for _, k := range cat.ReservedEnv {
		set[k] = struct{}{}
	}
	return set
}

func pathsOverlap(a, b string) bool {
	ca := path.Clean(a)
	cb := path.Clean(b)
	if ca == cb || ca == "/" || cb == "/" {
		return true
	}
	return strings.HasPrefix(ca, cb+"/") || strings.HasPrefix(cb, ca+"/")
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func verifyDigestIntegrity(ref, pinned, expected, observed string, verifier DigestVerifier) error {
	if expected != "" {
		if err := validateDigestFormat(expected); err != nil {
			return err
		}
		if pinned != expected {
			return fmt.Errorf("%w: catalogue digest %s does not match expected digest %s", ErrDigestMismatch, pinned, expected)
		}
	}
	if observed != "" {
		if err := validateDigestFormat(observed); err != nil {
			return err
		}
		if pinned != observed {
			return fmt.Errorf("%w: observed digest %s does not match pinned digest %s", ErrDigestMismatch, observed, pinned)
		}
	}
	if verifier != nil {
		if err := verifier(ref, pinned); err != nil {
			return fmt.Errorf("%w: verifier failed for %s: %v", ErrDigestMismatch, ref, err)
		}
	}
	return nil
}

// Resolve validates the request and computes an atomic, non-disruptive hot-load
// plan for adding req.Package mid-turn.
func Resolve(req Request) (*Plan, error) {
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

	ts := req.Toolset
	if req.ToolsetName != "" && isZeroToolset(ts) {
		found, ok := req.Catalogue.Toolsets[req.ToolsetName]
		if !ok {
			return nil, fmt.Errorf("unknown toolset %q", req.ToolsetName)
		}
		ts = found
	}

	layer, ok := req.Catalogue.Layers[pkg]
	if !ok {
		return nil, fmt.Errorf("%w: %q", ErrUnknownPackage, pkg)
	}

	digest, err := ExtractDigest(layer.Reference)
	if err != nil {
		return nil, fmt.Errorf("package %q: %w", pkg, err)
	}
	if err := verifyDigestIntegrity(layer.Reference, digest, req.ExpectedDigest, req.ObservedDigest, req.VerifyDigest); err != nil {
		return nil, fmt.Errorf("package %q: %w", pkg, err)
	}

	// Build ordered snapshot of already-attached layers (base toolset layers + session extras).
	currentExtra := make([]string, 0, len(req.AttachedLayers))
	baseSet := make(map[string]struct{}, len(ts.Layers))
	for _, name := range ts.Layers {
		baseSet[name] = struct{}{}
	}
	for _, name := range dedupePreserveOrder(req.AttachedLayers) {
		if _, inBase := baseSet[name]; !inBase {
			currentExtra = append(currentExtra, name)
		}
	}
	alreadyAttached := append(slices.Clone(ts.Layers), currentExtra...)

	// Validate existing composed state before evaluating the new layer.
	beforeRes, err := mountspec.ComposeLayers(req.Catalogue, ts, currentExtra)
	if err != nil {
		return nil, fmt.Errorf("current session state invalid: %w", err)
	}

	// Idempotent path: package is already attached.
	if slices.Contains(alreadyAttached, pkg) {
		return &Plan{
			Package:          pkg,
			Status:           StatusAlreadyAttached,
			Idempotent:       true,
			Reference:        layer.Reference,
			Digest:           digest,
			MountPath:        layer.MountPath,
			ComposedPath:     beforeRes.Path,
			AlreadyAttached:  alreadyAttached,
			ActiveLayers:     slices.Clone(alreadyAttached),
			AgentLayers:      beforeRes.AgentLayers,
			Atomic:           true,
			DisruptsExisting: false,
		}, nil
	}

	// Check explicit mount path collisions with clear sentinel error.
	if err := checkMountCollisions(req.Catalogue, ts, alreadyAttached, pkg, layer.MountPath); err != nil {
		return nil, err
	}

	// Check explicit env key collisions with already-attached layers/toolset env/defaults.
	if err := checkEnvCollisions(req.Catalogue, ts, alreadyAttached, pkg, layer); err != nil {
		return nil, err
	}

	nextExtra := append(slices.Clone(currentExtra), pkg)
	if _, _, err := mountspec.ResolveSessionLayers(req.Catalogue, req.ToolsetName, ts, nextExtra); err != nil {
		return nil, classifyMountspecError(err)
	}

	afterRes, err := mountspec.ComposeLayers(req.Catalogue, ts, nextExtra)
	if err != nil {
		return nil, classifyMountspecError(err)
	}

	// Compute additive PATH entries for this package only.
	pathEntries := make([]string, 0, len(layer.Path))
	for _, rel := range layer.Path {
		pathEntries = append(pathEntries, path.Join(layer.MountPath, rel))
	}

	// Compute additive env delta (keys introduced by this layer, ${LAYER} expanded).
	var envDelta map[string]string
	if len(layer.Env) > 0 {
		envDelta = make(map[string]string, len(layer.Env))
		for _, k := range sortedKeys(layer.Env) {
			envDelta[k] = strings.ReplaceAll(layer.Env[k], "${LAYER}", layer.MountPath)
		}
	}

	volName := layerPrefixOrDefault(req.Catalogue) + pkg
	vol := &mountspec.VolumeSpec{
		Name: volName,
		Image: mountspec.ImageVolumeSource{
			Reference:  layer.Reference,
			PullPolicy: mountspec.PullPolicyIfNotPresent,
		},
	}
	vm := &mountspec.VolumeMountSpec{
		Name:      volName,
		MountPath: layer.MountPath,
		ReadOnly:  true,
	}

	activeLayers := append(slices.Clone(alreadyAttached), pkg)
	return &Plan{
		Package:          pkg,
		Status:           StatusAdded,
		Idempotent:       false,
		Reference:        layer.Reference,
		Digest:           digest,
		MountPath:        layer.MountPath,
		Volume:           vol,
		VolumeMount:      vm,
		PathEntries:      pathEntries,
		PathDelta:        strings.Join(pathEntries, ":"),
		ComposedPath:     afterRes.Path,
		EnvDelta:         envDelta,
		AlreadyAttached:  alreadyAttached,
		ActiveLayers:     activeLayers,
		AgentLayers:      afterRes.AgentLayers,
		Atomic:           true,
		DisruptsExisting: false,
	}, nil
}

func checkMountCollisions(cat *mountspec.Catalogue, ts mountspec.ToolsetSpec, attached []string, pkg, mountPath string) error {
	for _, pm := range mountspec.BuiltInProtectedMounts {
		if pathsOverlap(mountPath, pm) {
			return fmt.Errorf("%w: package %q mountPath %q overlaps protected system mount %q", ErrMountCollision, pkg, mountPath, pm)
		}
	}
	for _, fm := range cat.FixedMounts {
		if pathsOverlap(mountPath, fm) {
			return fmt.Errorf("%w: package %q mountPath %q overlaps fixed mount %q", ErrMountCollision, pkg, mountPath, fm)
		}
	}
	for _, iv := range ts.ImageVolumes {
		if pathsOverlap(mountPath, iv.MountPath) {
			return fmt.Errorf("%w: package %q mountPath %q overlaps imageVolume %q (%q)", ErrMountCollision, pkg, mountPath, iv.Name, iv.MountPath)
		}
	}
	if ts.CachePath != "" && pathsOverlap(mountPath, ts.CachePath) {
		return fmt.Errorf("%w: package %q mountPath %q overlaps cachePath %q", ErrMountCollision, pkg, mountPath, ts.CachePath)
	}
	for _, existingName := range attached {
		existing := cat.Layers[existingName]
		if pathsOverlap(mountPath, existing.MountPath) {
			return fmt.Errorf("%w: package %q mountPath %q overlaps attached layer %q (%q)", ErrMountCollision, pkg, mountPath, existingName, existing.MountPath)
		}
	}
	for _, rp := range cat.RuntimeImagePaths {
		if pathsOverlap(mountPath, rp) {
			return fmt.Errorf("%w: package %q mountPath %q overlaps runtime image path %q", ErrMountCollision, pkg, mountPath, rp)
		}
	}
	for _, ip := range ts.ImagePaths {
		if pathsOverlap(mountPath, ip) {
			return fmt.Errorf("%w: package %q mountPath %q overlaps toolset image path %q", ErrMountCollision, pkg, mountPath, ip)
		}
	}
	basePath := ts.BasePath
	if basePath == "" {
		basePath = cat.DefaultBasePath
	}
	if basePath != "" {
		for _, entry := range strings.Split(basePath, ":") {
			if entry != "" && pathsOverlap(mountPath, entry) {
				return fmt.Errorf("%w: package %q mountPath %q overlaps base PATH entry %q", ErrMountCollision, pkg, mountPath, entry)
			}
		}
	}
	return nil
}

func checkEnvCollisions(cat *mountspec.Catalogue, ts mountspec.ToolsetSpec, attached []string, pkg string, layer mountspec.LayerSpec) error {
	reserved := reservedEnvSet(cat)
	existingOwner := make(map[string]string)
	for _, name := range attached {
		for k := range cat.Layers[name].Env {
			existingOwner[k] = "layer " + name
		}
	}
	for k := range ts.Defaults {
		existingOwner[k] = "toolset default"
	}
	for k := range ts.Env {
		existingOwner[k] = "toolset env"
	}
	for _, k := range sortedKeys(layer.Env) {
		if _, isReserved := reserved[k]; isReserved {
			return fmt.Errorf("%w: package %q env key %q is reserved", ErrEnvCollision, pkg, k)
		}
		if owner, clash := existingOwner[k]; clash {
			return fmt.Errorf("%w: package %q env key %q clashes with %s", ErrEnvCollision, pkg, k, owner)
		}
	}
	return nil
}

func classifyMountspecError(err error) error {
	msg := err.Error()
	switch {
	case strings.Contains(msg, "overlaps") || strings.Contains(msg, "collides"):
		return fmt.Errorf("%w: %v", ErrMountCollision, err)
	case strings.Contains(msg, "env key"):
		return fmt.Errorf("%w: %v", ErrEnvCollision, err)
	default:
		return err
	}
}
