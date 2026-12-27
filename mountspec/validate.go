package mountspec

import (
	"errors"
	"fmt"
	"path"
	"regexp"
	"slices"
	"sort"
	"strings"
)

var (
	dnsLabelRe    = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]*[a-z0-9])?$`)
	toolsetNameRe = regexp.MustCompile(`^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$`)
	digestPinRe   = regexp.MustCompile(`@sha256:([0-9a-f]{64})$`)
	envNameRe     = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)
	reservedEnvRe = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*\*?$`)
	ociDomainRe   = regexp.MustCompile(`^(?:localhost|[a-zA-Z0-9](?:[a-zA-Z0-9-]*[a-zA-Z0-9])?(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9-]*[a-zA-Z0-9])?)*:[0-9]{1,5}|[a-zA-Z0-9](?:[a-zA-Z0-9-]*[a-zA-Z0-9])?(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9-]*[a-zA-Z0-9])?)+)$`)
	ociPathCompRe = regexp.MustCompile(`^[a-z0-9]+(?:(?:[._]|__|[-]*)[a-z0-9]+)*$`)
	ociTagRe      = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9._-]{0,127}$`)
)

func hasControlOrWhitespace(s string) bool {
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return true
		}
	}
	return false
}

func isValidDNSLabel(name string, maxLen int) bool {
	return name != "" && len(name) <= maxLen && dnsLabelRe.MatchString(name)
}

func hasDotDotSegment(p string) bool {
	for _, seg := range strings.Split(p, "/") {
		if seg == ".." {
			return true
		}
	}
	return false
}

func validateAbsMountPath(p string) error {
	if p == "" {
		return errors.New("path must not be empty")
	}
	if strings.ContainsAny(p, ":\x00") || hasControlOrWhitespace(p) {
		return fmt.Errorf("path %q must not contain ':', NUL, or control characters", p)
	}
	if !strings.HasPrefix(p, "/") {
		return fmt.Errorf("path %q must be absolute", p)
	}
	if hasDotDotSegment(p) {
		return fmt.Errorf("path %q must not contain '..'", p)
	}
	if path.Clean(p) != p {
		return fmt.Errorf("path %q must be normalised (expected %q)", p, path.Clean(p))
	}
	if p == "/" {
		return errors.New("path must not be '/'")
	}
	return nil
}

func validateAbsPath(p string) error {
	if p == "" {
		return errors.New("path must not be empty")
	}
	if strings.ContainsAny(p, ":\x00") || hasControlOrWhitespace(p) {
		return fmt.Errorf("path %q must not contain ':', NUL, or control characters", p)
	}
	if !strings.HasPrefix(p, "/") {
		return fmt.Errorf("path %q must be absolute", p)
	}
	if hasDotDotSegment(p) {
		return fmt.Errorf("path %q must not contain '..'", p)
	}
	if path.Clean(p) != p {
		return fmt.Errorf("path %q must be normalised (expected %q)", p, path.Clean(p))
	}
	return nil
}

func validateRelPath(p string) error {
	if p == "" {
		return errors.New("relative path must not be empty")
	}
	if strings.ContainsAny(p, ":\x00") || hasControlOrWhitespace(p) {
		return fmt.Errorf("relative path %q must not contain ':', NUL, or control characters", p)
	}
	if strings.HasPrefix(p, "/") {
		return fmt.Errorf("relative path %q must not be absolute", p)
	}
	if hasDotDotSegment(p) {
		return fmt.Errorf("relative path %q must not contain '..'", p)
	}
	if path.Clean(p) != p {
		return fmt.Errorf("relative path %q must be normalised (expected %q)", p, path.Clean(p))
	}
	if p == "." {
		return errors.New("relative path must not be '.'")
	}
	return nil
}

func validateBasePath(basePath string) error {
	if basePath == "" {
		return nil
	}
	for _, entry := range strings.Split(basePath, ":") {
		if err := validateAbsPath(entry); err != nil {
			return fmt.Errorf("invalid basePath entry: %w", err)
		}
	}
	return nil
}

func validateOCIRepositoryAndTag(nameAndTag string) error {
	if nameAndTag == "" {
		return errors.New("must include a repository name before @sha256")
	}
	if strings.Contains(nameAndTag, "@") {
		return fmt.Errorf("reference prefix %q must not contain '@'", nameAndTag)
	}
	if strings.Contains(nameAndTag, "://") {
		return fmt.Errorf("reference prefix %q must not include a URL scheme", nameAndTag)
	}

	repo := nameAndTag
	lastSlash := strings.LastIndex(nameAndTag, "/")
	lastColon := strings.LastIndex(nameAndTag, ":")
	if lastColon > lastSlash {
		tag := nameAndTag[lastColon+1:]
		if !ociTagRe.MatchString(tag) {
			return fmt.Errorf("invalid OCI tag %q", tag)
		}
		repo = nameAndTag[:lastColon]
	}

	parts := strings.Split(repo, "/")
	if len(parts) == 0 {
		return errors.New("repository name must not be empty")
	}
	startIdx := 0
	if len(parts) > 1 && (strings.ContainsAny(parts[0], ".:") || parts[0] == "localhost") {
		if !ociDomainRe.MatchString(parts[0]) {
			return fmt.Errorf("invalid OCI registry domain %q", parts[0])
		}
		startIdx = 1
	}
	if startIdx >= len(parts) {
		return fmt.Errorf("repository path missing after registry %q", parts[0])
	}
	for _, comp := range parts[startIdx:] {
		if !ociPathCompRe.MatchString(comp) {
			return fmt.Errorf("invalid OCI repository path component %q", comp)
		}
	}
	return nil
}

func validateDigestPinnedRef(ref string) error {
	if ref == "" {
		return errors.New("reference must not be empty")
	}
	if hasControlOrWhitespace(ref) || strings.Contains(ref, " ") {
		return fmt.Errorf("reference %q must not contain whitespace or control characters", ref)
	}
	idx := digestPinRe.FindStringIndex(ref)
	if idx == nil {
		return fmt.Errorf("reference %q must end with @sha256:<64 lowercase hex>", ref)
	}
	if idx[0] == 0 {
		return fmt.Errorf("reference %q must include a repository name before @sha256", ref)
	}
	if err := validateOCIRepositoryAndTag(ref[:idx[0]]); err != nil {
		return fmt.Errorf("reference %q: %w", ref, err)
	}
	return nil
}

func validateImageVolumeRef(ref string) error {
	if ref == "" {
		return errors.New("reference must not be empty")
	}
	if hasControlOrWhitespace(ref) || strings.Contains(ref, " ") {
		return fmt.Errorf("reference %q must not contain whitespace or control characters", ref)
	}
	if strings.Contains(ref, "@") {
		return validateDigestPinnedRef(ref)
	}
	if err := validateOCIRepositoryAndTag(ref); err != nil {
		return fmt.Errorf("reference %q: %w", ref, err)
	}
	return nil
}

// pathsOverlap reports whether two absolute paths are identical or one is an
// ancestor of the other. Sibling prefixes such as /opt/foo and /opt/foobar do
// not overlap.
func pathsOverlap(a, b string) bool {
	ca := path.Clean(a)
	cb := path.Clean(b)
	if ca == cb {
		return true
	}
	if ca == "/" || cb == "/" {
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

func isReservedEnv(key string, reserved map[string]struct{}) bool {
	if _, ok := reserved[key]; ok {
		return true
	}
	for pattern := range reserved {
		if strings.HasSuffix(pattern, "*") && strings.HasPrefix(key, strings.TrimSuffix(pattern, "*")) {
			return true
		}
	}
	return false
}

// ValidateLayer validates a single layer name and its specification against
// naming, digest pinning, path normalisation, and reserved environment rules.
func ValidateLayer(name string, layer LayerSpec, reservedEnv map[string]struct{}) error {
	if !isValidDNSLabel(name, LayerNameMax) {
		return fmt.Errorf("layer name %q must be a lowercase DNS label of at most %d characters", name, LayerNameMax)
	}
	if err := validateDigestPinnedRef(layer.Reference); err != nil {
		return fmt.Errorf("layer %q: %w", name, err)
	}
	if err := validateAbsMountPath(layer.MountPath); err != nil {
		return fmt.Errorf("layer %q mountPath: %w", name, err)
	}
	for i, p := range layer.Path {
		if err := validateRelPath(p); err != nil {
			return fmt.Errorf("layer %q path[%d]: %w", name, i, err)
		}
	}
	effectiveReserved := make(map[string]struct{}, len(BuiltInReservedEnv)+len(reservedEnv))
	for _, k := range BuiltInReservedEnv {
		effectiveReserved[k] = struct{}{}
	}
	for k := range reservedEnv {
		effectiveReserved[k] = struct{}{}
	}
	for _, k := range sortedKeys(layer.Env) {
		if !envNameRe.MatchString(k) {
			return fmt.Errorf("layer %q env key %q is not a valid environment variable name", name, k)
		}
		if isReservedEnv(k, effectiveReserved) {
			return fmt.Errorf("layer %q env key %q is reserved", name, k)
		}
		if strings.ContainsRune(layer.Env[k], '\x00') {
			return fmt.Errorf("layer %q env %q value must not contain NUL", name, k)
		}
	}
	for _, k := range sortedKeys(layer.Default) {
		if !envNameRe.MatchString(k) {
			return fmt.Errorf("layer %q default key %q is not a valid environment variable name", name, k)
		}
		if isReservedEnv(k, effectiveReserved) {
			return fmt.Errorf("layer %q default key %q is reserved", name, k)
		}
		if _, exists := layer.Env[k]; exists {
			return fmt.Errorf("layer %q key %q must not appear in both env and default", name, k)
		}
		if strings.ContainsRune(layer.Default[k], '\x00') {
			return fmt.Errorf("layer %q default %q value must not contain NUL", name, k)
		}
	}
	return nil
}

type namedMount struct {
	label string
	path  string
}

// CheckLayers validates a set of layer names and defaults against the catalogue,
// checking existence, duplicates, mount overlaps, env ownership, and default bindings.
func CheckLayers(cat *Catalogue, names []string, defaults map[string]string, fixedMounts, takenMounts []string) error {
	if cat == nil {
		return errors.New("catalogue must not be nil")
	}
	reserved := cat.reservedEnvSet()

	mounts := make([]namedMount, 0, len(BuiltInProtectedMounts)+len(fixedMounts)+len(takenMounts)+len(names))
	for _, pm := range BuiltInProtectedMounts {
		mounts = append(mounts, namedMount{label: "protected system mount", path: pm})
	}
	for _, fm := range fixedMounts {
		mounts = append(mounts, namedMount{label: "fixed mount", path: fm})
	}
	for _, tm := range takenMounts {
		mounts = append(mounts, namedMount{label: "taken mount", path: tm})
	}

	layerPrefix := cat.layerPrefix()
	seen := make(map[string]struct{}, len(names))
	envOwner := make(map[string]string)
	included := make(map[string]LayerSpec, len(names))

	for _, name := range names {
		layer, ok := cat.Layers[name]
		if !ok {
			return fmt.Errorf("unknown layer %q", name)
		}
		if _, dup := seen[name]; dup {
			return fmt.Errorf("duplicate layer %q", name)
		}
		seen[name] = struct{}{}

		if err := ValidateLayer(name, layer, reserved); err != nil {
			return err
		}
		if !isValidDNSLabel(layerPrefix+name, VolumeNameMax) {
			return fmt.Errorf("layer %q full volume name %q must be a valid DNS label of at most %d characters", name, layerPrefix+name, VolumeNameMax)
		}

		for _, m := range mounts {
			if pathsOverlap(layer.MountPath, m.path) {
				return fmt.Errorf("layer %q mountPath %q overlaps %s %q", name, layer.MountPath, m.label, m.path)
			}
		}
		mounts = append(mounts, namedMount{label: "layer " + name, path: layer.MountPath})

		for _, k := range sortedKeys(layer.Env) {
			if prev, exists := envOwner[k]; exists {
				return fmt.Errorf("env key %q is owned by both layer %q and layer %q", k, prev, name)
			}
			envOwner[k] = name
		}
		included[name] = layer
	}

	for _, k := range sortedKeys(defaults) {
		if !envNameRe.MatchString(k) {
			return fmt.Errorf("default env key %q is not a valid environment variable name", k)
		}
		if isReservedEnv(k, reserved) {
			return fmt.Errorf("default env key %q is reserved", k)
		}
		if owner, exists := envOwner[k]; exists {
			return fmt.Errorf("default env key %q clashes with env owned by layer %q", k, owner)
		}
		targetLayer := defaults[k]
		layer, ok := included[targetLayer]
		if !ok {
			return fmt.Errorf("default env key %q references layer %q which is not included", k, targetLayer)
		}
		if _, offers := layer.Default[k]; !offers {
			return fmt.Errorf("default env key %q is not offered by layer %q", k, targetLayer)
		}
	}
	return nil
}

// validateToolsetVolumesAndCache validates ts.ImageVolumes and ts.CachePath
// against built-in protected mounts, catalogue fixed mounts, duplicates, and
// pairwise mount overlaps, returning the list of taken mount paths and volume names.
func validateToolsetVolumesAndCache(cat *Catalogue, label string, ts ToolsetSpec) (takenMounts []string, volNames map[string]struct{}, err error) {
	volPrefix := cat.volumePrefix()
	fixedMounts := cat.effectiveFixedMounts()
	seenVol := make(map[string]struct{}, len(ts.ImageVolumes))
	volNames = make(map[string]struct{}, len(ts.ImageVolumes))
	takenMounts = make([]string, 0, len(ts.ImageVolumes)+1)

	for i, iv := range ts.ImageVolumes {
		if !isValidDNSLabel(iv.Name, VolumeNameMax) {
			return nil, nil, fmt.Errorf("%simageVolumes[%d] name %q must be a lowercase DNS label", label, i, iv.Name)
		}
		fullVol := volPrefix + iv.Name
		if !isValidDNSLabel(fullVol, VolumeNameMax) {
			return nil, nil, fmt.Errorf("%simageVolumes[%d] full volume name %q must be a valid DNS label of at most %d characters", label, i, fullVol, VolumeNameMax)
		}
		if _, dup := seenVol[iv.Name]; dup {
			return nil, nil, fmt.Errorf("%sduplicate imageVolume name %q", label, iv.Name)
		}
		seenVol[iv.Name] = struct{}{}
		volNames[fullVol] = struct{}{}

		if err := validateImageVolumeRef(iv.Reference); err != nil {
			return nil, nil, fmt.Errorf("%simageVolumes[%d]: %w", label, i, err)
		}
		if err := validateAbsMountPath(iv.MountPath); err != nil {
			return nil, nil, fmt.Errorf("%simageVolumes[%d] mountPath: %w", label, i, err)
		}
		for _, fm := range fixedMounts {
			if pathsOverlap(iv.MountPath, fm) {
				return nil, nil, fmt.Errorf("%simageVolume %q mountPath %q overlaps fixed mount %q", label, iv.Name, iv.MountPath, fm)
			}
		}
		for _, prev := range takenMounts {
			if pathsOverlap(iv.MountPath, prev) {
				return nil, nil, fmt.Errorf("%simageVolume %q mountPath %q overlaps %q", label, iv.Name, iv.MountPath, prev)
			}
		}
		takenMounts = append(takenMounts, iv.MountPath)
	}

	if ts.CachePath != "" {
		if err := validateAbsMountPath(ts.CachePath); err != nil {
			return nil, nil, fmt.Errorf("%scachePath: %w", label, err)
		}
		for _, fm := range fixedMounts {
			if pathsOverlap(ts.CachePath, fm) {
				return nil, nil, fmt.Errorf("%scachePath %q overlaps fixed mount %q", label, ts.CachePath, fm)
			}
		}
		for _, prev := range takenMounts {
			if pathsOverlap(ts.CachePath, prev) {
				return nil, nil, fmt.Errorf("%scachePath %q overlaps %q", label, ts.CachePath, prev)
			}
		}
		takenMounts = append(takenMounts, ts.CachePath)
	}

	return takenMounts, volNames, nil
}

// ValidateToolset validates a toolset name and its specification against the catalogue.
func ValidateToolset(cat *Catalogue, name string, ts ToolsetSpec) error {
	if cat == nil {
		return errors.New("catalogue must not be nil")
	}
	if name == "" || len(name) > ToolsetNameMax || !toolsetNameRe.MatchString(name) {
		return fmt.Errorf("toolset name %q must match %s and be at most %d characters", name, toolsetNameRe.String(), ToolsetNameMax)
	}
	switch ts.GPU {
	case "", "none", "optional", "required":
	default:
		return fmt.Errorf("toolset %q gpu %q must be one of \"\", \"none\", \"optional\", \"required\"", name, ts.GPU)
	}

	label := fmt.Sprintf("toolset %q ", name)
	takenMounts, volNames, err := validateToolsetVolumesAndCache(cat, label, ts)
	if err != nil {
		return err
	}

	for i, p := range ts.ImagePaths {
		if err := validateAbsMountPath(p); err != nil {
			return fmt.Errorf("toolset %q imagePaths[%d]: %w", name, i, err)
		}
	}

	if err := validateBasePath(ts.BasePath); err != nil {
		return fmt.Errorf("toolset %q: %w", name, err)
	}

	if err := CheckLayers(cat, ts.Layers, ts.Defaults, cat.FixedMounts, takenMounts); err != nil {
		return fmt.Errorf("toolset %q: %w", name, err)
	}
	layerPrefix := cat.layerPrefix()
	for _, lname := range ts.Layers {
		if _, collides := volNames[layerPrefix+lname]; collides {
			return fmt.Errorf("toolset %q layer %q volume name %q collides with imageVolume", name, lname, layerPrefix+lname)
		}
	}

	reserved := cat.reservedEnvSet()
	layerEnvOwner := make(map[string]string)
	for _, lname := range ts.Layers {
		for k := range cat.Layers[lname].Env {
			layerEnvOwner[k] = lname
		}
	}
	for _, k := range sortedKeys(ts.Env) {
		if !envNameRe.MatchString(k) {
			return fmt.Errorf("toolset %q env key %q is not a valid environment variable name", name, k)
		}
		if isReservedEnv(k, reserved) {
			return fmt.Errorf("toolset %q env key %q is reserved", name, k)
		}
		if strings.ContainsRune(ts.Env[k], '\x00') {
			return fmt.Errorf("toolset %q env %q value must not contain NUL", name, k)
		}
		if owner, clashes := layerEnvOwner[k]; clashes {
			return fmt.Errorf("toolset %q env key %q clashes with env owned by layer %q", name, k, owner)
		}
		if _, clashes := ts.Defaults[k]; clashes {
			return fmt.Errorf("toolset %q env key %q clashes with toolset defaults", name, k)
		}
	}
	return nil
}

func validateVolumePrefix(field, prefix string) error {
	if prefix == "" {
		return nil
	}
	// Prefix + a 1-char label must be a valid DNS-1123 label.
	if !isValidDNSLabel(prefix+"a", VolumeNameMax) {
		return fmt.Errorf("%s %q must produce a valid lowercase DNS-1123 label prefix", field, prefix)
	}
	return nil
}

// Validate validates all catalogue metadata, layers, and toolsets.
func (c *Catalogue) Validate() error {
	return ValidateCatalogue(c)
}

// ValidateDigestPinnedRef verifies that ref is a valid OCI image reference
// ending with an immutable @sha256:<64 lowercase hex> digest.
func ValidateDigestPinnedRef(ref string) error {
	return validateDigestPinnedRef(ref)
}

// ValidateCatalogue validates all catalogue metadata, layers, and toolsets.
func ValidateCatalogue(cat *Catalogue) error {
	if cat == nil {
		return errors.New("catalogue must not be nil")
	}
	if err := validateVolumePrefix("layerPrefix", cat.LayerPrefix); err != nil {
		return err
	}
	if err := validateVolumePrefix("volumePrefix", cat.VolumePrefix); err != nil {
		return err
	}
	for i, fm := range cat.FixedMounts {
		if err := validateAbsMountPath(fm); err != nil {
			return fmt.Errorf("fixedMounts[%d]: %w", i, err)
		}
	}
	for i, rp := range cat.RuntimeImagePaths {
		if err := validateAbsMountPath(rp); err != nil {
			return fmt.Errorf("runtimeImagePaths[%d]: %w", i, err)
		}
	}
	if err := validateBasePath(cat.DefaultBasePath); err != nil {
		return fmt.Errorf("defaultBasePath: %w", err)
	}
	if cat.LocalBinMarker != "" {
		if err := validateAbsMountPath(cat.LocalBinMarker); err != nil {
			return fmt.Errorf("localBinMarker: %w", err)
		}
	}
	reserved := cat.reservedEnvSet()
	for i, k := range cat.ReservedEnv {
		if !reservedEnvRe.MatchString(k) {
			return fmt.Errorf("reservedEnv[%d] %q is not a valid environment variable name or prefix pattern", i, k)
		}
	}
	layerPrefix := cat.layerPrefix()
	for _, name := range sortedKeys(cat.Layers) {
		if err := ValidateLayer(name, cat.Layers[name], reserved); err != nil {
			return err
		}
		if !isValidDNSLabel(layerPrefix+name, VolumeNameMax) {
			return fmt.Errorf("layer %q full volume name %q must be a valid DNS label of at most %d characters", name, layerPrefix+name, VolumeNameMax)
		}
	}
	for _, name := range sortedKeys(cat.Toolsets) {
		if err := ValidateToolset(cat, name, cat.Toolsets[name]); err != nil {
			return err
		}
	}
	return nil
}

func takenMountsForToolset(ts ToolsetSpec) []string {
	taken := make([]string, 0, len(ts.ImageVolumes)+1)
	for _, iv := range ts.ImageVolumes {
		taken = append(taken, iv.MountPath)
	}
	if ts.CachePath != "" {
		taken = append(taken, ts.CachePath)
	}
	return taken
}

// ResolveSessionLayers deduplicates and validates session-requested layers against
// the toolset and catalogue. It returns the deduplicated requested list (asked)
// and the subset not already present in ts.Layers (extra).
func ResolveSessionLayers(cat *Catalogue, tsName string, ts ToolsetSpec, requested []string) (asked []string, extra []string, err error) {
	if cat == nil {
		return nil, nil, errors.New("catalogue must not be nil")
	}

	seen := make(map[string]struct{}, len(requested))
	for _, name := range requested {
		if _, dup := seen[name]; dup {
			continue
		}
		if !isValidDNSLabel(name, LayerNameMax) {
			return nil, nil, fmt.Errorf("requested layer name %q must be a lowercase DNS label of at most %d characters", name, LayerNameMax)
		}
		seen[name] = struct{}{}
		asked = append(asked, name)
	}

	if tsName != "" && len(ts.Layers) == 0 && ts.BasePath == "" {
		return nil, nil, fmt.Errorf("toolset %q must define layers or basePath when resolving session layers", tsName)
	}

	baseSet := make(map[string]struct{}, len(ts.Layers))
	for _, name := range ts.Layers {
		baseSet[name] = struct{}{}
	}
	for _, name := range asked {
		if _, exists := baseSet[name]; !exists {
			extra = append(extra, name)
		}
	}

	all := append(slices.Clone(ts.Layers), extra...)
	taken := takenMountsForToolset(ts)
	if err := CheckLayers(cat, all, ts.Defaults, cat.FixedMounts, taken); err != nil {
		return nil, nil, err
	}

	if err := checkExtraLayerOverlaps(cat, ts, extra); err != nil {
		return nil, nil, err
	}
	return asked, extra, nil
}

func checkExtraLayerOverlaps(cat *Catalogue, ts ToolsetSpec, extra []string) error {
	basePath := ts.BasePath
	if basePath == "" {
		basePath = cat.DefaultBasePath
	}
	var basePathDirs []string
	if basePath != "" {
		for _, entry := range strings.Split(basePath, ":") {
			if entry != "" {
				basePathDirs = append(basePathDirs, entry)
			}
		}
	}

	for _, name := range extra {
		mp := cat.Layers[name].MountPath
		for _, rp := range cat.RuntimeImagePaths {
			if pathsOverlap(mp, rp) {
				return fmt.Errorf("session layer %q mountPath %q overlaps runtime image path %q", name, mp, rp)
			}
		}
		for _, ip := range ts.ImagePaths {
			if pathsOverlap(mp, ip) {
				return fmt.Errorf("session layer %q mountPath %q overlaps toolset image path %q", name, mp, ip)
			}
		}
		for _, dir := range basePathDirs {
			if pathsOverlap(mp, dir) {
				return fmt.Errorf("session layer %q mountPath %q overlaps base PATH entry %q", name, mp, dir)
			}
		}
	}
	return nil
}
