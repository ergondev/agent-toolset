// Package mountspec defines the declarative, consumer-agnostic contract for
// mounting read-only OCI image-volume layers and composing toolset environments.
package mountspec

const (
	// LayerNameMax is the maximum length of a layer DNS label name.
	// With the default "layer-" prefix (6 chars), volume names stay <= 61 chars.
	LayerNameMax = 55

	// VolumeNameMax is the maximum length of a Kubernetes volume name (RFC 1123 DNS label).
	VolumeNameMax = 63

	// ToolsetNameMax is the maximum length of a toolset name.
	ToolsetNameMax = 63

	// DefaultLayerPrefix is prepended to layer names when forming volume names.
	DefaultLayerPrefix = "layer-"

	// DefaultVolumePrefix is prepended to image volume names when forming volume names.
	DefaultVolumePrefix = "toolset-"

	// DefaultLocalBinMarker marks where session extra layer paths are inserted in PATH.
	DefaultLocalBinMarker = "/usr/local/bin"

	// PullPolicyIfNotPresent is the image pull policy used for read-only OCI image volumes.
	PullPolicyIfNotPresent = "IfNotPresent"

	// MaxCatalogueBytes caps CLI catalogue file reads (10 MiB).
	MaxCatalogueBytes = 10 << 20
)

// BuiltInReservedEnv keys are always reserved regardless of Catalogue.ReservedEnv.
var BuiltInReservedEnv = []string{
	"PATH",
	"LD_PRELOAD",
	"LD_LIBRARY_PATH",
	"LD_AUDIT",
}

// BuiltInProtectedMounts are core Linux system mount paths that layers and
// toolset volumes must never overlap, even when Catalogue.FixedMounts is empty.
var BuiltInProtectedMounts = []string{
	"/proc",
	"/sys",
	"/dev",
	"/etc",
	"/run",
	"/var/run",
}

// LayerSpec declares a single digest-pinned read-only OCI layer.
type LayerSpec struct {
	Reference string            `json:"reference" yaml:"reference"`
	MountPath string            `json:"mountPath" yaml:"mountPath"`
	Path      []string          `json:"path,omitempty" yaml:"path,omitempty"`
	Env       map[string]string `json:"env,omitempty" yaml:"env,omitempty"`
	Default   map[string]string `json:"default,omitempty" yaml:"default,omitempty"`
}

// ImageVolumeSpec declares an additional OCI image volume attached to a toolset.
type ImageVolumeSpec struct {
	Name      string `json:"name" yaml:"name"`
	Reference string `json:"reference" yaml:"reference"`
	MountPath string `json:"mountPath" yaml:"mountPath"`
	Optional  bool   `json:"optional,omitempty" yaml:"optional,omitempty"`
}

// ToolsetSpec declares a named toolset composed of layers, defaults, and mounts.
type ToolsetSpec struct {
	Layers       []string          `json:"layers,omitempty" yaml:"layers,omitempty"`
	Defaults     map[string]string `json:"defaults,omitempty" yaml:"defaults,omitempty"`
	BasePath     string            `json:"basePath,omitempty" yaml:"basePath,omitempty"`
	ImageVolumes []ImageVolumeSpec `json:"imageVolumes,omitempty" yaml:"imageVolumes,omitempty"`
	ImagePaths   []string          `json:"imagePaths,omitempty" yaml:"imagePaths,omitempty"`
	CachePath    string            `json:"cachePath,omitempty" yaml:"cachePath,omitempty"`
	Env          map[string]string `json:"env,omitempty" yaml:"env,omitempty"`
	GPU          string            `json:"gpu,omitempty" yaml:"gpu,omitempty"`
}

// Catalogue is the root declarative document describing layers, toolsets, and policies.
type Catalogue struct {
	Layers            map[string]LayerSpec   `json:"layers,omitempty" yaml:"layers,omitempty"`
	Toolsets          map[string]ToolsetSpec `json:"toolsets,omitempty" yaml:"toolsets,omitempty"`
	FixedMounts       []string               `json:"fixedMounts,omitempty" yaml:"fixedMounts,omitempty"`
	RuntimeImagePaths []string               `json:"runtimeImagePaths,omitempty" yaml:"runtimeImagePaths,omitempty"`
	DefaultBasePath   string                 `json:"defaultBasePath,omitempty" yaml:"defaultBasePath,omitempty"`
	LocalBinMarker    string                 `json:"localBinMarker,omitempty" yaml:"localBinMarker,omitempty"`
	ReservedEnv       []string               `json:"reservedEnv,omitempty" yaml:"reservedEnv,omitempty"`
	LayerPrefix       string                 `json:"layerPrefix,omitempty" yaml:"layerPrefix,omitempty"`
	VolumePrefix      string                 `json:"volumePrefix,omitempty" yaml:"volumePrefix,omitempty"`
}

// ImageVolumeSource describes a Kubernetes OCI image volume source.
type ImageVolumeSource struct {
	Reference  string `json:"reference" yaml:"reference"`
	PullPolicy string `json:"pullPolicy" yaml:"pullPolicy"`
}

// VolumeSpec describes a Kubernetes-compatible volume backed by an OCI image.
type VolumeSpec struct {
	Name  string            `json:"name" yaml:"name"`
	Image ImageVolumeSource `json:"image" yaml:"image"`
}

// VolumeMountSpec describes a Kubernetes-compatible read-only volume mount.
type VolumeMountSpec struct {
	Name      string `json:"name" yaml:"name"`
	MountPath string `json:"mountPath" yaml:"mountPath"`
	ReadOnly  bool   `json:"readOnly" yaml:"readOnly"`
}

// ComposeResult is the deterministic mount, environment, and PATH output of ComposeLayers.
type ComposeResult struct {
	Layers       []string          `json:"layers,omitempty" yaml:"layers,omitempty"`
	Volumes      []VolumeSpec      `json:"volumes,omitempty" yaml:"volumes,omitempty"`
	VolumeMounts []VolumeMountSpec `json:"volumeMounts,omitempty" yaml:"volumeMounts,omitempty"`
	Env          map[string]string `json:"env,omitempty" yaml:"env,omitempty"`
	Path         string            `json:"path,omitempty" yaml:"path,omitempty"`
	AgentLayers  string            `json:"agentLayers,omitempty" yaml:"agentLayers,omitempty"`
}

// Options allows callers to override catalogue defaults when composing.
type Options struct {
	LocalBinMarker string `json:"localBinMarker,omitempty" yaml:"localBinMarker,omitempty"`
	LayerPrefix    string `json:"layerPrefix,omitempty" yaml:"layerPrefix,omitempty"`
	VolumePrefix   string `json:"volumePrefix,omitempty" yaml:"volumePrefix,omitempty"`
}

func (c *Catalogue) layerPrefix() string {
	if c != nil && c.LayerPrefix != "" {
		return c.LayerPrefix
	}
	return DefaultLayerPrefix
}

func (c *Catalogue) volumePrefix() string {
	if c != nil && c.VolumePrefix != "" {
		return c.VolumePrefix
	}
	return DefaultVolumePrefix
}

func (c *Catalogue) localBinMarker() string {
	if c != nil && c.LocalBinMarker != "" {
		return c.LocalBinMarker
	}
	return DefaultLocalBinMarker
}

func (c *Catalogue) reservedEnvSet() map[string]struct{} {
	set := make(map[string]struct{}, len(BuiltInReservedEnv)+len(c.ReservedEnv))
	for _, k := range BuiltInReservedEnv {
		set[k] = struct{}{}
	}
	if c != nil {
		for _, k := range c.ReservedEnv {
			set[k] = struct{}{}
		}
	}
	return set
}

func (c *Catalogue) effectiveFixedMounts() []string {
	out := make([]string, 0, len(BuiltInProtectedMounts)+len(c.FixedMounts))
	out = append(out, BuiltInProtectedMounts...)
	if c != nil {
		out = append(out, c.FixedMounts...)
	}
	return out
}
