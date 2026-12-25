package mountspec

import (
	"errors"
	"path"
	"slices"
	"strings"
)

// LayerTag extracts the OCI tag from a digest-pinned reference of the form
// name:tag@sha256:<hex>. If the reference has no tag, it returns "sha256-"
// followed by the first 12 hex characters of the digest (19 characters total).
func LayerTag(reference string) string {
	m := digestPinRe.FindStringSubmatchIndex(reference)
	if m == nil {
		return ""
	}
	prefix := reference[:m[0]]
	digestHex := reference[m[2]:m[3]]

	lastSlash := strings.LastIndex(prefix, "/")
	lastColon := strings.LastIndex(prefix, ":")
	if lastColon > lastSlash && lastColon+1 < len(prefix) {
		return prefix[lastColon+1:]
	}
	return "sha256-" + digestHex[:12]
}

// ComposeLayers validates and builds the deterministic read-only OCI image
// volume specs, volume mounts, environment map, PATH, and AgentLayers label
// for a toolset plus any session extra layers.
func ComposeLayers(cat *Catalogue, ts ToolsetSpec, extra []string) (*ComposeResult, error) {
	if cat == nil {
		return nil, errors.New("catalogue must not be nil")
	}
	if err := validateVolumePrefix("layerPrefix", cat.LayerPrefix); err != nil {
		return nil, err
	}
	if err := validateVolumePrefix("volumePrefix", cat.VolumePrefix); err != nil {
		return nil, err
	}
	if err := validateBasePath(ts.BasePath); err != nil {
		return nil, err
	}
	if err := validateBasePath(cat.DefaultBasePath); err != nil {
		return nil, err
	}

	all := append(slices.Clone(ts.Layers), extra...)
	taken := takenMountsForToolset(ts)
	if err := CheckLayers(cat, all, ts.Defaults, cat.FixedMounts, taken); err != nil {
		return nil, err
	}
	if err := checkExtraLayerOverlaps(cat, ts, extra); err != nil {
		return nil, err
	}

	if len(all) == 0 && len(ts.ImageVolumes) == 0 && len(ts.Env) == 0 && ts.BasePath == "" {
		return &ComposeResult{}, nil
	}

	layerPrefix := cat.layerPrefix()
	volPrefix := cat.volumePrefix()
	res := &ComposeResult{
		Layers:       all,
		Volumes:      make([]VolumeSpec, 0, len(all)+len(ts.ImageVolumes)),
		VolumeMounts: make([]VolumeMountSpec, 0, len(all)+len(ts.ImageVolumes)),
		Env:          make(map[string]string),
	}

	reserved := cat.reservedEnvSet()
	for _, iv := range ts.ImageVolumes {
		volName := volPrefix + iv.Name
		if !isValidDNSLabel(volName, VolumeNameMax) {
			return nil, errors.New("invalid imageVolume volume name: " + volName)
		}
		if err := validateImageVolumeRef(iv.Reference); err != nil {
			return nil, err
		}
		if err := validateAbsMountPath(iv.MountPath); err != nil {
			return nil, err
		}
		res.Volumes = append(res.Volumes, VolumeSpec{
			Name: volName,
			Image: ImageVolumeSource{
				Reference:  iv.Reference,
				PullPolicy: PullPolicyIfNotPresent,
			},
		})
		res.VolumeMounts = append(res.VolumeMounts, VolumeMountSpec{
			Name:      volName,
			MountPath: iv.MountPath,
			ReadOnly:  true,
		})
	}

	agentTags := make([]string, 0, len(all))
	for _, name := range all {
		layer := cat.Layers[name]
		volName := layerPrefix + name
		res.Volumes = append(res.Volumes, VolumeSpec{
			Name: volName,
			Image: ImageVolumeSource{
				Reference:  layer.Reference,
				PullPolicy: PullPolicyIfNotPresent,
			},
		})
		res.VolumeMounts = append(res.VolumeMounts, VolumeMountSpec{
			Name:      volName,
			MountPath: layer.MountPath,
			ReadOnly:  true,
		})
		for _, k := range sortedKeys(layer.Env) {
			res.Env[k] = strings.ReplaceAll(layer.Env[k], "${LAYER}", layer.MountPath)
		}
		agentTags = append(agentTags, name+"@"+LayerTag(layer.Reference))
	}

	for _, k := range sortedKeys(ts.Defaults) {
		layerName := ts.Defaults[k]
		layer := cat.Layers[layerName]
		res.Env[k] = strings.ReplaceAll(layer.Default[k], "${LAYER}", layer.MountPath)
	}

	for _, k := range sortedKeys(ts.Env) {
		if !envNameRe.MatchString(k) {
			return nil, errors.New("invalid toolset env key: " + k)
		}
		if _, isReserved := reserved[k]; isReserved {
			return nil, errors.New("reserved toolset env key: " + k)
		}
		if strings.ContainsRune(ts.Env[k], '\x00') {
			return nil, errors.New("toolset env value must not contain NUL: " + k)
		}
		if _, exists := res.Env[k]; exists {
			return nil, errors.New("toolset env key clashes with layer or default env: " + k)
		}
		res.Env[k] = ts.Env[k]
	}

	var toolsetPaths []string
	for _, name := range ts.Layers {
		layer := cat.Layers[name]
		for _, rel := range layer.Path {
			toolsetPaths = append(toolsetPaths, path.Join(layer.MountPath, rel))
		}
	}
	var extraPaths []string
	for _, name := range extra {
		layer := cat.Layers[name]
		for _, rel := range layer.Path {
			extraPaths = append(extraPaths, path.Join(layer.MountPath, rel))
		}
	}

	baseStr := ts.BasePath
	if baseStr == "" {
		baseStr = cat.DefaultBasePath
	}
	var baseParts []string
	if baseStr != "" {
		for _, entry := range strings.Split(baseStr, ":") {
			if entry != "" {
				baseParts = append(baseParts, entry)
			}
		}
	}

	marker := cat.localBinMarker()
	var before, after []string
	if idx := slices.Index(baseParts, marker); idx >= 0 {
		before = baseParts[:idx+1]
		after = baseParts[idx+1:]
	} else {
		before = nil
		after = baseParts
	}

	pathParts := make([]string, 0, len(toolsetPaths)+len(before)+len(extraPaths)+len(after))
	pathParts = append(pathParts, toolsetPaths...)
	pathParts = append(pathParts, before...)
	pathParts = append(pathParts, extraPaths...)
	pathParts = append(pathParts, after...)
	res.Path = strings.Join(pathParts, ":")
	res.AgentLayers = strings.Join(agentTags, ",")

	if len(res.Env) == 0 {
		res.Env = nil
	}
	return res, nil
}
