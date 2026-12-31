// Command toolset-mount validates declarative toolset/layer catalogues and
// composes read-only OCI image-volume mount specs, environment variables, and PATH.
package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/ergondev/agent-toolset/hotload"
	"github.com/ergondev/agent-toolset/mountspec"
)

func main() {
	if err := run(os.Args[1:], os.Stdout, os.Stderr); err != nil {
		fmt.Fprintf(os.Stderr, "toolset-mount: %v\n", err)
		os.Exit(1)
	}
}

func run(args []string, stdout, stderr io.Writer) error {
	if len(args) == 0 {
		return errors.New("usage: toolset-mount <validate|compose|upsert|add> [flags]")
	}
	switch args[0] {
	case "validate":
		return runValidate(args[1:], stdout, stderr)
	case "compose":
		return runCompose(args[1:], stdout, stderr)
	case "upsert":
		return runUpsert(args[1:], stdout, stderr)
	case "add":
		return runAdd(args[1:], stdout, stderr)
	default:
		return fmt.Errorf("unknown subcommand %q (expected validate, compose, upsert, or add)", args[0])
	}
}

func loadCatalogue(path string) (*mountspec.Catalogue, error) {
	if path == "" {
		return nil, errors.New("-catalogue is required")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("read catalogue: %w", err)
	}
	defer f.Close()

	limited := io.LimitReader(f, mountspec.MaxCatalogueBytes+1)
	data, err := io.ReadAll(limited)
	if err != nil {
		return nil, fmt.Errorf("read catalogue: %w", err)
	}
	if int64(len(data)) > mountspec.MaxCatalogueBytes {
		return nil, fmt.Errorf("catalogue exceeds maximum size of %d bytes", mountspec.MaxCatalogueBytes)
	}
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return nil, errors.New("parse catalogue JSON: top-level value must be a JSON object")
	}

	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.DisallowUnknownFields()
	var cat mountspec.Catalogue
	if err := dec.Decode(&cat); err != nil {
		return nil, fmt.Errorf("parse catalogue JSON: %w", err)
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		return nil, errors.New("parse catalogue JSON: unexpected trailing data after top-level object")
	}
	return &cat, nil
}

func writeJSON(w io.Writer, v any) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}

func runValidate(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("validate", flag.ContinueOnError)
	fs.SetOutput(stderr)
	catPath := fs.String("catalogue", "", "path to catalogue JSON file")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("unexpected positional arguments: %v", fs.Args())
	}
	cat, err := loadCatalogue(*catPath)
	if err != nil {
		return err
	}
	if err := mountspec.ValidateCatalogue(cat); err != nil {
		return err
	}
	return writeJSON(stdout, map[string]any{
		"valid":    true,
		"layers":   len(cat.Layers),
		"toolsets": len(cat.Toolsets),
	})
}

func splitCSV(s string) []string {
	if strings.TrimSpace(s) == "" {
		return nil
	}
	parts := strings.Split(s, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if trimmed := strings.TrimSpace(p); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}

func runCompose(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("compose", flag.ContinueOnError)
	fs.SetOutput(stderr)
	catPath := fs.String("catalogue", "", "path to catalogue JSON file")
	tsName := fs.String("toolset", "", "toolset name from catalogue")
	layersCSV := fs.String("layer", "", "comma-separated session layers to attach")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("unexpected positional arguments: %v", fs.Args())
	}
	cat, err := loadCatalogue(*catPath)
	if err != nil {
		return err
	}
	if err := mountspec.ValidateCatalogue(cat); err != nil {
		return err
	}

	var ts mountspec.ToolsetSpec
	if *tsName != "" {
		var ok bool
		ts, ok = cat.Toolsets[*tsName]
		if !ok {
			return fmt.Errorf("unknown toolset %q", *tsName)
		}
	}

	requested := splitCSV(*layersCSV)
	_, extra, err := mountspec.ResolveSessionLayers(cat, *tsName, ts, requested)
	if err != nil {
		return err
	}
	res, err := mountspec.ComposeLayers(cat, ts, extra)
	if err != nil {
		return err
	}
	return writeJSON(stdout, res)
}

func decodeToolsetEntry(path string) (mountspec.ToolsetSpec, error) {
	var ts mountspec.ToolsetSpec
	data, err := os.ReadFile(path)
	if err != nil {
		return ts, fmt.Errorf("read toolset entry: %w", err)
	}
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return ts, errors.New("parse toolset entry JSON: top-level value must be a JSON object")
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&ts); err != nil {
		return ts, fmt.Errorf("parse toolset entry JSON: %w", err)
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		return ts, errors.New("parse toolset entry JSON: unexpected trailing data after top-level object")
	}
	return ts, nil
}

func writeFileAtomic(target string, data []byte) error {
	mode := os.FileMode(0o644)
	if fi, err := os.Stat(target); err == nil {
		mode = fi.Mode().Perm()
	}
	dir := filepath.Dir(target)
	tmp, err := os.CreateTemp(dir, ".catalogue-*.tmp")
	if err != nil {
		return fmt.Errorf("create temp catalogue file: %w", err)
	}
	tmpPath := tmp.Name()
	cleanup := func() {
		_ = os.Remove(tmpPath)
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		cleanup()
		return fmt.Errorf("write temp catalogue file: %w", err)
	}
	if err := tmp.Chmod(mode); err != nil {
		_ = tmp.Close()
		cleanup()
		return fmt.Errorf("chmod temp catalogue file: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		cleanup()
		return fmt.Errorf("sync temp catalogue file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		cleanup()
		return fmt.Errorf("close temp catalogue file: %w", err)
	}
	if err := os.Rename(tmpPath, target); err != nil {
		cleanup()
		return fmt.Errorf("rename temp catalogue file: %w", err)
	}
	return nil
}

func runUpsert(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("upsert", flag.ContinueOnError)
	fs.SetOutput(stderr)
	catPath := fs.String("catalogue", "", "path to catalogue JSON file")
	outPath := fs.String("out", "", "optional output path (defaults to updating -catalogue atomically in place)")
	tsName := fs.String("toolset", "", "toolset name to insert or update")
	entryPath := fs.String("entry", "", "path to JSON file containing a ToolsetSpec object")
	ref := fs.String("reference", "", "digest-pinned OCI image reference (repo@sha256:...) to upsert as an imageVolume")
	volName := fs.String("volume-name", "", "imageVolume name when using -reference (defaults to toolset name when omitted)")
	mountPath := fs.String("mount-path", "", "absolute mount path for the imageVolume when adding with -reference")
	optional := fs.Bool("optional", false, "mark the imageVolume optional when using -reference")
	layersCSV := fs.String("layer", "", "optional comma-separated layer names to set on the toolset (when -entry is omitted)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("unexpected positional arguments: %v", fs.Args())
	}
	if *tsName == "" {
		return errors.New("-toolset is required")
	}
	if *entryPath == "" && *ref == "" && strings.TrimSpace(*layersCSV) == "" {
		return errors.New("upsert requires at least one of -entry, -reference, or -layer")
	}

	cat, err := loadCatalogue(*catPath)
	if err != nil {
		return err
	}

	var entry mountspec.ToolsetSpec
	if *entryPath != "" {
		if entry, err = decodeToolsetEntry(*entryPath); err != nil {
			return err
		}
	} else if existing, ok := cat.Toolsets[*tsName]; ok {
		entry = existing
	}

	if *entryPath == "" && strings.TrimSpace(*layersCSV) != "" {
		entry.Layers = splitCSV(*layersCSV)
	}

	if *ref != "" {
		if err := mountspec.ValidateDigestPinnedRef(*ref); err != nil {
			return fmt.Errorf("invalid -reference: %w", err)
		}
		name := *volName
		if name == "" {
			name = *tsName
		}
		updated := false
		for i := range entry.ImageVolumes {
			if entry.ImageVolumes[i].Name == name {
				entry.ImageVolumes[i].Reference = *ref
				if *mountPath != "" {
					entry.ImageVolumes[i].MountPath = *mountPath
				}
				if *optional {
					entry.ImageVolumes[i].Optional = true
				}
				updated = true
				break
			}
		}
		if !updated {
			if *mountPath == "" {
				return errors.New("-mount-path is required when adding a new imageVolume with -reference")
			}
			entry.ImageVolumes = append(entry.ImageVolumes, mountspec.ImageVolumeSpec{
				Name:      name,
				Reference: *ref,
				MountPath: *mountPath,
				Optional:  *optional,
			})
		}
	}

	if err := mountspec.UpsertToolset(cat, *tsName, entry); err != nil {
		return err
	}
	data, err := mountspec.MarshalCatalogue(cat)
	if err != nil {
		return err
	}
	target := *outPath
	if target == "" {
		target = *catPath
	}
	if err := writeFileAtomic(target, data); err != nil {
		return err
	}
	return writeJSON(stdout, map[string]any{
		"updated":   true,
		"toolset":   *tsName,
		"catalogue": target,
		"layers":    len(cat.Layers),
		"toolsets":  len(cat.Toolsets),
	})
}

func runAdd(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("add", flag.ContinueOnError)
	fs.SetOutput(stderr)
	catPath := fs.String("catalogue", "", "path to catalogue JSON file")
	tsName := fs.String("toolset", "", "toolset name from catalogue")
	attachedCSV := fs.String("attached", "", "comma-separated attached layers (name@sha256:<64 hex>)")
	expectedDigest := fs.String("expected-digest", "", "optional expected sha256:<64 hex> digest for the package")
	observedDigest := fs.String("observed-digest", "", "optional observed sha256:<64 hex> digest for integrity verification")
	stagingDir := fs.String("staging-dir", "", "optional POSIX staging root for atomic mid-turn staging and activation")
	layerTar := fs.String("layer-tar", "", "optional path to tar/tar.gz layer archive (requires -staging-dir)")
	layerDir := fs.String("layer-dir", "", "optional path to layer directory or OCI layout directory (requires -staging-dir)")
	payloadDigest := fs.String("payload-digest", "", "optional sha256:<64 hex> payload digest for pre-extracted dir/tar when catalogue pins an OCI manifest")
	allowUpgrade := fs.Bool("allow-upgrade", false, "allow atomic digest upgrade when package is already active at a different digest")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return errors.New("usage: toolset-mount add -catalogue <path> [flags] <pkg>")
	}
	cat, err := loadCatalogue(*catPath)
	if err != nil {
		return err
	}

	baseReq := hotload.Request{
		Catalogue:      cat,
		ToolsetName:    *tsName,
		AttachedLayers: splitCSV(*attachedCSV),
		Package:        fs.Arg(0),
		ExpectedDigest: *expectedDigest,
		ObservedDigest: *observedDigest,
	}

	if *stagingDir != "" {
		plan, err := hotload.StageAndActivate(hotload.StageRequest{
			Request:       baseReq,
			StagingDir:    *stagingDir,
			LayerTar:      *layerTar,
			LayerDir:      *layerDir,
			PayloadDigest: *payloadDigest,
			AllowUpgrade:  *allowUpgrade,
		})
		if err != nil {
			return err
		}
		return writeJSON(stdout, plan)
	}

	if *layerTar != "" || *layerDir != "" {
		return errors.New("-layer-tar and -layer-dir require -staging-dir")
	}

	plan, err := hotload.Resolve(baseReq)
	if err != nil {
		return err
	}
	return writeJSON(stdout, plan)
}
