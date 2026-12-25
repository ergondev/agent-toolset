// Command toolset-mount validates declarative toolset/layer catalogues and
// composes read-only OCI image-volume mount specs, environment variables, and PATH.
package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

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
		return errors.New("usage: toolset-mount <validate|compose> [flags]")
	}
	switch args[0] {
	case "validate":
		return runValidate(args[1:], stdout, stderr)
	case "compose":
		return runCompose(args[1:], stdout, stderr)
	default:
		return fmt.Errorf("unknown subcommand %q (expected validate or compose)", args[0])
	}
}

func loadCatalogue(path string) (*mountspec.Catalogue, error) {
	if path == "" {
		return nil, errors.New("-catalogue is required")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read catalogue: %w", err)
	}
	var cat mountspec.Catalogue
	if err := json.Unmarshal(data, &cat); err != nil {
		return nil, fmt.Errorf("parse catalogue JSON: %w", err)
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
