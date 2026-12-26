package mountspec

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
)

// UpsertToolset inserts or replaces the named toolset in cat and validates the
// resulting catalogue. If validation fails, cat is left unchanged.
func UpsertToolset(cat *Catalogue, name string, entry ToolsetSpec) error {
	if cat == nil {
		return errors.New("catalogue must not be nil")
	}

	hadMap := cat.Toolsets != nil
	if !hadMap {
		cat.Toolsets = make(map[string]ToolsetSpec, 1)
	}
	prev, existed := cat.Toolsets[name]
	cat.Toolsets[name] = entry

	if err := ValidateToolset(cat, name, entry); err != nil {
		rollbackToolset(cat, name, prev, existed, hadMap)
		return err
	}
	if err := cat.Validate(); err != nil {
		rollbackToolset(cat, name, prev, existed, hadMap)
		return err
	}
	return nil
}

func rollbackToolset(cat *Catalogue, name string, prev ToolsetSpec, existed, hadMap bool) {
	if existed {
		cat.Toolsets[name] = prev
		return
	}
	delete(cat.Toolsets, name)
	if !hadMap {
		cat.Toolsets = nil
	}
}

// MarshalCatalogue validates cat and serialises it as deterministic, indented
// JSON with sorted map keys and a single trailing newline.
func MarshalCatalogue(cat *Catalogue) ([]byte, error) {
	if cat == nil {
		return nil, errors.New("catalogue must not be nil")
	}
	if err := cat.Validate(); err != nil {
		return nil, fmt.Errorf("validate catalogue: %w", err)
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(cat); err != nil {
		return nil, fmt.Errorf("marshal catalogue: %w", err)
	}
	return buf.Bytes(), nil
}
