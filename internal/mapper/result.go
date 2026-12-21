// Package mapper finds out what an app says about itself, before any traffic.
package mapper

import (
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"time"

	"openwaf/internal/features"
)

// Field is an input the app has.
type Field struct {
	Route  string          `json:"route"`           // "POST /login"
	Name   string          `json:"name"`            // "form:email"
	Types  []features.Type `json:"types,omitempty"` // declared kinds of value, if the source can be relied on
	MaxLen int             `json:"max_len,omitempty"`
	Source string          `json:"source"` // openapi, form or script
}

// Result is what a mapping run found.
type Result struct {
	At       time.Time `json:"at"`
	Pages    int       `json:"pages"`
	Routes   []string  `json:"routes,omitempty"`
	Fields   []Field   `json:"fields,omitempty"`
	Collapse []string  `json:"collapse,omitempty"`
}

func Path(dataDir string) string { return filepath.Join(dataDir, "map.json") }

// Load reads the last map. No map yet is an empty one.
func Load(dataDir string) (*Result, error) {
	r := &Result{}
	b, err := os.ReadFile(Path(dataDir))
	if errors.Is(err, fs.ErrNotExist) {
		return r, nil
	}
	if err != nil {
		return r, err
	}
	return r, json.Unmarshal(b, r)
}

func (r *Result) Save(dataDir string) error {
	b, err := json.MarshalIndent(r, "", " ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return err
	}
	if err := os.WriteFile(Path(dataDir)+".tmp", b, 0o600); err != nil {
		return err
	}
	return os.Rename(Path(dataDir)+".tmp", Path(dataDir))
}
