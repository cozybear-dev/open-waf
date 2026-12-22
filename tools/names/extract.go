package main

import (
	"archive/tar"
	"bufio"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"gopkg.in/yaml.v3"

	"openwaf/internal/features"
	"openwaf/internal/names"
)

const maxSpec = 30 << 20 // one of 58 MB is another version of one we have

// label is a field that someone has declared.
type label struct{ provider, parent, name, kind string }

// extract reads the archive as a stream and writes one line for each thing a
// provider has declared. Nothing is unpacked.
func extract(args []string) error {
	in, err := os.Open(args[0])
	if err != nil {
		return err
	}
	defer in.Close()
	z, err := gzip.NewReader(in)
	if err != nil {
		return err
	}
	type spec struct {
		provider string
		body     []byte
	}
	specs := make(chan spec)
	var mu sync.Mutex
	var wg sync.WaitGroup
	all, read, bad := map[label]bool{}, 0, 0
	for range 5 {
		wg.Go(func() {
			for s := range specs {
				found, err := declared(s.provider, s.body)
				mu.Lock()
				if read++; err != nil {
					bad++
				}
				for l := range found {
					all[l] = true
				}
				mu.Unlock()
			}
		})
	}
	tr := tar.NewReader(z)
	for {
		h, e := tr.Next()
		if e != nil {
			if !errors.Is(e, io.EOF) {
				err = e
			}
			break
		}
		// openapi-directory-<commit>/APIs/<provider>/...
		at := strings.Split(h.Name, "/")
		if len(at) < 4 || at[1] != "APIs" || !strings.HasSuffix(h.Name, ".yaml") || h.Size > maxSpec {
			continue
		}
		body, e := io.ReadAll(tr)
		if e != nil {
			err = e
			break
		}
		specs <- spec{at[2], body}
	}
	close(specs)
	wg.Wait()
	if err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "%d descriptions, %d unreadable, %d declarations\n", read, bad, len(all))

	out, err := os.Create(args[1])
	if err != nil {
		return err
	}
	zw, _ := gzip.NewWriterLevel(out, gzip.BestCompression)
	w := bufio.NewWriter(zw)
	lines := make([]string, 0, len(all))
	for l := range all {
		lines = append(lines, l.provider+"\t"+l.parent+"\t"+l.name+"\t"+l.kind)
	}
	slices.Sort(lines)
	for _, l := range lines {
		fmt.Fprintln(w, l)
	}
	return errors.Join(w.Flush(), zw.Close(), out.Close())
}

type finder struct {
	provider string
	root     any
	found    map[label]bool
}

func declared(provider string, body []byte) (map[label]bool, error) {
	f := finder{provider: provider, found: map[label]bool{}}
	if err := yaml.Unmarshal(body, &f.root); err != nil {
		return nil, err
	}
	f.walk(f.root, "", 0)
	return f.found, nil
}

func get(v any, key string) any {
	switch m := v.(type) {
	case map[string]any:
		return m[key]
	case map[any]any:
		return m[key]
	}
	return nil
}

func text(v any, key string) string { s, _ := get(v, key).(string); return s }

func each(v any, fn func(key string, v any)) {
	switch m := v.(type) {
	case map[string]any:
		for k, x := range m {
			fn(k, x)
		}
	case map[any]any:
		for k, x := range m {
			fn(fmt.Sprint(k), x)
		}
	}
}

// walk looks for objects with properties and for parameters. under is the
// nearest name above.
func (f *finder) walk(v any, under string, depth int) {
	if depth > 60 {
		return
	}
	if l, ok := v.([]any); ok {
		for _, x := range l {
			f.walk(x, under, depth+1)
		}
		return
	}
	each(get(v, "properties"), func(name string, s any) { f.add(under, name, s) })
	if in := text(v, "in"); in == "query" || in == "formData" || in == "path" {
		s := get(v, "schema")
		if s == nil {
			s = v
		}
		f.add("", text(v, "name"), s)
	}
	each(v, func(key string, x any) {
		switch key {
		case "properties":
			each(x, func(name string, s any) { f.walk(s, name, depth+1) })
		case "schemas", "definitions":
			each(x, func(name string, s any) { f.walk(s, name, depth+1) })
		case "example", "examples", "default", "enum":
		default:
			f.walk(x, under, depth+1)
		}
	})
}

func (f *finder) resolve(v any) any {
	for range 10 {
		ref := text(v, "$ref")
		if ref == "" {
			if all, ok := get(v, "allOf").([]any); ok && len(all) == 1 && get(v, "properties") == nil {
				v = all[0]
				continue
			}
			return v
		}
		at, ok := strings.CutPrefix(ref, "#/")
		if !ok {
			return nil
		}
		v = f.root
		for _, k := range strings.Split(at, "/") {
			v = get(v, strings.NewReplacer("~1", "/", "~0", "~").Replace(k))
		}
	}
	return nil
}

func (f *finder) add(parent, name string, schema any) {
	if name == "" || len(name) > 80 || strings.ContainsAny(name, "\t\n\r") || strings.ContainsAny(parent, "\t\n\r") {
		return
	}
	if k := f.kind(schema, 0); k != "" {
		f.found[label{f.provider, parent, name, k}] = true
	}
}

// kind says what a declaration comes down to, or "" if it says nothing.
func (f *finder) kind(v any, depth int) string {
	v = f.resolve(v)
	if v == nil || depth > 5 {
		return ""
	}
	kind := text(v, "type")
	if l, ok := get(v, "type").([]any); ok { // ["integer", "null"]
		for _, x := range l {
			if s, _ := x.(string); s != "null" {
				if kind != "" {
					return ""
				}
				kind = s
			}
		}
	}
	enum, _ := get(v, "enum").([]any)
	switch kind {
	case "integer":
		return names.Int
	case "number":
		if strings.HasPrefix(text(v, "format"), "int") {
			return names.Int
		}
		return names.Decimal
	case "boolean":
		return names.Bool
	case "array":
		return f.kind(get(v, "items"), depth+1)
	case "string":
	case "":
		if enum == nil {
			return ""
		}
	default:
		return ""
	}
	switch strings.ToLower(text(v, "format")) {
	case "date", "date-time", "datetime":
		return names.Date
	case "uuid", "guid":
		return names.UUID
	case "email":
		return names.Email
	case "uri", "url":
		return names.URL
	case "byte", "binary", "password":
		return ""
	}
	if len(enum) == 1 {
		return "" // always the same, so nobody types it
	}
	if len(enum) > 1 {
		kinds := map[features.Type]bool{}
		for _, x := range enum {
			if x != nil && x != "" {
				kinds[classify(x)] = true
			}
		}
		if len(kinds) == 1 {
			for k := range kinds {
				switch k {
				case features.Int:
					return names.Int
				case features.Bool:
					return names.Bool
				}
			}
		}
		if kinds[features.Text] || kinds[features.URL] {
			return names.Any
		}
		return names.Choice
	}
	for _, key := range []string{"example", "default"} {
		if x := get(v, key); x != nil {
			switch classify(x) {
			case features.Date:
				return names.Date
			case features.UUID:
				return names.UUID
			case features.Email:
				return names.Email
			case features.URL:
				return names.URL
			case features.Text:
				return names.Any
			}
		}
	}
	switch about := text(v, "description"); {
	case reDuration.MatchString(about):
		return names.Any
	case reDate.MatchString(about):
		return names.Date
	case reUUID.MatchString(about):
		return names.UUID
	case reChoice.MatchString(about):
		return names.Choice
	}
	return bare
}

// bare is text about which nothing more is said. Many such fields do hold
// something definite, and nobody wrote it down.
const bare = "text"

var (
	reDuration = regexp.MustCompile(`(?i)\b(duration|interval|time ?zone)\b`)
	reDate     = regexp.MustCompile(`(?i)\b(ISO[ -]?8601|RFC[ -]?3339|YYYY-?MM-?DD)`)
	reUUID     = regexp.MustCompile(`(?i)\b(uuid|guid)\b`)
	reChoice   = regexp.MustCompile(`(?i)\b(possible|valid|allowed|accepted|acceptable|supported|available) (values|options)\b|\bone of( the following)?:|\b(can|must) be (either|one of)\b`)
)

func classify(v any) features.Type {
	if _, ok := v.(time.Time); ok {
		return features.Date
	}
	t, _, _ := features.Classify(fmt.Sprint(v))
	return t
}
