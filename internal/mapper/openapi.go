package mapper

import (
	"errors"
	"net/url"
	"os"
	"slices"
	"strings"

	"gopkg.in/yaml.v3"

	"openwaf/internal/features"
	"openwaf/internal/request"
)

type object = map[string]any

type document struct {
	root object
	res  *Result
}

// openAPI adds what an OpenAPI 3 file declares. JSON is read as YAML, which
// contains it.
func (r *Result) openAPI(file string) error {
	b, err := os.ReadFile(file)
	if err != nil {
		return err
	}
	d := &document{res: r}
	if err := yaml.Unmarshal(b, &d.root); err != nil {
		return err
	}
	if v, _ := d.root["openapi"].(string); !strings.HasPrefix(v, "3.") {
		return errors.New("only OpenAPI 3 is supported")
	}
	base := ""
	if servers, _ := d.root["servers"].([]any); len(servers) > 0 {
		if u, err := url.Parse(text(d.resolve(servers[0]), "url")); err == nil {
			base = strings.TrimSuffix(u.Path, "/")
		}
	}
	paths, _ := d.root["paths"].(object)
	for at, item := range paths {
		it := d.resolve(item)
		for _, method := range []string{"get", "post", "put", "patch", "delete"} {
			if op, ok := it[method].(object); ok {
				d.operation(strings.ToUpper(method), base+at, append(list(it["parameters"]), list(op["parameters"])...), op)
			}
		}
	}
	slices.Sort(r.Collapse)
	slices.SortFunc(r.Fields, func(a, b Field) int { return strings.Compare(a.Route+a.Name, b.Route+b.Name) })
	return nil
}

func list(v any) []any { l, _ := v.([]any); return slices.Clone(l) }

func text(o object, k string) string { s, _ := o[k].(string); return s }

// resolve follows references within the file.
func (d *document) resolve(v any) object {
	o, _ := v.(object)
	for range 20 {
		ref, ok := o["$ref"].(string)
		if !ok {
			return o
		}
		at, ok := strings.CutPrefix(ref, "#/")
		if !ok {
			return nil // another file
		}
		var cur any = d.root
		for _, k := range strings.Split(at, "/") {
			m, _ := cur.(object)
			cur = m[strings.NewReplacer("~1", "/", "~0", "~").Replace(k)]
		}
		o, _ = cur.(object)
	}
	return nil
}

func (d *document) operation(method, at string, params []any, op object) {
	inPath := map[string][]features.Type{}
	type query struct {
		name   string
		schema any
	}
	var queries []query
	for _, p := range params {
		o := d.resolve(p)
		switch name := text(o, "name"); text(o, "in") {
		case "path":
			inPath[name] = types(d.resolve(o["schema"]))
		case "query":
			queries = append(queries, query{name, o["schema"]})
		}
	}
	route := ""
	for seg := range strings.SplitSeq(strings.TrimPrefix(at, "/"), "/") {
		if name, ok := strings.CutPrefix(seg, "{"); ok && strings.HasSuffix(seg, "}") {
			switch t := inPath[strings.TrimSuffix(name, "}")]; {
			case slices.Equal(t, []features.Type{features.Int}):
				seg = "{int}"
			case slices.Equal(t, []features.Type{features.UUID}):
				seg = "{uuid}"
			default:
				seg = "{any}"
				if c := route + "/*"; route != "" && !slices.Contains(d.res.Collapse, c) {
					d.res.Collapse = append(d.res.Collapse, c)
				}
			}
		} else {
			seg = strings.TrimPrefix(request.RouteShape("/"+seg), "/")
		}
		route += "/" + seg
	}
	name := method + " " + route
	for _, q := range queries {
		d.schema(name, "query:", request.KeyShape(q.name), q.schema, 0)
	}
	content, _ := d.resolve(op["requestBody"])["content"].(object)
	for kind, media := range content {
		loc := ""
		switch {
		case strings.Contains(kind, "json"):
			loc = "json:"
		case strings.Contains(kind, "form"):
			loc = "form:"
		default:
			continue
		}
		d.schema(name, loc, "", d.resolve(media)["schema"], 0)
	}
}

// types returns the kinds of value a schema allows, or nil for any text.
func types(s object) []features.Type {
	kind := text(s, "type")
	for _, k := range list(s["type"]) { // 3.1 allows ["integer", "null"]
		if k != "null" {
			if kind != "" {
				return nil
			}
			kind, _ = k.(string)
		}
	}
	switch kind {
	case "integer":
		return []features.Type{features.Int}
	case "number":
		return []features.Type{features.Int, features.Decimal}
	case "boolean":
		return []features.Type{features.Bool}
	case "string":
		switch text(s, "format") {
		case "uuid":
			return []features.Type{features.UUID}
		case "email":
			return []features.Type{features.Email}
		case "date", "date-time":
			return []features.Type{features.Date}
		}
	}
	return nil
}

func (d *document) schema(route, loc, at string, v any, depth int) {
	s := d.resolve(v)
	if s == nil || depth > 8 || len(d.res.Fields) >= maxFound {
		return
	}
	join := func(name string) string {
		name = request.KeyShape(name)
		if at == "" {
			return name
		}
		return at + "." + name
	}
	nested := false
	for _, part := range list(s["allOf"]) {
		nested = true
		d.schema(route, loc, at, part, depth+1)
	}
	if props, ok := s["properties"].(object); ok {
		nested = true
		for name, p := range props {
			d.schema(route, loc, join(name), p, depth+1)
		}
	}
	if items := s["items"]; items != nil {
		nested = true
		if loc == "query:" { // sent as a repeated parameter
			d.schema(route, loc, at, items, depth+1)
		} else {
			d.schema(route, loc, at+"[]", items, depth+1)
		}
	}
	if nested || at == "" {
		return
	}
	f := Field{Route: route, Name: loc + at, Types: types(s), Source: "openapi"}
	f.MaxLen, _ = s["maxLength"].(int)
	if !slices.ContainsFunc(d.res.Fields, func(x Field) bool { return x.Route == route && x.Name == f.Name }) {
		d.res.Fields = append(d.res.Fields, f)
	}
}
