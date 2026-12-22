package lab

import (
	"bytes"
	"mime/multipart"
	"net/url"
	"slices"
	"strings"

	"golang.org/x/net/html"
)

// Page is what a browser gets out of HTML.
type Page struct {
	Answer *Answer
	Links  []string // as written
	Assets []string // scripts, styles and images
	Forms  []*Form
}

type Form struct {
	ID, Action, Method, Enctype string
	Fields                      []Input
	Buttons                     []Input
}

type Input struct {
	Name, Type, Value string
	Options           []string // of a list to choose from
	Off               bool     // a box that isn't ticked
}

func ParsePage(body []byte) *Page {
	p := &Page{}
	root, err := html.Parse(bytes.NewReader(body))
	if err != nil {
		return p
	}
	attr := func(n *html.Node, k string) string {
		for _, a := range n.Attr {
			if a.Key == k {
				return a.Val
			}
		}
		return ""
	}
	has := func(n *html.Node, k string) bool {
		for _, a := range n.Attr {
			if a.Key == k {
				return true
			}
		}
		return false
	}
	var text func(n *html.Node) string
	text = func(n *html.Node) string {
		if n.Type == html.TextNode {
			return n.Data
		}
		var b strings.Builder
		for c := range n.ChildNodes() {
			b.WriteString(text(c))
		}
		return b.String()
	}
	var walk func(n *html.Node, in *Form)
	walk = func(n *html.Node, in *Form) {
		if n.Type == html.ElementNode {
			switch n.Data {
			case "a":
				if h := attr(n, "href"); h != "" {
					p.Links = append(p.Links, h)
				}
			case "script", "img":
				if s := attr(n, "src"); s != "" && !strings.HasPrefix(s, "data:") {
					p.Assets = append(p.Assets, s)
				}
			case "link":
				if strings.Contains(attr(n, "rel"), "stylesheet") {
					p.Assets = append(p.Assets, attr(n, "href"))
				}
			case "form":
				in = &Form{ID: attr(n, "id"), Action: attr(n, "action"), Method: strings.ToUpper(attr(n, "method")), Enctype: attr(n, "enctype")}
				p.Forms = append(p.Forms, in)
			case "input", "textarea", "button", "select":
				at := in
				if id := attr(n, "form"); id != "" {
					for _, f := range p.Forms {
						if f.ID == id {
							at = f
						}
					}
				}
				if at == nil || has(n, "disabled") {
					break
				}
				i := Input{Name: attr(n, "name"), Type: strings.ToLower(attr(n, "type")), Value: attr(n, "value")}
				switch {
				case n.Data == "textarea":
					i.Type, i.Value = "textarea", strings.TrimPrefix(text(n), "\n")
				case n.Data == "select":
					i.Type = "select"
					var options func(*html.Node)
					options = func(o *html.Node) {
						if o.Type == html.ElementNode && o.Data == "option" {
							v := attr(o, "value")
							if !has(o, "value") {
								v = strings.TrimSpace(text(o))
							}
							if len(i.Options) == 0 || has(o, "selected") {
								i.Value = v
							}
							i.Options = append(i.Options, v)
						}
						for c := range o.ChildNodes() {
							options(c)
						}
					}
					options(n)
				case i.Type == "checkbox" || i.Type == "radio":
					i.Off = !has(n, "checked")
					if !has(n, "value") {
						i.Value = "on"
					}
				case n.Data == "button" || i.Type == "submit" || i.Type == "image" || i.Type == "button" || i.Type == "reset":
					if i.Type != "button" && i.Type != "reset" {
						at.Buttons = append(at.Buttons, i)
					}
					i.Name = ""
				}
				if i.Name != "" {
					at.Fields = append(at.Fields, i)
				}
			}
		}
		for c := range n.ChildNodes() {
			walk(c, in)
		}
	}
	walk(root, nil)
	return p
}

// Form returns the form whose id, action or a field's or button's name is given.
func (p *Page) Form(want string) *Form {
	for _, f := range p.Forms {
		if f.ID == want || (f.Action != "" && strings.Contains(f.Action, want)) || f.Has(want) {
			return f
		}
	}
	return nil
}

func (f *Form) Has(name string) bool {
	for _, i := range slices.Concat(f.Fields, f.Buttons) {
		if i.Name == name {
			return true
		}
	}
	return false
}

// Fill returns what a browser sends for the form, with these values typed in or
// chosen. A value for a box ticks it. button is the name of the one pressed.
func (f *Form) Fill(typed map[string]string, button string) url.Values {
	v := url.Values{}
	for _, i := range f.Fields {
		val, ok := typed[i.Name]
		if ok && i.Type == "radio" && i.Value != val {
			continue
		}
		if !ok {
			if val = i.Value; i.Off {
				continue
			}
		}
		if i.Type == "file" {
			continue
		}
		if i.Type == "textarea" {
			val = strings.ReplaceAll(strings.ReplaceAll(val, "\r\n", "\n"), "\n", "\r\n")
		}
		if i.Type == "radio" {
			v.Set(i.Name, val)
			continue
		}
		v.Add(i.Name, val)
	}
	for _, b := range f.Buttons {
		if b.Name != "" && b.Name == button {
			v.Set(b.Name, b.Value)
		}
	}
	return v
}

// encode turns values into a body the way the form says.
func (f *Form) encode(v url.Values) (contentType string, body []byte) {
	if f.Enctype != "multipart/form-data" {
		return "application/x-www-form-urlencoded", []byte(v.Encode())
	}
	var b bytes.Buffer
	m := multipart.NewWriter(&b)
	m.SetBoundary("----WebKitFormBoundary7MA4YWxkTrZu0gWx")
	for _, i := range f.Fields {
		for _, val := range v[i.Name] {
			m.WriteField(i.Name, val)
		}
		delete(v, i.Name)
	}
	for k, vals := range v {
		for _, val := range vals {
			m.WriteField(k, val)
		}
	}
	m.Close()
	return m.FormDataContentType(), b.Bytes()
}
