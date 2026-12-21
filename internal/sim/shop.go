// Package sim plays ordinary users and attackers against a small shop with the
// proxy in front, on a clock that can run through weeks in seconds.
package sim

import (
	"fmt"
	"html"
	"io"
	"net/http"
	"strings"
)

// Shop is a small app with the kinds of input most apps have. Like many real
// ones, it answers a failed login with 200.
func Shop() http.Handler {
	m := http.NewServeMux()
	page := func(w http.ResponseWriter, body string) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprintf(w, "<!doctype html><title>Shop</title>%s", body)
	}
	m.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) {
		page(w, `<form action="/search"><input name="q"></form><a href="/product/1">Lamp</a>`)
	})
	m.HandleFunc("GET /search", func(w http.ResponseWriter, r *http.Request) {
		page(w, "Results for "+html.EscapeString(r.FormValue("q")))
	})
	m.HandleFunc("GET /product/{id}", func(w http.ResponseWriter, r *http.Request) {
		page(w, "Product "+html.EscapeString(r.PathValue("id")))
	})
	m.HandleFunc("GET /list", func(w http.ResponseWriter, r *http.Request) { page(w, "Everything we have") })
	m.HandleFunc("GET /brand/{name}", func(w http.ResponseWriter, r *http.Request) { page(w, "By "+html.EscapeString(r.PathValue("name"))) })
	m.HandleFunc("GET /login", func(w http.ResponseWriter, r *http.Request) {
		page(w, `<form method="post"><input name="email"><input name="password" type="password"></form>`)
	})
	m.HandleFunc("POST /login", func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.FormValue("password"), "right") {
			http.Redirect(w, r, "/account", http.StatusSeeOther)
			return
		}
		page(w, "Wrong email or password")
	})
	m.HandleFunc("GET /account", func(w http.ResponseWriter, r *http.Request) { page(w, "Your account") })
	m.HandleFunc("POST /account", func(w http.ResponseWriter, r *http.Request) { page(w, "Saved") })
	m.HandleFunc("POST /comments", func(w http.ResponseWriter, r *http.Request) { page(w, "Thanks") })
	m.HandleFunc("POST /api/cart", func(w http.ResponseWriter, r *http.Request) {
		io.Copy(io.Discard, r.Body)
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"ok":true}`)
	})
	return m
}
