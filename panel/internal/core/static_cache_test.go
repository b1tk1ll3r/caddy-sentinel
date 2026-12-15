package core

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"testing/fstest"
)

func TestStaticRevalidates(t *testing.T) {
	s := &Server{static: fstest.MapFS{
		"index.html":    {Data: []byte("<html>")},
		"js/pages/a.js": {Data: []byte("export const v = 1")},
	}}
	get := func(inm string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodGet, "/js/pages/a.js", nil)
		if inm != "" {
			r.Header.Set("If-None-Match", inm)
		}
		w := httptest.NewRecorder()
		s.handleStatic(w, r)
		return w
	}
	w := get("")
	tag := w.Header().Get("ETag")
	if w.Code != 200 || tag == "" || w.Header().Get("Cache-Control") != "no-cache" || w.Body.String() != "export const v = 1" {
		t.Fatalf("first: %d %q %q %q", w.Code, tag, w.Header().Get("Cache-Control"), w.Body.String())
	}
	if w := get(tag); w.Code != http.StatusNotModified {
		t.Fatalf("revalidate: %d", w.Code)
	}
	if w := get(`"other"`); w.Code != 200 {
		t.Fatalf("changed: %d", w.Code)
	}
}
