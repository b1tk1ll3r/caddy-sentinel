package webrules

import (
	"strings"
	"testing"
)

func TestDefaultLoads(t *testing.T) {
	e := Default()
	if e.Count() < 3000 {
		t.Fatalf("rules: %d", e.Count())
	}
	if e.Commit == "" || !strings.Contains(e.License, "MIT") {
		t.Errorf("source info: %q %q", e.Commit, e.License)
	}
	t.Logf("%d rules, %d strings, %d without prefilter", e.Count(), len(e.strs), len(e.always))
}

func TestMatch(t *testing.T) {
	e := Default()
	cases := []struct {
		q       Request
		wantCat string // "" = no match
		want    string // substring of the type or CVE
	}{
		{Request{Method: "GET", Path: "/.env"}, "probe", ""},
		{Request{Method: "GET", Path: "/.git/config"}, "probe", ""},
		{Request{Method: "GET", Path: "/home/.aws/credentials"}, "probe", "credential"},
		{Request{Method: "GET", Path: "/cgi-bin/.%2e/.%2e/.%2e/.%2e/etc/passwd"}, "", ""}, // decided below
		{Request{Method: "GET", Path: "/index.php", Query: "page=../../../../etc/passwd"}, "attack", "traversal"},
		{Request{Method: "GET", Path: "/search", Query: "q=1' UNION SELECT username,password FROM users--"}, "attack", "sql"},
		{Request{Method: "GET", Path: "/", UA: "sqlmap/1.7.2#stable (https://sqlmap.org)"}, "scanner", ""},
		{Request{Method: "GET", Path: "/", UA: "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/131.0 Safari/537.36"}, "", ""},
		{Request{Method: "GET", Path: "/assets/app.js"}, "", ""},
		{Request{Method: "GET", Path: "/api/v1/users", Query: "page=2&sort=name"}, "", ""},
	}
	for _, c := range cases {
		m := e.Match(c.q, 5)
		if c.wantCat == "" && c.want == "" && strings.Contains(c.q.Path, "%2e") {
			t.Logf("%s → %v", c.q.Path, names(m))
			continue
		}
		if c.wantCat == "" {
			if len(m) > 0 {
				t.Errorf("%+v matched %v", c.q, names(m))
			}
			continue
		}
		if len(m) == 0 {
			t.Errorf("%+v: no match, want %s", c.q, c.wantCat)
			continue
		}
		found := false
		for _, r := range m {
			if r.Cat == c.wantCat && (c.want == "" || strings.Contains(strings.ToLower(r.Type+r.CVE+r.Desc), c.want)) {
				found = true
			}
		}
		if !found {
			t.Errorf("%+v: got %v, want %s/%s", c.q, names(m), c.wantCat, c.want)
		}
	}
	// a real login is labelled but marked benign
	m := e.Match(Request{Method: "POST", Path: "/wp-login.php"}, 0)
	for _, r := range m {
		if r.Type == "login_attempt" && !r.Benign {
			t.Error("login_attempt not benign")
		}
	}
}

func names(rs []*Rule) []string {
	var out []string
	for _, r := range rs {
		out = append(out, r.Cat+":"+r.Type)
	}
	return out
}

func TestAutomaton(t *testing.T) {
	a := buildAutomaton([]string{"he", "she", "his", "hers", ""})
	got := map[int]bool{}
	a.scan("ushers", func(i int) { got[i] = true })
	if !got[0] || !got[1] || !got[3] || got[2] {
		t.Fatalf("got %v", got)
	}
}

func TestRequiredLiteral(t *testing.T) {
	for pat, want := range map[string]string{
		`\/auth\/change(\/|;|$)`:                 "/auth/change",
		`(^|[?&;])submit_button=ping\.html(&|$)`: "submit_button=ping.html",
		`(a|b)c`:                                 "c",
		`x*`:                                     "",
	} {
		if got := requiredLiteral(pat); got != want {
			t.Errorf("%s: %q, want %q", pat, got, want)
		}
	}
}

func BenchmarkMatch(b *testing.B) {
	e := Default()
	reqs := []Request{
		{Method: "GET", Path: "/wiki/Hauptseite", Query: "action=edit&section=2", UA: "Mozilla/5.0 (X11; Linux x86_64) Firefox/133.0"},
		{Method: "GET", Path: "/wp-content/plugins/revslider/temp/update_extract/revslider/x.php"},
		{Method: "POST", Path: "/api/v2/orders", Query: "", UA: "okhttp/4.12.0"},
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		e.Match(reqs[i%len(reqs)], 5)
	}
}
