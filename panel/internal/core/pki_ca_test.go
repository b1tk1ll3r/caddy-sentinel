package core

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestPKICAEndpoints(t *testing.T) {
	f := &fakePKI{}
	p, _, _ := newPKIRevPanel(t, f)
	admin := p.session("admin", "admin")
	viewer := p.session("v", "viewer")

	c, body := p.do(viewer, "GET", "/api/pki/cas", "")
	var v pkiCAView
	if c != 200 || json.Unmarshal([]byte(body), &v) != nil || !v.Editable || len(v.CAs) != 0 || v.SkipInstallTrust {
		t.Fatalf("list %d %s", c, body)
	}
	if c, _ := p.do(viewer, "POST", "/api/pki/ca", `{"action":"create","spec":{"id":"firma"}}`); c != 403 {
		t.Fatalf("viewer creates: %d", c)
	}
	// preview of a new CA (no global block yet) with skip_install_trust
	c, body = p.do(admin, "POST", "/api/pki/ca", `{"action":"create","spec":{"id":"firma","name":"Firma CA","intermediate_lifetime":"30d","renewal_window_ratio":"0.5"},"skip_install_trust":true}`)
	var res struct {
		Changed bool              `json:"changed"`
		Files   map[string]string `json:"files"`
		Error   string            `json:"error"`
	}
	if c != 200 || json.Unmarshal([]byte(body), &res) != nil || !res.Changed {
		t.Fatalf("create preview %d %s", c, body)
	}
	var out string
	for _, x := range res.Files {
		out = x
	}
	if !strings.HasPrefix(out, "{\n\tskip_install_trust\n\tpki {\n\t\tca firma {\n\t\t\tname \"Firma CA\"\n\t\t\tintermediate_lifetime 30d\n\t\t\trenewal_window_ratio 0.5\n\t\t}\n\t}\n}\n\nwiki.lan {") {
		t.Fatalf("generated:\n%s", out)
	}
	for _, bad := range []string{
		`{"action":"create","spec":{"id":"a b"}}`,
		`{"action":"create","spec":{"id":"x","intermediate_lifetime":"ewig"}}`,
		`{"action":"update","spec":{"id":"gibtsnicht"}}`,
		`{"action":"delete","spec":{"id":"gibtsnicht"}}`,
		`{"action":"bogus","spec":{"id":"x"}}`,
	} {
		if c, body := p.do(admin, "POST", "/api/pki/ca", bad); c < 400 {
			t.Errorf("accepted %s: %d %s", bad, c, body)
		}
	}
}

func TestPKICADeleteRefused(t *testing.T) {
	snap := map[string]string{
		"Caddyfile":       "{\n\tpki {\n\t\tca firma {\n\t\t\tname F\n\t\t}\n\t}\n}\n",
		"sites/app.caddy": "app.lan {\n\ttls {\n\t\tissuer internal {\n\t\t\tca firma\n\t\t}\n\t}\n}\n",
	}
	refs := caRefs(snap, []string{"Caddyfile", "sites/app.caddy"}, "firma")
	if len(refs) != 1 || !strings.HasPrefix(refs[0], "sites/app.caddy, Zeile 4") {
		t.Fatalf("%v", refs)
	}
}

func TestLoadedFiles(t *testing.T) {
	snap := map[string]string{
		"Caddyfile":           "{\n\tadmin localhost:2019\n}\nimport sites/*.caddy\nimport /etc/caddy/extra/x.caddy\n(snip) {\n\timport inner\n}\n",
		"sites/a.caddy":       "a.lan {\n\timport ../shared/tls.caddy\n}\n",
		"shared/tls.caddy":    "tls internal\n",
		"extra/x.caddy":       "x.lan {\n}\n",
		"Caddyfile.bak":       "{\n}\n",
		"sites/old.caddy.off": "z.lan {\n}\n",
	}
	files := []string{"Caddyfile", "Caddyfile.bak", "extra/x.caddy", "shared/tls.caddy", "sites/a.caddy", "sites/old.caddy.off"}
	got := strings.Join(loadedFiles(snap, files, &TargetInfo{Dir: "/etc/caddy", MainRel: "Caddyfile"}), ",")
	if got != "Caddyfile,extra/x.caddy,shared/tls.caddy,sites/a.caddy" {
		t.Fatal(got)
	}
}
