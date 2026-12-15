package caddyx

import (
	"strings"
	"testing"
)

const userPKI = `{
	#admin acme2.example.lan:2019

	pki {
		ca windows_ca {
			name "Stadt Hilden ACME"
			root {
				cert /etc/caddy/pki/root.crt
				key /etc/caddy/pki/root.key
			}
			intermediate_lifetime 365d
			renewal_window_ratio 0.5
			maintenance_interval 10m
		}

		ca windows_staging_ca {
			name "SH Staging ACME"
			# Testumgebung
			intermediate_lifetime 365d
		}
	}

	sentinel_pki {
		intermediate windows_ca {
			pki_url http://cdp.example.lan
			crl
		}
	}
}

acme2.example.lan {
	tls {
		issuer internal {
			ca windows_ca
		}
	}
	acme_server {
		ca windows_ca
	}
}
`

func TestReadPKIGlobals(t *testing.T) {
	g, err := ReadPKIGlobals(userPKI, "Caddyfile")
	if err != nil || len(g.CAs) != 2 || g.SkipInstallTrust {
		t.Fatalf("%v %+v", err, g)
	}
	w := g.CAs[0]
	if w.ID != "windows_ca" || w.Name != "Stadt Hilden ACME" || w.IntermediateLifetime != "365d" || w.RenewalWindowRatio != "0.5" ||
		w.MaintenanceInterval != "10m" || w.Root == nil || w.Root.Cert != "/etc/caddy/pki/root.crt" || w.Root.Key != "/etc/caddy/pki/root.key" ||
		w.Intermediate != nil || len(w.Extra) != 0 || w.Line != 5 {
		t.Fatalf("%+v", w)
	}
	if s := g.CAs[1]; s.ID != "windows_staging_ca" || len(s.Extra) != 1 || s.Extra[0] != "# Testumgebung" {
		t.Fatalf("comment lost: %+v", s)
	}
}

func TestSetCA(t *testing.T) {
	// edit: lifetime, CNs, intermediate from files stays off
	g, _ := ReadPKIGlobals(userPKI, "")
	w := g.CAs[0]
	w.IntermediateLifetime = "180d"
	w.RootCN = "Stadt Hilden Root"
	out, ch, err := SetCA(userPKI, w, false)
	if err != nil || !ch {
		t.Fatal(err)
	}
	if !strings.Contains(out, "\t\tca windows_ca {\n\t\t\tname \"Stadt Hilden ACME\"\n\t\t\troot_cn \"Stadt Hilden Root\"\n\t\t\tintermediate_lifetime 180d\n\t\t\trenewal_window_ratio 0.5\n\t\t\tmaintenance_interval 10m\n\t\t\troot {\n\t\t\t\tcert /etc/caddy/pki/root.crt\n\t\t\t\tkey /etc/caddy/pki/root.key\n\t\t\t}\n\t\t}\n\n\t\tca windows_staging_ca {") {
		t.Fatalf("edit:\n%s", out)
	}
	g2, _ := ReadPKIGlobals(out, "")
	if g2.CAs[0].IntermediateLifetime != "180d" || g2.CAs[0].RootCN != "Stadt Hilden Root" || len(g2.CAs) != 2 {
		t.Fatalf("%+v", g2)
	}
	// unchanged spec: no change
	if o2, ch, err := SetCA(out, g2.CAs[0], false); err != nil || ch || o2 != out {
		t.Fatalf("idempotent %v %v", ch, err)
	}
	// new CA at the end of the pki block
	out3, _, err := SetCA(out, CASpec{ID: "labor", Name: "Labor-CA", IntermediateLifetime: "30d"}, true)
	if err != nil || !strings.Contains(out3, "\t\t\tintermediate_lifetime 365d\n\t\t}\n\n\t\tca labor {\n\t\t\tname Labor-CA\n\t\t\tintermediate_lifetime 30d\n\t\t}\n\t}\n\n\tsentinel_pki {") {
		t.Fatalf("create %v:\n%s", err, out3)
	}
	if _, _, err := SetCA(out3, CASpec{ID: "labor"}, true); err == nil {
		t.Fatal("duplicate accepted")
	}
	// delete: refused references are the caller's job; the block goes
	out4, ch, err := DeleteCA(out3, "labor")
	if err != nil || !ch || out4 != out {
		t.Fatalf("delete %v:\n%q\n%q", err, out4, out)
	}
	// last CA: the pki block goes as well
	one := "{\n\tpki {\n\t\tca x {\n\t\t\tname X\n\t\t}\n\t}\n}\n\nsite.lan {\n\trespond ok\n}\n"
	if o, _, err := DeleteCA(one, "x"); err != nil || o != "{\n}\n\nsite.lan {\n\trespond ok\n}\n" {
		t.Fatalf("%v %q", err, o)
	}
}

func TestSetCANoGlobal(t *testing.T) {
	src := "site.lan {\n\trespond ok\n}\n"
	out, _, err := SetCA(src, CASpec{ID: "firma", Name: "Firma CA", Root: &CAKeyPair{Cert: "/etc/caddy/root.crt", Key: "/etc/caddy/root.key", Format: "pem_file"}}, true)
	if err != nil || !strings.HasPrefix(out, "{\n\tpki {\n\t\tca firma {\n\t\t\tname \"Firma CA\"\n\t\t\troot {\n\t\t\t\tcert /etc/caddy/root.crt\n\t\t\t\tkey /etc/caddy/root.key\n\t\t\t\tformat pem_file\n\t\t\t}\n\t\t}\n\t}\n}\n\nsite.lan {") {
		t.Fatalf("%v\n%s", err, out)
	}
	out2, _, err := SetCA("{\n\temail a@b.c\n}\n"+src, CASpec{ID: "firma"}, true)
	if err != nil || !strings.HasPrefix(out2, "{\n\temail a@b.c\n\n\tpki {\n\t\tca firma\n\t}\n}\n") {
		t.Fatalf("%v\n%s", err, out2)
	}
	for _, bad := range []CASpec{
		{ID: "a b"}, {ID: "x", IntermediateLifetime: "bogus"}, {ID: "x", RenewalWindowRatio: "2"}, {ID: "x", Root: &CAKeyPair{Cert: "/a"}},
		{ID: "x", Intermediate: &CAKeyPair{Cert: "/a", Key: "/b"}}, {ID: "x", Root: &CAKeyPair{Cert: "/a", Key: "/b", Format: "der"}},
		{ID: "x", IntermediateLifetime: "10m"},
	} {
		if _, _, err := SetCA(src, bad, true); err == nil {
			t.Errorf("accepted %+v", bad)
		}
	}
}

func TestGlobalFlagAndReferences(t *testing.T) {
	out, ch, err := SetGlobalFlag(userPKI, "skip_install_trust", true)
	if err != nil || !ch || !strings.HasPrefix(out, "{\n\tskip_install_trust\n\t#admin") {
		t.Fatalf("%v\n%s", err, out)
	}
	if g, _ := ReadPKIGlobals(out, ""); !g.SkipInstallTrust {
		t.Fatal("not read back")
	}
	back, _, _ := SetGlobalFlag(out, "skip_install_trust", false)
	if back != userPKI {
		t.Fatalf("%q", back)
	}
	refs := CAReferences(userPKI, "windows_ca")
	if len(refs) != 3 || !strings.Contains(refs[0], "sentinel_pki") || !strings.Contains(refs[1], "ca windows_ca") {
		t.Fatalf("%v", refs)
	}
	if r := CAReferences(userPKI, "windows_staging_ca"); len(r) != 0 {
		t.Fatalf("%v", r)
	}
}
