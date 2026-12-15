package core

// Certificate authorities in the Caddyfile: list, create, edit, delete
// (global option pki › ca) and the global switch skip_install_trust.

import (
	"context"
	"fmt"
	"net/http"
	"path"
	"sort"
	"strings"

	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"

	"github.com/b1tk1ll3r/caddy-sentinel/panel/internal/caddyx"
)

type pkiCAView struct {
	Editable         bool                `json:"editable"`
	Reason           string              `json:"reason,omitempty"`
	MainFile         string              `json:"main_file"`
	CAs              []caddyx.CASpec     `json:"cas"`
	SkipInstallTrust bool                `json:"skip_install_trust"`
	LocalCerts       bool                `json:"local_certs"`
	Refs             map[string][]string `json:"refs"` // CA id → where it is used
}

// pkiCASnapshot: the files of the instance, sorted, with the main file first.
func (s *Server) pkiCASnapshot(ctx context.Context, inst string) (CaddyTarget, *TargetInfo, map[string]string, []string, error) {
	t, err := s.e.target(inst)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	info, err := t.Info(ctx)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	if !info.Editable() {
		return t, info, nil, nil, ErrNotEditable
	}
	snap, err := t.Snapshot(ctx)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	files := make([]string, 0, len(snap))
	for f := range snap {
		files = append(files, f)
	}
	sort.Slice(files, func(i, j int) bool {
		if (files[i] == info.MainRel) != (files[j] == info.MainRel) {
			return files[i] == info.MainRel
		}
		return files[i] < files[j]
	})
	return t, info, snap, loadedFiles(snap, files, info), nil
}

// loadedFiles: the main Caddyfile and what it imports (recursively) – other
// files in the folder (backups, drafts) do not count.
func loadedFiles(snap map[string]string, files []string, info *TargetInfo) []string {
	seen := map[string]bool{}
	var walk func(f string)
	walk = func(f string) {
		if seen[f] {
			return
		}
		seen[f] = true
		toks, err := caddyfile.Tokenize([]byte(snap[f]), f)
		if err != nil {
			return
		}
		dir := path.Dir(f)
		for i := 0; i+1 < len(toks); i++ {
			if toks[i].Text != "import" || toks[i+1].Line != toks[i].Line || (i > 0 && toks[i-1].Line == toks[i].Line) {
				continue
			}
			pat := toks[i+1].Text
			if info != nil && info.Dir != "" && strings.HasPrefix(pat, info.Dir+"/") {
				pat = strings.TrimPrefix(pat, info.Dir+"/")
			} else if strings.HasPrefix(pat, "/") {
				continue // outside the workspace
			} else {
				pat = path.Join(dir, pat)
			}
			for _, c := range files {
				if ok, _ := path.Match(pat, c); ok || c == pat {
					walk(c)
				}
			}
		}
	}
	if info != nil {
		if _, ok := snap[info.MainRel]; ok {
			walk(info.MainRel)
		}
	}
	if len(seen) == 0 {
		return files
	}
	out := make([]string, 0, len(seen))
	for _, f := range files {
		if seen[f] {
			out = append(out, f)
		}
	}
	return out
}

func caRefs(snap map[string]string, files []string, id string) []string {
	var out []string
	for _, f := range files {
		for _, r := range caddyx.CAReferences(snap[f], id) {
			out = append(out, f+", "+r)
		}
	}
	return out
}

// handlePKICAs: GET /api/pki/cas
func (s *Server) handlePKICAs(w http.ResponseWriter, r *http.Request) {
	_, info, snap, files, err := s.pkiCASnapshot(r.Context(), instFrom(r))
	if err == ErrNotEditable {
		writeJSON(w, 200, pkiCAView{Reason: err.Error(), CAs: []caddyx.CASpec{}, Refs: map[string][]string{}})
		return
	}
	if err != nil {
		writeErr(w, 502, err.Error())
		return
	}
	v := pkiCAView{Editable: true, MainFile: info.MainRel, CAs: []caddyx.CASpec{}, Refs: map[string][]string{}}
	g, err := caddyx.ReadPKIGlobals(snap[info.MainRel], info.MainRel)
	if err != nil {
		v.Editable, v.Reason = false, info.MainRel+": "+err.Error()
	}
	v.CAs, v.SkipInstallTrust, v.LocalCerts = g.CAs, g.SkipInstallTrust, g.LocalCerts
	if v.CAs == nil {
		v.CAs = []caddyx.CASpec{}
	}
	for _, c := range v.CAs {
		v.Refs[c.ID] = caRefs(snap, files, c.ID)
	}
	writeJSON(w, 200, v)
}

// handlePKICA: POST /api/pki/ca – create, update or delete a CA.
func (s *Server) handlePKICA(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Action           string        `json:"action"` // create | update | delete | globals
		Spec             caddyx.CASpec `json:"spec"`
		SkipInstallTrust *bool         `json:"skip_install_trust"`
		Apply            bool          `json:"apply"`
	}
	if err := readJSON(r, &req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	sp := req.Spec
	sp.ID = strings.TrimSpace(sp.ID)
	sp.File, sp.Line = "", 0
	trim := func(p *string) { *p = strings.TrimSpace(*p) }
	for _, p := range []*string{&sp.Name, &sp.RootCN, &sp.IntermediateCN, &sp.IntermediateLifetime, &sp.RenewalWindowRatio, &sp.MaintenanceInterval} {
		trim(p)
	}
	for _, kp := range []*caddyx.CAKeyPair{sp.Root, sp.Intermediate} {
		if kp != nil {
			trim(&kp.Cert)
			trim(&kp.Key)
			trim(&kp.Format)
		}
	}
	if req.Action != "globals" && !caddyx.ValidCAID(sp.ID) {
		writeErr(w, 400, "CA-ID: nur Buchstaben, Ziffern, „_“, „-“ und „.“")
		return
	}
	inst := instFrom(r)
	_, info, snap, files, err := s.pkiCASnapshot(r.Context(), inst)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	main := info.MainRel
	src, ok := snap[main]
	if !ok {
		writeErr(w, 400, "Haupt-Caddyfile nicht gefunden")
		return
	}
	out := src
	var note string
	switch req.Action {
	case "create", "update":
		out, _, err = caddyx.SetCA(src, sp, req.Action == "create")
		note = map[string]string{"create": "CA %s angelegt", "update": "CA %s geändert"}[req.Action]
		note = fmt.Sprintf(note, sp.ID)
	case "delete":
		if refs := caRefs(snap, files, sp.ID); len(refs) > 0 {
			writeJSON(w, http.StatusConflict, map[string]any{"error": "CA " + sp.ID + " wird noch verwendet – erst diese Stellen ändern: " + strings.Join(refs, "; "), "refs": refs})
			return
		}
		var ch bool
		out, ch, err = caddyx.DeleteCA(src, sp.ID)
		if err == nil && !ch {
			writeErr(w, 404, "CA "+sp.ID+" steht nicht in den globalen Optionen von "+main)
			return
		}
		note = "CA " + sp.ID + " entfernt (Schlüssel und Zertifikate bleiben im Speicher)"
	case "globals":
		note = "Globale PKI-Optionen geändert"
	default:
		writeErr(w, 400, "unbekannte Aktion")
		return
	}
	if err != nil {
		writeErr(w, 400, main+": "+err.Error())
		return
	}
	if req.SkipInstallTrust != nil {
		out, _, err = caddyx.SetGlobalFlag(out, "skip_install_trust", *req.SkipInstallTrust)
		if err != nil {
			writeErr(w, 400, main+": "+err.Error())
			return
		}
	}
	changes := map[string]string{}
	if out != src {
		changes[main] = out
	}
	s.pkiFinish(w, r, inst, snap, changes, req.Apply, note, map[string]any{"file": main})
}

func init() {
	patternCap["POST /api/pki/ca"] = "config"
	auditLabels["POST /api/pki/ca"] = "Zertifizierungsstelle (CA) in der Caddyfile geändert"
}
