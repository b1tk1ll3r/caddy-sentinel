package core

// Dashboard warnings: everything that needs attention in one list –
// expiring certificates, unreachable backends, offline Caddy instances,
// failing monitors, rules in test mode, configuration errors and recent
// spikes of a failure cause. Cached briefly so the dashboard stays fast.

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"os/user"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/b1tk1ll3r/caddy-sentinel/panel/internal/store"
	"github.com/b1tk1ll3r/caddy-sentinel/panel/internal/webrules"
)

type Warning struct {
	Severity int    `json:"severity"` // 1 info, 2 warning, 3 problem, 4 critical
	Kind     string `json:"kind"`
	Title    string `json:"title"`
	Detail   string `json:"detail,omitempty"`
	Href     string `json:"href,omitempty"`
	Inst     string `json:"inst,omitempty"`
}

var warnCache struct {
	sync.Mutex
	at   time.Time
	key  string
	list []Warning
}

func (e *Engine) Warnings(ctx context.Context, inst string) []Warning {
	warnCache.Lock()
	if warnCache.key == inst && time.Since(warnCache.at) < 45*time.Second && warnCache.list != nil {
		l := warnCache.list
		warnCache.Unlock()
		return l
	}
	warnCache.Unlock()
	out := e.collectWarnings(ctx, inst)
	warnCache.Lock()
	warnCache.key, warnCache.at, warnCache.list = inst, time.Now(), out
	warnCache.Unlock()
	return out
}

func (e *Engine) collectWarnings(ctx context.Context, only string) []Warning {
	ctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	var out []Warning
	add := func(w Warning) { out = append(out, w) }
	insts := e.Instances()
	var mu sync.Mutex
	var wg sync.WaitGroup
	for _, iv := range insts {
		if only != "" && iv.ID != only {
			continue
		}
		label := e.instLabel(iv.ID)
		// offline instances
		if !iv.Online {
			what := "meldet sich nicht"
			sev := 3
			if iv.LastSeen == 0 {
				what, sev = "hat sich noch nie verbunden", 2
			}
			add(Warning{Severity: sev, Kind: "instance", Inst: iv.ID, Title: fmt.Sprintf("Caddy-Instanz „%s“ %s", iv.Name, what), Href: "#/instances",
				Detail: "Ohne Verbindung gelten auf diesem Server die zuletzt bekannten Regeln weiter; neue Sperren und Policies kommen nicht an."})
			continue
		}
		for _, n := range iv.Nodes {
			for pol, msg := range n.Errors {
				add(Warning{Severity: 3, Kind: "agent", Inst: iv.ID, Title: label + "Policy „" + pol + "“ ist auf " + n.ID + " fehlerhaft", Detail: msg, Href: "#/policies/" + pol})
			}
		}
		wg.Add(1)
		go func(id string, label string) {
			defer wg.Done()
			ws := e.instanceWarnings(ctx, id, label)
			mu.Lock()
			out = append(out, ws...)
			mu.Unlock()
		}(iv.ID, label)
	}
	wg.Wait()

	// uptime monitors
	if mons, err := e.Store.ListMonitors(); err == nil {
		states := e.mon.States()
		for _, m := range mons {
			if st := states[m.ID]; m.Enabled && st != nil && st.known && !st.Up {
				add(Warning{Severity: 3, Kind: "monitor", Title: "Nicht erreichbar: " + m.Name, Detail: fmt.Sprintf("seit %s · %s", st.Since.Format("02.01. 15:04"), st.LastCheck.Error), Href: "#/uptime"})
			}
		}
	}
	// device approval
	for _, w := range e.deviceWarnings(only) {
		add(w)
	}
	// rules in test mode
	for _, p := range e.Policies() {
		var parts []string
		if p.Test.IP {
			parts = append(parts, "IP-Regeln")
		}
		if p.Test.Geo {
			parts = append(parts, "Geo & Feeds")
		}
		if p.Test.Filters {
			parts = append(parts, "Filter")
		}
		for _, rl := range p.RateLimits {
			if rl.Test {
				parts = append(parts, "Ratelimit „"+rl.Name+"“")
			}
		}
		for _, pr := range p.PathRules {
			if pr.Test && pr.Enabled {
				parts = append(parts, "Pfad-Regel „"+pr.Name+"“")
			}
		}
		if len(parts) == 0 {
			continue
		}
		var n int
		_ = e.Store.DB.QueryRowContext(ctx, `SELECT COUNT(*) FROM requests WHERE policy=? AND ts>=? AND action LIKE 'test:%'`, p.ID, time.Now().Add(-24*time.Hour).UnixMilli()).Scan(&n)
		since := ""
		if p.Test.Since > 0 {
			since = fmt.Sprintf(" seit %s", time.Unix(p.Test.Since, 0).Format("02.01."))
		}
		add(Warning{Severity: 1, Kind: "test", Title: fmt.Sprintf("Testmodus%s in „%s“: %s", since, p.Name, strings.Join(parts, ", ")),
			Detail: fmt.Sprintf("%d Anfragen wären in 24 h aufgehalten worden – auswerten und scharf schalten.", n), Href: "#/policies/" + p.ID + "?tab=general"})
	}
	// recent spikes of a failure cause
	if evs, err := e.Store.Events(store.EventFilter{Inst: only, Types: []string{"alert"}, Since: time.Now().Add(-60 * time.Minute).UnixMilli(), Limit: 50}); err == nil {
		seenSpike := map[string]bool{}
		for _, ev := range evs {
			base, _, _ := strings.Cut(ev.Title, " – ")
			if seenSpike[ev.Inst+"|"+base] {
				continue // newest first: keep the latest alert per cause
			}
			seenSpike[ev.Inst+"|"+base] = true
			var d struct {
				Kind string `json:"kind"`
				Link string `json:"link"`
			}
			_ = json.Unmarshal(ev.Detail, &d)
			if d.Kind != "cause_spike" {
				continue
			}
			add(Warning{Severity: ev.Severity, Kind: "spike", Inst: ev.Inst, Title: ev.Title, Href: d.Link, Detail: agoDE(time.UnixMilli(ev.TS))})
		}
	}
	// maintenance and things that end soon
	now := time.Now()
	for _, p := range e.Policies() {
		if p.MaintenanceActive(now.Unix()) {
			d := "Besucher sehen die Wartungsseite (503)."
			if p.MaintenanceUntil > 0 {
				d = "Endet planmäßig " + time.Unix(p.MaintenanceUntil, 0).Format("02.01. 15:04") + ". " + d
			} else {
				d = "Ohne geplantes Ende – nach der Wartung ausschalten. " + d
			}
			add(Warning{Severity: 2, Kind: "maintenance", Title: "Wartungsmodus aktiv: „" + p.Name + "“", Detail: d, Href: "#/policies/" + p.ID + "?tab=general"})
		} else if p.Maintenance && p.MaintenanceFrom > now.Unix() && p.MaintenanceFrom-now.Unix() < 7*86400 {
			add(Warning{Severity: 1, Kind: "maintenance", Title: "Wartung geplant: „" + p.Name + "“ ab " + time.Unix(p.MaintenanceFrom, 0).Format("02.01. 15:04"), Href: "#/policies/" + p.ID + "?tab=general"})
		}
		for _, r := range p.PathRules {
			if r.Enabled && r.Until > now.Unix() && r.Until-now.Unix() < 86400 {
				add(Warning{Severity: 1, Kind: "expiry", Title: "Pfad-Regel „" + r.Name + "“ in „" + p.Name + "“ endet " + time.Unix(r.Until, 0).Format("02.01. 15:04"),
					Detail: "Danach schaltet Sentinel sie aus. Zum Verlängern das Enddatum ändern.", Href: "#/policies/" + p.ID + "?tab=rules"})
			}
		}
	}
	if ts, err := e.Store.SiteTokens(""); err == nil {
		n := 0
		for _, t := range ts {
			if t.Expires > now.Unix() && t.Expires-now.Unix() < 7*86400 {
				n++
			}
		}
		if n > 0 {
			add(Warning{Severity: 1, Kind: "expiry", Title: fmt.Sprintf("%d Zugriffstoken laufen in den nächsten 7 Tagen ab", n), Detail: "Skripte und Dienste mit diesen Tokens werden danach abgewiesen.", Href: "#/access?tab=tokens"})
		}
	}
	for _, w := range e.settingsWarnings() {
		add(w)
	}
	if e.threatConfig().WebRules {
		if err := webrules.DefaultError(); err != nil || webrules.Default().Count() == 0 {
			detail := "Der eingebettete Regelsatz enthält keine Regeln."
			if err != nil {
				detail = "Der eingebettete Regelsatz ist defekt: " + err.Error()
			}
			add(Warning{Severity: 2, Kind: "threats", Title: "Angriffsregeln (Krawl) nicht geladen – Web-Angriffe werden nicht benannt", Detail: detail, Href: "#/threats?tab=settings"})
		}
	}
	if msg, at := e.StateBuildError(); msg != "" {
		add(Warning{Severity: 3, Kind: "state", Title: "Agent-Zustand wird nicht aktualisiert",
			Detail: "Lesefehler der Datenbank seit " + time.Unix(at, 0).Format("02.01. 15:04:05") + " (" + msg + "). Die Agenten setzen den letzten vollständigen Zustand weiter durch; neue Sperren und Widerrufe erreichen sie erst danach.", Href: "#/events"})
	}
	if e.Settings().IDS.DryRun {
		add(Warning{Severity: 1, Kind: "ids", Title: "Bedrohungserkennung im Probebetrieb", Detail: "Das IDS sperrt keine IPs, es meldet nur.", Href: "#/settings?tab=ids"})
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Severity > out[j].Severity })
	if out == nil {
		out = []Warning{}
	}
	return out
}

// settingsWarnings finds settings that are saved but cannot work as meant.
func (e *Engine) settingsWarnings() []Warning {
	s := e.Settings()
	var out []Warning
	w := func(sev int, title, detail, href string) {
		out = append(out, Warning{Severity: sev, Kind: "settings", Title: title, Detail: detail, Href: href})
	}
	smtp := s.SMTP.Host != "" && s.SMTP.From != ""
	if s.SelfService.PasswordReset && !smtp {
		w(2, "Passwort-Reset per E-Mail ist eingeschaltet, aber kein Mailserver eingerichtet",
			"Der Link „Passwort vergessen?“ erscheint erst, wenn SMTP-Server und Absender eingetragen sind.", "#/settings?tab=alerts")
	}
	if s.SelfService.MagicLink && !smtp {
		w(2, "Anmeldung per E-Mail-Link ist eingeschaltet, aber kein Mailserver eingerichtet",
			"„Per E-Mail anmelden“ erscheint erst, wenn SMTP-Server und Absender eingetragen sind.", "#/settings?tab=alerts")
	}
	if s.Report.Enabled && (!smtp || len(s.Report.Recipients) == 0) {
		w(1, "Wochenbericht ohne Mailserver oder Empfänger", "Der Bericht wird nicht verschickt.", "#/settings?tab=alerts")
	}
	for _, wh := range s.Webhooks {
		if wh.Enabled && wh.Format == "email" && !smtp {
			w(2, "Benachrichtigung „"+wh.Name+"“ per E-Mail, aber kein Mailserver eingerichtet", "Diese Benachrichtigungen gehen verloren.", "#/settings?tab=alerts")
		}
	}
	if s.PanelURL == "" && (len(s.Webhooks) > 0 || s.Report.Enabled) {
		w(1, "Adresse des Panels fehlt", "Links in Benachrichtigungen und Berichten fehlen. Unter Einstellungen › Benachrichtigungen die Adresse eintragen, unter der das Panel erreichbar ist.", "#/settings?tab=alerts")
	}
	if s.SSO.Enabled && strings.TrimSpace(s.SSO.Domain) == "" {
		w(2, "Single Sign-on ohne Domain", "Ohne Domain gilt die Anmeldung nur für die jeweilige Site.", "#/access?tab=directory")
	}
	if s.IDS.Enabled && s.IDS.ChallengeThreshold > 0 && s.IDS.ChallengeThreshold >= s.IDS.BanThreshold {
		w(1, "Challenge-Schwelle liegt nicht unter der Sperrschwelle", "Verdächtige IPs werden gleich gesperrt, die Bot-Challenge greift nie.", "#/settings?tab=ids")
	}
	if _, docker := os.LookupEnv("SENTINEL_CADDY_DATA"); !docker {
		if u, err := user.Current(); err == nil && u.Username == "caddy" {
			w(3, "Panel läuft als Benutzer caddy",
				"Caddy – und über die Caddyfile jeder Bearbeiter – kann die Panel-Datenbank mit allen Geheimnissen lesen. Einmal „sudo caddy-sentinel-update“ ausführen: Es stellt das Panel auf den eigenen Benutzer caddy-sentinel um.", "")
		} else if st, err := os.Stat(e.cfg.DataDir); err == nil && st.Mode().Perm()&0o077 != 0 {
			w(2, "Datenverzeichnis des Panels ist für andere lesbar",
				fmt.Sprintf("%s hat die Rechte %#o – richtig ist 0700 (sudo chmod 0700 %s).", e.cfg.DataDir, st.Mode().Perm(), e.cfg.DataDir), "")
		}
	}
	if p := e.Policy(s.DefaultPolicy); s.DefaultPolicy != "" && p == nil {
		w(3, "Standard-Policy fehlt", "Sites ohne eigene Policy werden nicht geschützt. Unter Policies eine Standard-Policy festlegen.", "#/policies")
	} else if p != nil && !p.Enabled {
		w(2, "Standard-Policy „"+p.Name+"“ ist ausgeschaltet", "Sites ohne eigene Policy werden nicht geschützt.", "#/policies/"+p.ID)
	}
	return out
}

func (e *Engine) instanceWarnings(ctx context.Context, inst, label string) []Warning {
	var out []Warning
	if certs, err := e.Certificates(ctx, inst); err == nil {
		for _, c := range certs {
			switch c.Status {
			case "expired":
				out = append(out, Warning{Severity: 4, Kind: "cert", Inst: inst, Title: label + "Zertifikat abgelaufen: " + strings.Join(c.Names, ", "), Href: "#/certs?inst=" + inst, Detail: "Caddy konnte es nicht erneuern – Caddy-Log prüfen (DNS, Port 80/443, ACME-Limits)."})
			case "warn":
				out = append(out, Warning{Severity: 3, Kind: "cert", Inst: inst, Title: fmt.Sprintf("%sZertifikat für %s läuft in %d Tagen ab", label, strings.Join(c.Names, ", "), c.DaysLeft), Href: "#/certs?inst=" + inst, Detail: "Eigentlich erneuert Caddy rechtzeitig – vermutlich schlägt die Erneuerung fehl."})
			}
		}
	}
	if t, err := e.target(inst); err == nil {
		cctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		if cfg, err := t.Admin().Config(cctx); err == nil {
			out = append(out, e.tlsWarnings(cfg, inst, label)...)
			out = append(out, e.pkiRevWarnings(cfg, inst, label)...)
		}
		if b, err := t.Admin().Upstreams(cctx); err == nil {
			var list []struct {
				Address string `json:"address"`
				Fails   int    `json:"fails"`
			}
			if json.Unmarshal(b, &list) == nil {
				for _, u := range list {
					if u.Fails > 0 {
						out = append(out, Warning{Severity: 3, Kind: "upstream", Inst: inst, Title: label + "Backend " + u.Address + " fällt aus", Detail: fmt.Sprintf("%d fehlgeschlagene Verbindungen laut Caddy – Anfragen dorthin enden mit 502/503.", u.Fails), Href: "#/sites?inst=" + inst})
					}
				}
			}
		}
	}
	return out
}

func (s *Server) handleWarnings(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, map[string]any{"warnings": s.e.Warnings(r.Context(), instFrom(r))})
}

// agoDE formats a past time like the web UI ("vor 5 Min.").
func agoDE(t time.Time) string {
	d := time.Since(t)
	switch {
	case d < time.Minute:
		return "gerade eben"
	case d < time.Hour:
		return fmt.Sprintf("vor %d Min.", int(d.Minutes()+0.5))
	case d < 24*time.Hour:
		return fmt.Sprintf("vor %d Std.", int(d.Hours()+0.5))
	}
	return fmt.Sprintf("vor %d Tagen", int(d.Hours()/24+0.5))
}
