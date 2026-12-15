package core

// "New this week" and "when they attack": what the threat history saw for
// the first time in the last days, and a heat map of blocked requests per
// hour of the week.

import (
	"net/http"
	"strconv"
	"time"

	"github.com/b1tk1ll3r/caddy-sentinel/panel/internal/store"
	"github.com/b1tk1ll3r/caddy-sentinel/panel/internal/webrules"
)

type newKeyView struct {
	store.SeenKey
	Label  string `json:"label"`
	Detail string `json:"detail,omitempty"`
}

func (s *Server) handleThreatOverview(w http.ResponseWriter, r *http.Request) {
	days, _ := strconv.Atoi(r.URL.Query().Get("days"))
	if days <= 0 || days > 90 {
		days = 7
	}
	now := time.Now()
	since := now.AddDate(0, 0, -days).Unix()
	prevSince := now.AddDate(0, 0, -2*days).Unix()
	active, _ := s.e.Store.CountThreats(since, 0)
	newIPs, _ := s.e.Store.CountThreats(since, since)
	prevNew, _ := s.e.Store.CountThreats(prevSince, prevSince)
	prevNew -= newIPs // first seen in the previous period
	keys, _ := s.e.Store.NewKeys(since, 200)
	var views []newKeyView
	for _, k := range keys {
		v := newKeyView{SeenKey: k, Label: k.Key}
		switch k.Kind {
		case "attack":
			if rs := webrules.Default().ByType(k.Key); len(rs) > 0 {
				v.Detail = rs[0].Desc
				if rs[0].CVE != "" {
					v.Label = k.Key + " (" + rs[0].CVE + ")"
				}
			}
		case "paths":
			v.Label = "neues Pfadmuster " + k.Key
		}
		views = append(views, v)
	}
	top, _, _ := s.e.Store.Threats(store.ThreatFilter{Since: since, NewSince: since, Sort: "peak", Limit: 15})
	// tracking since: the first recorded sighting (before it everything is "new")
	var tracking int64
	_ = s.e.Store.DB.QueryRow(`SELECT COALESCE(MIN(first),0) FROM seen_keys`).Scan(&tracking)
	writeJSON(w, 200, map[string]any{
		"days": days, "active": active, "new_ips": newIPs, "prev_new_ips": max(prevNew, 0),
		"new_keys": views, "top_new": s.threatViews(top), "tracking_since": tracking,
		"heatmap": s.e.attackHeatmap(28, instFrom(r)),
	})
}

// attackHeatmap: blocked requests per weekday (0 = Monday) and hour in the
// panel's time zone over the last days.
func (e *Engine) attackHeatmap(days int, inst string) map[string]any {
	from := time.Now().AddDate(0, 0, -days)
	per, err := e.Store.BlockedPerMinute(from.Unix()/60, inst)
	grid := [7][24]int64{}
	if err == nil {
		for m, n := range per {
			t := time.Unix(m*60, 0).In(time.Local)
			wd := (int(t.Weekday()) + 6) % 7
			grid[wd][t.Hour()] += n
		}
	}
	var maxV int64
	rows := make([][]int64, 7)
	for d := 0; d < 7; d++ {
		rows[d] = grid[d][:]
		for h := 0; h < 24; h++ {
			maxV = max(maxV, grid[d][h])
		}
	}
	return map[string]any{"days": days, "grid": rows, "max": maxV, "tz": time.Local.String()}
}

// agentGaps lists the stretches (≥ 3 minutes) of [from,to] (unix seconds)
// in which no agent of inst reported, from the start of the recording on.
func (e *Engine) agentGaps(from, to int64, inst string) [][2]int64 {
	first := e.Store.FirstAgentMinute()
	if first == 0 {
		return nil
	}
	fm, tm := max(from/60, first), to/60-2
	if tm <= fm {
		return nil
	}
	seen, err := e.Store.AgentMinutes(inst, fm, tm)
	if err != nil {
		return nil
	}
	var out [][2]int64
	start := int64(-1)
	for m := fm; m <= tm; m++ {
		if !seen[m] {
			if start < 0 {
				start = m
			}
			continue
		}
		if start >= 0 {
			if m-start >= 3 {
				out = append(out, [2]int64{start * 60, m * 60})
			}
			start = -1
		}
		if len(out) >= 200 {
			break
		}
	}
	if start >= 0 && tm-start >= 3 {
		out = append(out, [2]int64{start * 60, tm * 60})
	}
	return out
}

func (s *Server) threatOverviewRoutes(m *http.ServeMux) {
	m.HandleFunc("GET /api/threats/overview", s.auth(s.handleThreatOverview))
}
