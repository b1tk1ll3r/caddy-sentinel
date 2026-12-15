package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
)

// Blocklist is a firewall block list feed (see core/blocklists.go). Only
// the SHA-256 of its token is stored.
type Blocklist struct {
	ID         string          `json:"id"`
	Name       string          `json:"name"`
	TokenHash  string          `json:"-"`
	TokenHint  string          `json:"token_hint"`
	Config     json.RawMessage `json:"config"`
	Created    int64           `json:"created"`
	CreatedBy  string          `json:"created_by"`
	LastFetch  int64           `json:"last_fetch"`
	LastIP     string          `json:"last_ip"`
	LastFormat string          `json:"last_format"`
	Fetches    int64           `json:"fetches"`
}

const blCols = `id,name,token_hash,token_hint,config,created,created_by,last_fetch,last_ip,last_format,fetches`

func scanBlocklist(sc interface{ Scan(...any) error }) (*Blocklist, error) {
	var b Blocklist
	var cfg string
	if err := sc.Scan(&b.ID, &b.Name, &b.TokenHash, &b.TokenHint, &cfg, &b.Created, &b.CreatedBy, &b.LastFetch, &b.LastIP, &b.LastFormat, &b.Fetches); err != nil {
		return nil, err
	}
	b.Config = json.RawMessage(cfg)
	return &b, nil
}

func (s *Store) Blocklists() ([]*Blocklist, error) {
	rows, err := s.DB.Query(`SELECT ` + blCols + ` FROM blocklists ORDER BY created`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*Blocklist{}
	for rows.Next() {
		b, err := scanBlocklist(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, b)
	}
	return out, rows.Err()
}

func (s *Store) Blocklist(id string) (*Blocklist, error) {
	b, err := scanBlocklist(s.DB.QueryRow(`SELECT `+blCols+` FROM blocklists WHERE id=?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return b, err
}

func (s *Store) BlocklistByToken(hash string) (*Blocklist, error) {
	b, err := scanBlocklist(s.DB.QueryRow(`SELECT `+blCols+` FROM blocklists WHERE token_hash=?`, hash))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return b, err
}

func (s *Store) CreateBlocklist(b *Blocklist) error {
	_, err := s.Exec(`INSERT INTO blocklists(id,name,token_hash,token_hint,config,created,created_by) VALUES(?,?,?,?,?,?,?)`,
		b.ID, b.Name, b.TokenHash, b.TokenHint, string(b.Config), b.Created, b.CreatedBy)
	return err
}

func (s *Store) UpdateBlocklist(id, name string, cfg json.RawMessage) error {
	_, err := s.Exec(`UPDATE blocklists SET name=?,config=? WHERE id=?`, name, string(cfg), id)
	return err
}

func (s *Store) SetBlocklistToken(id, hash, hint string) error {
	_, err := s.Exec(`UPDATE blocklists SET token_hash=?,token_hint=? WHERE id=?`, hash, hint, id)
	return err
}

func (s *Store) DeleteBlocklist(id string) error {
	_, err := s.Exec(`DELETE FROM blocklists WHERE id=?`, id)
	return err
}

func (s *Store) BlocklistFetched(id, ip, format string, at int64) {
	_, _ = s.Exec(`UPDATE blocklists SET last_fetch=?,last_ip=?,last_format=?,fetches=fetches+1 WHERE id=?`, at, ip, format, id)
}

// FeedThreat is the slim view of a history entry the block lists need.
type FeedThreat struct {
	IP       string
	Peak     float64 // highest score within the window (enforced evidence only)
	Bans     int     // IDS bans within the window
	LastSeen int64
	Country  string
	ASN      int
	Research string
	// ResearchKind: verified (reverse DNS, forward-confirmed), heuristic
	// (network owner's name), none, failed (lookup failed) or "" (not
	// checked yet)
	ResearchKind string
	Checked      int64
	Manual       string
	Serious      bool // honeypot, exploit or WAF block
	Insts        []string
	Scoped       bool // only evidence of single remote instances
}

// FeedQuery selects the evidence of a firewall list.
type FeedQuery struct {
	SinceDay  int64    // evidence days >= (unix/86400)
	MinPeak   float64  // peak score within the window
	CountBans bool     // an IDS ban within the window qualifies too
	Scopes    []string // remote instances whose own evidence counts
	Limit     int
}

// FeedThreats lists the addresses whose evidence within the window
// qualifies (audit H-07/H-08/H-09/M-10): only enforced evidence (no IDS
// test mode), only the given window, evidence of single remote instances
// only if that instance is selected. Manual "always block" entries are
// returned in addition (unlimited).
func (s *Store) FeedThreats(q FeedQuery) ([]FeedThreat, error) {
	args := []any{q.SinceDay}
	scope := "scope=''"
	if len(q.Scopes) > 0 {
		scope = "(scope='' OR scope IN (?" + strings.Repeat(",?", len(q.Scopes)-1) + "))"
		for _, sc := range q.Scopes {
			args = append(args, sc)
		}
	}
	bans := 0
	if q.CountBans {
		bans = 1
	}
	args = append(args, q.MinPeak, bans, q.Limit)
	rows, err := s.DB.Query(`WITH ev AS (
		SELECT ip, MAX(peak) AS peak, SUM(bans) AS bans, MIN(scope) AS mins FROM threat_days
		WHERE day>=? AND `+scope+` GROUP BY ip
		HAVING MAX(peak)>=? OR (? AND SUM(bans)>0)
		ORDER BY MAX(peak) DESC LIMIT ?)
	SELECT t.ip,ev.peak,ev.bans,ev.mins<>'',t.last_seen,t.cc,t.asn,t.research,t.research_kind,t.checked,t.manual,t.signals,t.insts
	FROM ev JOIN threats t ON t.ip=ev.ip WHERE t.manual=''
	UNION ALL
	SELECT ip,peak,0,0,last_seen,cc,asn,research,research_kind,checked,manual,signals,insts FROM threats WHERE manual='block'`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []FeedThreat
	for rows.Next() {
		var t FeedThreat
		var sig, insts string
		if err := rows.Scan(&t.IP, &t.Peak, &t.Bans, &t.Scoped, &t.LastSeen, &t.Country, &t.ASN, &t.Research, &t.ResearchKind, &t.Checked, &t.Manual, &sig, &insts); err != nil {
			return nil, err
		}
		var m map[string]int64
		_ = json.Unmarshal([]byte(sig), &m)
		t.Serious = m["honeypot"] > 0 || m["web_exploit"] > 0 || m["waf_block"] > 0
		_ = json.Unmarshal([]byte(insts), &t.Insts)
		out = append(out, t)
	}
	return out, rows.Err()
}

// ManualAllowIPs lists every "never block" address of the history.
func (s *Store) ManualAllowIPs() ([]string, error) {
	rows, err := s.DB.Query(`SELECT ip FROM threats WHERE manual='allow'`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var ip string
		if err := rows.Scan(&ip); err != nil {
			return nil, err
		}
		out = append(out, ip)
	}
	return out, rows.Err()
}

// ThreatsBrief returns research data and manual state of addresses (for
// the active-ban path of the block lists).
func (s *Store) ThreatsBrief(ips []string) (map[string]FeedThreat, error) {
	out := map[string]FeedThreat{}
	for i := 0; i < len(ips); i += 500 {
		part := ips[i:min(i+500, len(ips))]
		args := make([]any, len(part))
		for j, ip := range part {
			args[j] = ip
		}
		rows, err := s.DB.Query(`SELECT ip,research,research_kind,checked,manual,signals FROM threats WHERE ip IN (?`+strings.Repeat(",?", len(part)-1)+`)`, args...)
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			var t FeedThreat
			var sig string
			if err := rows.Scan(&t.IP, &t.Research, &t.ResearchKind, &t.Checked, &t.Manual, &sig); err != nil {
				rows.Close()
				return nil, err
			}
			var m map[string]int64
			_ = json.Unmarshal([]byte(sig), &m)
			t.Serious = m["honeypot"] > 0 || m["web_exploit"] > 0 || m["waf_block"] > 0
			out[t.IP] = t
		}
		err = rows.Err()
		rows.Close()
		if err != nil {
			return nil, err
		}
	}
	return out, nil
}

// ---------------------------------------------------------------- infrastructure

// NoteInfraAddrs records addresses of a Caddy instance (agent connection
// and interface addresses). They are never put on a firewall list – also
// right after a restart of the panel, before the agents reported again.
func (s *Store) NoteInfraAddrs(inst string, addrs []string, at int64) error {
	if len(addrs) == 0 {
		return nil
	}
	return s.Tx(context.Background(), func(tx *sql.Tx) error {
		st, err := tx.Prepare(`INSERT INTO infra_addrs(addr,inst,last_seen) VALUES(?,?,?) ON CONFLICT(addr) DO UPDATE SET inst=excluded.inst,last_seen=excluded.last_seen`)
		if err != nil {
			return err
		}
		defer st.Close()
		for _, a := range addrs {
			if _, err := st.Exec(a, inst, at); err != nil {
				return err
			}
		}
		// bounded per instance: an agent cannot exempt arbitrary many
		// addresses from the lists by reporting them as its own
		_, err = tx.Exec(`DELETE FROM infra_addrs WHERE inst=? AND addr NOT IN (SELECT addr FROM infra_addrs WHERE inst=? ORDER BY last_seen DESC LIMIT ?)`, inst, inst, MaxInfraAddrsPerInst)
		return err
	})
}

// MaxInfraAddrsPerInst bounds the remembered addresses of one instance.
const MaxInfraAddrsPerInst = 64

// InfraAddrs lists addresses of Caddy instances seen since.
func (s *Store) InfraAddrs(since int64) ([]string, error) {
	rows, err := s.DB.Query(`SELECT addr FROM infra_addrs WHERE last_seen>=?`, since)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var a string
		if err := rows.Scan(&a); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}
