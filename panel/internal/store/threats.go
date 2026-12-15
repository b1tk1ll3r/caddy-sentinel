package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"sort"
	"strings"
)

// Threat history: every client address the IDS found suspicious, kept for
// a configurable time after it was last seen (see core/threats.go). It
// feeds the firewall block lists, the campaigns and the "new this week"
// view.

func (s *Store) migrateThreats() error {
	_, err := s.DB.Exec(`CREATE TABLE IF NOT EXISTS threats (
	ip         TEXT PRIMARY KEY,
	first_seen INTEGER NOT NULL,
	last_seen  INTEGER NOT NULL,
	peak       REAL NOT NULL DEFAULT 0,
	score      REAL NOT NULL DEFAULT 0,
	requests   INTEGER NOT NULL DEFAULT 0,
	signals    TEXT NOT NULL DEFAULT '{}',
	attacks    TEXT NOT NULL DEFAULT '{}',
	tags       TEXT NOT NULL DEFAULT '[]',
	cc         TEXT NOT NULL DEFAULT '',
	asn        INTEGER NOT NULL DEFAULT 0,
	aso        TEXT NOT NULL DEFAULT '',
	ua         TEXT NOT NULL DEFAULT '',
	fp         TEXT NOT NULL DEFAULT '',
	paths      TEXT NOT NULL DEFAULT '[]',
	hosts      TEXT NOT NULL DEFAULT '[]',
	insts      TEXT NOT NULL DEFAULT '[]',
	bans       INTEGER NOT NULL DEFAULT 0,
	rdns       TEXT NOT NULL DEFAULT '',
	research   TEXT NOT NULL DEFAULT '',
	checked    INTEGER NOT NULL DEFAULT 0,
	manual     TEXT NOT NULL DEFAULT '',
	note       TEXT NOT NULL DEFAULT '',
	author     TEXT NOT NULL DEFAULT '',
	manual_at  INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS threats_last ON threats(last_seen);
CREATE INDEX IF NOT EXISTS threats_first ON threats(first_seen);
CREATE INDEX IF NOT EXISTS threats_fp ON threats(fp) WHERE fp<>'';
CREATE TABLE IF NOT EXISTS ip_lookups (
	ip      TEXT PRIMARY KEY,
	fetched INTEGER NOT NULL,
	data    TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS blocklists (
	id          TEXT PRIMARY KEY,
	name        TEXT NOT NULL,
	token_hash  TEXT NOT NULL UNIQUE,
	token_hint  TEXT NOT NULL DEFAULT '',
	config      TEXT NOT NULL DEFAULT '{}',
	created     INTEGER NOT NULL,
	created_by  TEXT NOT NULL DEFAULT '',
	last_fetch  INTEGER NOT NULL DEFAULT 0,
	last_ip     TEXT NOT NULL DEFAULT '',
	last_format TEXT NOT NULL DEFAULT '',
	fetches     INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS seen_keys (
	kind  TEXT NOT NULL,
	key   TEXT NOT NULL,
	first INTEGER NOT NULL,
	last  INTEGER NOT NULL,
	count INTEGER NOT NULL DEFAULT 1,
	PRIMARY KEY (kind, key)
);
CREATE TABLE IF NOT EXISTS agent_minutes (
	inst   TEXT NOT NULL,
	minute INTEGER NOT NULL,
	PRIMARY KEY (inst, minute)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS threat_days (
	ip    TEXT NOT NULL,
	day   INTEGER NOT NULL,
	scope TEXT NOT NULL DEFAULT '',
	peak  REAL NOT NULL DEFAULT 0,
	bans  INTEGER NOT NULL DEFAULT 0,
	PRIMARY KEY (ip, day, scope)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS threat_days_day ON threat_days(day);
CREATE TABLE IF NOT EXISTS infra_addrs (
	addr      TEXT PRIMARY KEY,
	inst      TEXT NOT NULL DEFAULT '',
	last_seen INTEGER NOT NULL
);`)
	if err != nil {
		return err
	}
	if err := s.ensureColumns("threats", []string{"research_kind TEXT NOT NULL DEFAULT ''"}); err != nil {
		return err
	}
	return s.backfillThreatDays()
}

// backfillThreatDays: histories from before v1.5.1 have no daily
// evidence. Their lifetime peak and bans are attributed to the day the
// address was last seen (once) – they then age out of the feed windows.
func (s *Store) backfillThreatDays() error {
	var n int
	if err := s.DB.QueryRow(`SELECT COUNT(*) FROM threat_days`).Scan(&n); err != nil || n > 0 {
		return err
	}
	var done bool
	if _, err := s.GetSetting("migr_threat_days", &done); err != nil || done {
		return err
	}
	rows, err := s.DB.Query(`SELECT ip,last_seen,peak,bans,insts FROM threats WHERE manual<>'allow' AND (peak>0 OR bans>0)`)
	if err != nil {
		return err
	}
	type row struct {
		ip    string
		last  int64
		peak  float64
		bans  int
		scope string
	}
	var rs []row
	for rows.Next() {
		var r row
		var insts string
		if err := rows.Scan(&r.ip, &r.last, &r.peak, &r.bans, &insts); err != nil {
			rows.Close()
			return err
		}
		var is []string
		_ = json.Unmarshal([]byte(insts), &is)
		if len(is) == 1 && is[0] != "" && is[0] != "local" {
			r.scope = is[0]
		}
		rs = append(rs, r)
	}
	rows.Close()
	return s.Tx(context.Background(), func(tx *sql.Tx) error {
		for _, r := range rs {
			if _, err := tx.Exec(`INSERT OR IGNORE INTO threat_days(ip,day,scope,peak,bans) VALUES(?,?,?,?,?)`, r.ip, r.last/86400, r.scope, r.peak, r.bans); err != nil {
				return err
			}
		}
		_, err := tx.Exec(`INSERT INTO settings(key,value) VALUES('migr_threat_days','true') ON CONFLICT(key) DO UPDATE SET value=excluded.value`)
		return err
	})
}

// Threat is one address in the threat history.
type Threat struct {
	IP        string           `json:"ip"`
	FirstSeen int64            `json:"first_seen"`
	LastSeen  int64            `json:"last_seen"`
	Peak      float64          `json:"peak"`
	Score     float64          `json:"score"`
	Requests  int64            `json:"requests"`
	Signals   map[string]int64 `json:"signals"`
	Attacks   map[string]int64 `json:"attacks"` // web rule type -> count
	Tags      []string         `json:"tags"`
	Country   string           `json:"cc"`
	ASN       int              `json:"asn"`
	ASOrg     string           `json:"aso"`
	UA        string           `json:"ua"`
	FP        string           `json:"fp"` // fingerprint of the probed paths
	Paths     []string         `json:"paths"`
	Hosts     []string         `json:"hosts"`
	Insts     []string         `json:"insts"`
	Bans      int              `json:"bans"`
	RDNS      string           `json:"rdns"`
	Research  string           `json:"research"` // research scanner ("Censys") or ""
	// ResearchKind: verified | heuristic | none | failed | "" (unchecked)
	ResearchKind string `json:"research_kind"`
	Checked      int64  `json:"checked"`
	Manual       string `json:"manual"` // "" | block | allow
	Note         string `json:"note"`
	Author       string `json:"author"`
	ManualAt     int64  `json:"manual_at"`
}

// ThreatDelta is what one flush of the IDS adds to an address.
type ThreatDelta struct {
	IP       string
	At       int64 // seen (unix)
	First    int64
	Score    float64
	Requests int64
	Signals  map[string]int64
	Attacks  map[string]int64
	Tags     []string
	Country  string
	ASN      int
	ASOrg    string
	UA       string
	FP       string
	Paths    []string
	Hosts    []string
	Insts    []string
	Bans     int
	// Peak: highest score since the last flush (also a peak that already
	// decayed again); Score is the current one.
	Peak float64
	// Scope: "" (local instance or several instances) or the single remote
	// instance whose reports made up the score (see core banScope).
	Scope string
	// Enforce: the IDS was not in test mode – only such evidence feeds the
	// firewall lists.
	Enforce bool
}

const threatCols = `ip,first_seen,last_seen,peak,score,requests,signals,attacks,tags,cc,asn,aso,ua,fp,paths,hosts,insts,bans,rdns,research,checked,manual,note,author,manual_at,research_kind`

func scanThreat(sc interface{ Scan(...any) error }) (*Threat, error) {
	var t Threat
	var sig, atk, tags, paths, hosts, insts string
	if err := sc.Scan(&t.IP, &t.FirstSeen, &t.LastSeen, &t.Peak, &t.Score, &t.Requests, &sig, &atk, &tags, &t.Country, &t.ASN, &t.ASOrg, &t.UA, &t.FP,
		&paths, &hosts, &insts, &t.Bans, &t.RDNS, &t.Research, &t.Checked, &t.Manual, &t.Note, &t.Author, &t.ManualAt, &t.ResearchKind); err != nil {
		return nil, err
	}
	_ = json.Unmarshal([]byte(sig), &t.Signals)
	_ = json.Unmarshal([]byte(atk), &t.Attacks)
	_ = json.Unmarshal([]byte(tags), &t.Tags)
	_ = json.Unmarshal([]byte(paths), &t.Paths)
	_ = json.Unmarshal([]byte(hosts), &t.Hosts)
	_ = json.Unmarshal([]byte(insts), &t.Insts)
	if t.Signals == nil {
		t.Signals = map[string]int64{}
	}
	if t.Attacks == nil {
		t.Attacks = map[string]int64{}
	}
	for _, p := range []*[]string{&t.Tags, &t.Paths, &t.Hosts, &t.Insts} {
		if *p == nil {
			*p = []string{}
		}
	}
	return &t, nil
}

func jsonStr(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}

func union(a, b []string, max int) []string {
	seen := map[string]bool{}
	out := []string{}
	for _, s := range append(append([]string{}, a...), b...) {
		if s == "" || seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
		if len(out) >= max {
			break
		}
	}
	return out
}

// UpsertThreats merges a flush of the IDS into the history. It reports the
// addresses that were new.
func (s *Store) UpsertThreats(ds []ThreatDelta) (newIPs []string, err error) {
	if len(ds) == 0 {
		return nil, nil
	}
	err = s.Tx(context.Background(), func(tx *sql.Tx) error {
		get, err := tx.Prepare(`SELECT ` + threatCols + ` FROM threats WHERE ip=?`)
		if err != nil {
			return err
		}
		defer get.Close()
		day, err := tx.Prepare(`INSERT INTO threat_days(ip,day,scope,peak,bans) VALUES(?,?,?,?,?)
			ON CONFLICT(ip,day,scope) DO UPDATE SET peak=MAX(peak,excluded.peak),bans=bans+excluded.bans`)
		if err != nil {
			return err
		}
		defer day.Close()
		put, err := tx.Prepare(`INSERT INTO threats(` + threatCols + `) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
			ON CONFLICT(ip) DO UPDATE SET first_seen=excluded.first_seen,last_seen=excluded.last_seen,peak=excluded.peak,score=excluded.score,
			requests=excluded.requests,signals=excluded.signals,attacks=excluded.attacks,tags=excluded.tags,cc=excluded.cc,asn=excluded.asn,aso=excluded.aso,
			ua=excluded.ua,fp=excluded.fp,paths=excluded.paths,hosts=excluded.hosts,insts=excluded.insts,bans=excluded.bans`)
		if err != nil {
			return err
		}
		defer put.Close()
		for _, d := range ds {
			t, err := scanThreat(get.QueryRow(d.IP))
			if errors.Is(err, sql.ErrNoRows) {
				t = &Threat{IP: d.IP, FirstSeen: d.First, Signals: map[string]int64{}, Attacks: map[string]int64{}}
				if t.FirstSeen == 0 || t.FirstSeen > d.At {
					t.FirstSeen = d.At
				}
				newIPs = append(newIPs, d.IP)
			} else if err != nil {
				return err
			}
			if d.First > 0 && d.First < t.FirstSeen {
				t.FirstSeen = d.First
			}
			t.LastSeen = max(t.LastSeen, d.At)
			t.Score = d.Score
			t.Peak = max(t.Peak, d.Score, d.Peak)
			t.Requests += d.Requests
			for k, v := range d.Signals {
				t.Signals[k] += v
			}
			for k, v := range d.Attacks {
				if len(t.Attacks) < 64 || t.Attacks[k] > 0 {
					t.Attacks[k] += v
				}
			}
			t.Tags = union(t.Tags, d.Tags, 32)
			if d.Country != "" {
				t.Country = d.Country
			}
			if d.ASN != 0 {
				t.ASN, t.ASOrg = d.ASN, d.ASOrg
			}
			if d.UA != "" {
				t.UA = d.UA
			}
			t.Paths = union(t.Paths, d.Paths, 24)
			if d.FP != "" {
				t.FP = d.FP
			}
			t.Hosts = union(t.Hosts, d.Hosts, 32)
			t.Insts = union(t.Insts, d.Insts, 32)
			t.Bans += d.Bans
			if _, err := put.Exec(t.IP, t.FirstSeen, t.LastSeen, t.Peak, t.Score, t.Requests, jsonStr(t.Signals), jsonStr(t.Attacks), jsonStr(t.Tags), t.Country, t.ASN, t.ASOrg,
				t.UA, t.FP, jsonStr(t.Paths), jsonStr(t.Hosts), jsonStr(t.Insts), t.Bans, t.RDNS, t.Research, t.Checked, t.Manual, t.Note, t.Author, t.ManualAt, t.ResearchKind); err != nil {
				return err
			}
			if pk := max(d.Score, d.Peak); d.Enforce && (pk > 0 || d.Bans > 0) {
				if _, err := day.Exec(d.IP, d.At/86400, d.Scope, pk, d.Bans); err != nil {
					return err
				}
			}
		}
		return nil
	})
	return newIPs, err
}

// GetThreat returns one address (ErrNotFound if unknown).
func (s *Store) GetThreat(ip string) (*Threat, error) {
	t, err := scanThreat(s.DB.QueryRow(`SELECT `+threatCols+` FROM threats WHERE ip=?`, ip))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return t, err
}

// ThreatFilter selects addresses of the history.
type ThreatFilter struct {
	Since    int64   // last_seen >= (unix)
	NewSince int64   // first_seen >= (unix)
	MinPeak  float64 // peak >=
	Manual   string  // only this manual state
	Query    string  // substring of ip, rdns, aso, ua, country
	Sort     string  // last (default) | peak | first | requests
	Limit    int
	Offset   int
}

// Threats lists the history.
func (s *Store) Threats(f ThreatFilter) ([]*Threat, int, error) {
	where := []string{"1=1"}
	var args []any
	if f.Since > 0 {
		where = append(where, "last_seen>=?")
		args = append(args, f.Since)
	}
	if f.NewSince > 0 {
		where = append(where, "first_seen>=?")
		args = append(args, f.NewSince)
	}
	if f.MinPeak > 0 {
		where = append(where, "(peak>=? OR manual='block')")
		args = append(args, f.MinPeak)
	}
	if f.Manual != "" {
		where = append(where, "manual=?")
		args = append(args, f.Manual)
	}
	if q := strings.TrimSpace(f.Query); q != "" {
		q = "%" + strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(q) + "%"
		where = append(where, `(ip LIKE ? ESCAPE '\' OR rdns LIKE ? ESCAPE '\' OR aso LIKE ? ESCAPE '\' OR ua LIKE ? ESCAPE '\' OR cc LIKE ? ESCAPE '\' OR research LIKE ? ESCAPE '\' OR attacks LIKE ? ESCAPE '\')`)
		args = append(args, q, q, q, q, q, q, q)
	}
	w := strings.Join(where, " AND ")
	var total int
	if err := s.DB.QueryRow(`SELECT COUNT(*) FROM threats WHERE `+w, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	order := map[string]string{"peak": "peak DESC", "first": "first_seen DESC", "requests": "requests DESC"}[f.Sort]
	if order == "" {
		order = "last_seen DESC"
	}
	if f.Limit <= 0 {
		f.Limit = 100
	}
	rows, err := s.DB.Query(`SELECT `+threatCols+` FROM threats WHERE `+w+` ORDER BY `+order+` LIMIT ? OFFSET ?`, append(args, f.Limit, f.Offset)...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out := []*Threat{}
	for rows.Next() {
		t, err := scanThreat(rows)
		if err != nil {
			return nil, 0, err
		}
		out = append(out, t)
	}
	return out, total, rows.Err()
}

// SetThreatManual sets "always block" / "never block" ("" clears) for an
// address, creating the entry if needed.
func (s *Store) SetThreatManual(ip, manual, note, author string, at int64) error {
	_, err := s.Exec(`INSERT INTO threats(ip,first_seen,last_seen,manual,note,author,manual_at) VALUES(?,?,?,?,?,?,?)
		ON CONFLICT(ip) DO UPDATE SET manual=excluded.manual,note=excluded.note,author=excluded.author,manual_at=excluded.manual_at`,
		ip, at, at, manual, note, author, at)
	return err
}

// SetThreatManualMany marks several addresses in one transaction.
func (s *Store) SetThreatManualMany(ips []string, manual, note, author string, at int64) error {
	return s.Tx(context.Background(), func(tx *sql.Tx) error {
		for _, ip := range ips {
			if _, err := tx.Exec(`INSERT INTO threats(ip,first_seen,last_seen,manual,note,author,manual_at) VALUES(?,?,?,?,?,?,?)
		ON CONFLICT(ip) DO UPDATE SET manual=excluded.manual,note=excluded.note,author=excluded.author,manual_at=excluded.manual_at`,
				ip, at, at, manual, note, author, at); err != nil {
				return err
			}
		}
		return nil
	})
}

// ThreatBlockCountsByNote counts the addresses marked "always block" with
// each of these notes (a campaign writes its name as the note).
func (s *Store) ThreatBlockCountsByNote(notes []string) (map[string]int, error) {
	out := map[string]int{}
	if len(notes) == 0 {
		return out, nil
	}
	ph := strings.TrimSuffix(strings.Repeat("?,", len(notes)), ",")
	args := make([]any, len(notes))
	for i, n := range notes {
		args[i] = n
	}
	rows, err := s.DB.Query(`SELECT note, COUNT(*) FROM threats WHERE manual='block' AND note IN (`+ph+`) GROUP BY note`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var n string
		var c int
		if err := rows.Scan(&n, &c); err != nil {
			return nil, err
		}
		out[n] = c
	}
	return out, rows.Err()
}

// ClearThreatBlockByNote takes back "always block" for the addresses that
// carry this note; other markings (set by hand, "never block") stay.
func (s *Store) ClearThreatBlockByNote(note, author string, at int64) (int, error) {
	res, err := s.Exec(`UPDATE threats SET manual='',note='',author=?,manual_at=? WHERE manual='block' AND note=?`, author, at, note)
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	return int(n), nil
}

// ClearThreatManualMany removes the marking (always/never block) of several
// addresses.
func (s *Store) ClearThreatManualMany(ips []string, author string, at int64) (int, error) {
	n := 0
	err := s.Tx(context.Background(), func(tx *sql.Tx) error {
		for _, ip := range ips {
			res, err := tx.Exec(`UPDATE threats SET manual='',note='',author=?,manual_at=? WHERE ip=? AND manual<>''`, author, at, ip)
			if err != nil {
				return err
			}
			k, _ := res.RowsAffected()
			n += int(k)
		}
		return nil
	})
	return n, err
}

// SetThreatResearch stores the result of the scanner check.
func (s *Store) SetThreatResearch(ip, rdns, research, kind string, at int64) error {
	_, err := s.Exec(`UPDATE threats SET rdns=?,research=?,research_kind=?,checked=? WHERE ip=?`, rdns, research, kind, at, ip)
	return err
}

// ThreatsToCheck lists addresses whose scanner check is missing or older
// than before; a failed lookup is retried after retryFailed. Unchecked
// addresses come first (the firewall lists may hold them back).
func (s *Store) ThreatsToCheck(before, retryFailed int64, limit int) ([]string, error) {
	rows, err := s.DB.Query(`SELECT ip FROM threats WHERE checked<? OR (research_kind='failed' AND checked<?) ORDER BY checked=0 DESC, last_seen DESC LIMIT ?`, before, retryFailed, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var ip string
		if rows.Scan(&ip) == nil {
			out = append(out, ip)
		}
	}
	return out, rows.Err()
}

// PruneThreats drops addresses not seen since before (manual entries stay).
func (s *Store) PruneThreats(before int64) (int64, error) {
	res, err := s.Exec(`DELETE FROM threats WHERE last_seen<? AND manual=''`, before)
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	_, _ = s.Exec(`DELETE FROM ip_lookups WHERE fetched<?`, before)
	_, _ = s.Exec(`DELETE FROM threat_days WHERE day<?`, before/86400)
	_, _ = s.Exec(`DELETE FROM infra_addrs WHERE last_seen<?`, before)
	return n, nil
}

// CountThreats counts addresses seen since (and first seen since newSince).
func (s *Store) CountThreats(since, newSince int64) (int, error) {
	var n int
	err := s.DB.QueryRow(`SELECT COUNT(*) FROM threats WHERE last_seen>=? AND first_seen>=?`, since, newSince).Scan(&n)
	return n, err
}

// ---------------------------------------------------------------- lookups cache

// IPLookup returns cached lookup data for ip, if fetched after since.
func (s *Store) IPLookup(ip string, since int64) (json.RawMessage, int64, bool) {
	var data string
	var at int64
	if err := s.DB.QueryRow(`SELECT data,fetched FROM ip_lookups WHERE ip=? AND fetched>=?`, ip, since).Scan(&data, &at); err != nil {
		return nil, 0, false
	}
	return json.RawMessage(data), at, true
}

// PutIPLookup stores lookup data.
func (s *Store) PutIPLookup(ip string, data any, at int64) error {
	_, err := s.Exec(`INSERT INTO ip_lookups(ip,fetched,data) VALUES(?,?,?) ON CONFLICT(ip) DO UPDATE SET fetched=excluded.fetched,data=excluded.data`, ip, at, jsonStr(data))
	return err
}

// ---------------------------------------------------------------- first sightings

// SeenKey records a sighting of key (kind: country, asn, attack, ua,
// campaign …) and reports whether it was new.
func (s *Store) SeenKeys(kind string, keys map[string]int64, at int64) error {
	if len(keys) == 0 {
		return nil
	}
	return s.Tx(context.Background(), func(tx *sql.Tx) error {
		st, err := tx.Prepare(`INSERT INTO seen_keys(kind,key,first,last,count) VALUES(?,?,?,?,?)
			ON CONFLICT(kind,key) DO UPDATE SET last=MAX(last,excluded.last),count=count+excluded.count`)
		if err != nil {
			return err
		}
		defer st.Close()
		for k, n := range keys {
			if k == "" {
				continue
			}
			if _, err := st.Exec(kind, k, at, at, n); err != nil {
				return err
			}
		}
		return nil
	})
}

// SeenKey is a first sighting.
type SeenKey struct {
	Kind  string `json:"kind"`
	Key   string `json:"key"`
	First int64  `json:"first"`
	Last  int64  `json:"last"`
	Count int64  `json:"count"`
}

// NewKeys lists keys first seen since.
func (s *Store) NewKeys(since int64, limit int) ([]SeenKey, error) {
	rows, err := s.DB.Query(`SELECT kind,key,first,last,count FROM seen_keys WHERE first>=? ORDER BY count DESC LIMIT ?`, since, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []SeenKey{}
	for rows.Next() {
		var k SeenKey
		if err := rows.Scan(&k.Kind, &k.Key, &k.First, &k.Last, &k.Count); err != nil {
			return nil, err
		}
		out = append(out, k)
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Kind < out[j].Kind })
	return out, rows.Err()
}

// PruneSeenKeys drops keys not seen since before.
func (s *Store) PruneSeenKeys(before int64) {
	_, _ = s.Exec(`DELETE FROM seen_keys WHERE last<?`, before)
}

// ---------------------------------------------------------------- agent minutes

// MarkAgentMinute records that inst reported in minute (unix/60).
func (s *Store) MarkAgentMinute(inst string, minute int64) {
	_, _ = s.Exec(`INSERT OR IGNORE INTO agent_minutes(inst,minute) VALUES(?,?)`, inst, minute)
}

// AgentMinutes lists the minutes in [from,to] (unix/60) in which inst
// ("" = any instance) reported.
func (s *Store) AgentMinutes(inst string, from, to int64) (map[int64]bool, error) {
	q, args := `SELECT DISTINCT minute FROM agent_minutes WHERE minute>=? AND minute<=?`, []any{from, to}
	if inst != "" {
		q += ` AND inst=?`
		args = append(args, inst)
	}
	rows, err := s.DB.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[int64]bool{}
	for rows.Next() {
		var m int64
		if rows.Scan(&m) == nil {
			out[m] = true
		}
	}
	return out, rows.Err()
}

// FirstAgentMinute is the oldest minute recorded (0 = none).
func (s *Store) FirstAgentMinute() int64 {
	var m sql.NullInt64
	_ = s.DB.QueryRow(`SELECT MIN(minute) FROM agent_minutes`).Scan(&m)
	return m.Int64
}

// PruneAgentMinutes drops minutes before.
func (s *Store) PruneAgentMinutes(before int64) {
	_, _ = s.Exec(`DELETE FROM agent_minutes WHERE minute<?`, before)
}

// BlockedPerMinute sums blocked requests per minute since fromMinute (all
// instances or one).
func (s *Store) BlockedPerMinute(fromMinute int64, inst string) (map[int64]int64, error) {
	q, args := `SELECT minute,action,SUM(count) FROM rollups WHERE minute>=?`, []any{fromMinute}
	if inst != "" {
		q += ` AND inst=?`
		args = append(args, inst)
	}
	rows, err := s.DB.Query(q+` GROUP BY minute,action`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[int64]int64{}
	for rows.Next() {
		var m, n int64
		var action string
		if err := rows.Scan(&m, &action, &n); err != nil {
			return nil, err
		}
		if isBlocked(action) {
			out[m] += n
		}
	}
	return out, rows.Err()
}
