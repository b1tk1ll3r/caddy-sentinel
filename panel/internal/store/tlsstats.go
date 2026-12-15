package store

import (
	"database/sql"
	"strings"

	"github.com/b1tk1ll3r/caddy-sentinel/sentinel/protocol"
)

// TLS statistics: exact daily counts of the negotiated TLS version and key
// exchange per host and instance (from the agents' TLS counters).

func (s *Store) migrateTLSStats() error {
	_, err := s.DB.Exec(`CREATE TABLE IF NOT EXISTS tls_stats (
	day   INTEGER NOT NULL,
	inst  TEXT NOT NULL DEFAULT 'local',
	host  TEXT NOT NULL,
	tls   TEXT NOT NULL,
	count INTEGER NOT NULL DEFAULT 0,
	PRIMARY KEY (day, inst, host, tls)
) WITHOUT ROWID;`)
	return err
}

func addTLSStatsTx(tx *sql.Tx, day int64, ts []protocol.TLSCount) error {
	if len(ts) == 0 {
		return nil
	}
	st, err := tx.Prepare(`INSERT INTO tls_stats(day,inst,host,tls,count) VALUES(?,?,?,?,?)
		ON CONFLICT(day,inst,host,tls) DO UPDATE SET count=count+excluded.count`)
	if err != nil {
		return err
	}
	defer st.Close()
	for _, t := range ts {
		if t.Count <= 0 {
			continue
		}
		if _, err := st.Exec(day, instOr(t.Inst), truncStr(t.Host, 255), truncStr(t.TLS, 64), t.Count); err != nil {
			return err
		}
	}
	return nil
}

// AddTLSStats stores TLS counters outside an ingest batch (tests, imports).
func (s *Store) AddTLSStats(day int64, ts []protocol.TLSCount) error {
	tx, err := s.DB.Begin()
	if err != nil {
		return err
	}
	if err := addTLSStatsTx(tx, day, ts); err != nil {
		_ = tx.Rollback()
		return err
	}
	return tx.Commit()
}

// TLSStat is one row of the TLS statistics.
type TLSStat struct {
	Host  string `json:"host"`
	TLS   string `json:"tls"`
	Count int64  `json:"count"`
}

// TLSStats sums the TLS counters since a day (unix/86400), optionally for
// one instance.
func (s *Store) TLSStats(sinceDay int64, inst string) ([]TLSStat, error) {
	q := `SELECT host,tls,SUM(count) FROM tls_stats WHERE day>=?`
	args := []any{sinceDay}
	if inst != "" {
		q += ` AND inst=?`
		args = append(args, inst)
	}
	rows, err := s.DB.Query(q+` GROUP BY host,tls`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []TLSStat
	for rows.Next() {
		var t TLSStat
		if err := rows.Scan(&t.Host, &t.TLS, &t.Count); err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

// TLSClassicClient: a client (user agent) that connected without a
// post-quantum key exchange.
type TLSClassicClient struct {
	UA    string `json:"ua"`
	TLS   string `json:"tls"`
	Count int64  `json:"count"`
	IPs   int64  `json:"ips"`
}

// TLSClassicClients lists the user agents of stored requests to a host
// that used TLS without ML-KEM – the clients a "post-quantum only" setting
// would lock out (from the stored, possibly sampled requests).
func (s *Store) TLSClassicClients(host string, sinceMs int64, limit int) ([]TLSClassicClient, error) {
	rows, err := s.DB.Query(`SELECT COALESCE(ua,''),tls,COUNT(*),COUNT(DISTINCT ip) FROM requests
		WHERE host=? AND ts>=? AND tls IS NOT NULL AND tls<>'' AND UPPER(tls) NOT LIKE '%MLKEM%'
		GROUP BY ua,tls ORDER BY COUNT(*) DESC LIMIT ?`, host, sinceMs, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []TLSClassicClient{}
	for rows.Next() {
		var c TLSClassicClient
		if err := rows.Scan(&c.UA, &c.TLS, &c.Count, &c.IPs); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

func truncStr(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return strings.ToValidUTF8(s[:n], "")
}
