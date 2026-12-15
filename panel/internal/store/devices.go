package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
)

// Device approval: registered end devices and the addresses they report
// from (see core/devices.go).

func (s *Store) migrateDevices() error {
	_, err := s.DB.Exec(`CREATE TABLE IF NOT EXISTS devices (
	id           TEXT PRIMARY KEY,
	name         TEXT NOT NULL,
	token_hash   TEXT NOT NULL UNIQUE,
	token_prefix TEXT NOT NULL DEFAULT '',
	status       TEXT NOT NULL DEFAULT 'active',
	groups       TEXT NOT NULL DEFAULT '[]',
	note         TEXT NOT NULL DEFAULT '',
	enrolled     TEXT NOT NULL DEFAULT 'token',
	created      INTEGER NOT NULL,
	created_by   TEXT NOT NULL DEFAULT '',
	approved     INTEGER NOT NULL DEFAULT 0,
	approved_by  TEXT NOT NULL DEFAULT '',
	hostname     TEXT NOT NULL DEFAULT '',
	os           TEXT NOT NULL DEFAULT '',
	arch         TEXT NOT NULL DEFAULT '',
	version      TEXT NOT NULL DEFAULT '',
	local_ips    TEXT NOT NULL DEFAULT '[]',
	last_seen    INTEGER NOT NULL DEFAULT 0,
	enroll_ip    TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS device_addrs (
	device_id  TEXT NOT NULL,
	ip         TEXT NOT NULL,
	net        TEXT NOT NULL,
	family     INTEGER NOT NULL,
	first_seen INTEGER NOT NULL,
	last_seen  INTEGER NOT NULL,
	host       TEXT NOT NULL DEFAULT '',
	inst       TEXT NOT NULL DEFAULT '',
	PRIMARY KEY(device_id, net)
);
CREATE INDEX IF NOT EXISTS device_addrs_seen ON device_addrs(last_seen)`)
	return err
}

// Device statuses.
const (
	DeviceActive   = "active"
	DevicePending  = "pending"
	DeviceDisabled = "disabled"
)

// Device is a registered end device.
type Device struct {
	ID          string       `json:"id"`
	Name        string       `json:"name"`
	TokenHash   string       `json:"-"`
	TokenPrefix string       `json:"token_prefix"`
	Status      string       `json:"status"`
	Groups      []string     `json:"groups"`
	Note        string       `json:"note"`
	Enrolled    string       `json:"enrolled"` // token | key
	Created     int64        `json:"created"`
	CreatedBy   string       `json:"created_by"`
	Approved    int64        `json:"approved"`
	ApprovedBy  string       `json:"approved_by"`
	Hostname    string       `json:"hostname"`
	OS          string       `json:"os"`
	Arch        string       `json:"arch"`
	Version     string       `json:"version"`
	LocalIPs    []string     `json:"local_ips"`
	LastSeen    int64        `json:"last_seen"`
	EnrollIP    string       `json:"enroll_ip"`
	Addrs       []DeviceAddr `json:"addrs"`
}

// DeviceAddr is an address a device reported from.
type DeviceAddr struct {
	DeviceID  string `json:"-"`
	IP        string `json:"ip"`
	Net       string `json:"net"`
	Family    int    `json:"family"` // 4 or 6
	FirstSeen int64  `json:"first_seen"`
	LastSeen  int64  `json:"last_seen"`
	Host      string `json:"host"`
	Inst      string `json:"inst"`
}

const deviceCols = `id,name,token_hash,token_prefix,status,groups,note,enrolled,created,created_by,approved,approved_by,hostname,os,arch,version,local_ips,last_seen,enroll_ip`

func scanDevice(row interface{ Scan(...any) error }) (*Device, error) {
	var d Device
	var groups, ips string
	err := row.Scan(&d.ID, &d.Name, &d.TokenHash, &d.TokenPrefix, &d.Status, &groups, &d.Note, &d.Enrolled, &d.Created, &d.CreatedBy,
		&d.Approved, &d.ApprovedBy, &d.Hostname, &d.OS, &d.Arch, &d.Version, &ips, &d.LastSeen, &d.EnrollIP)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	_ = json.Unmarshal([]byte(groups), &d.Groups)
	_ = json.Unmarshal([]byte(ips), &d.LocalIPs)
	if d.Groups == nil {
		d.Groups = []string{}
	}
	if d.LocalIPs == nil {
		d.LocalIPs = []string{}
	}
	return &d, nil
}

func jsonList(v []string) string {
	if v == nil {
		v = []string{}
	}
	b, _ := json.Marshal(v)
	return string(b)
}

// CreateDevice stores a new device.
func (s *Store) CreateDevice(d *Device) error {
	_, err := s.Exec(`INSERT INTO devices(`+deviceCols+`) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		d.ID, d.Name, d.TokenHash, d.TokenPrefix, d.Status, jsonList(d.Groups), d.Note, d.Enrolled, d.Created, d.CreatedBy,
		d.Approved, d.ApprovedBy, d.Hostname, d.OS, d.Arch, d.Version, jsonList(d.LocalIPs), d.LastSeen, d.EnrollIP)
	return err
}

// Device returns a device by ID.
func (s *Store) Device(id string) (*Device, error) {
	return scanDevice(s.DB.QueryRow(`SELECT `+deviceCols+` FROM devices WHERE id=?`, id))
}

// DeviceByTokenHash returns the device a token belongs to.
func (s *Store) DeviceByTokenHash(hash string) (*Device, error) {
	return scanDevice(s.DB.QueryRow(`SELECT `+deviceCols+` FROM devices WHERE token_hash=?`, hash))
}

// Devices lists all devices with their addresses.
func (s *Store) Devices() ([]Device, error) {
	rows, err := s.DB.Query(`SELECT ` + deviceCols + ` FROM devices ORDER BY status='pending' DESC, lower(name)`)
	if err != nil {
		return nil, err
	}
	var out []Device
	idx := map[string]int{}
	for rows.Next() {
		d, err := scanDevice(rows)
		if err != nil {
			rows.Close()
			return nil, err
		}
		d.Addrs = []DeviceAddr{}
		idx[d.ID] = len(out)
		out = append(out, *d)
	}
	rows.Close()
	addrs, err := s.DeviceAddrs(0)
	if err != nil {
		return nil, err
	}
	for _, a := range addrs {
		if i, ok := idx[a.DeviceID]; ok {
			out[i].Addrs = append(out[i].Addrs, a)
		}
	}
	return out, nil
}

// DeviceAddrs lists addresses seen since the given time (0 = all), newest first.
func (s *Store) DeviceAddrs(since int64) ([]DeviceAddr, error) {
	rows, err := s.DB.Query(`SELECT device_id,ip,net,family,first_seen,last_seen,host,inst FROM device_addrs WHERE last_seen>=? ORDER BY last_seen DESC`, since)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []DeviceAddr
	for rows.Next() {
		var a DeviceAddr
		if err := rows.Scan(&a.DeviceID, &a.IP, &a.Net, &a.Family, &a.FirstSeen, &a.LastSeen, &a.Host, &a.Inst); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// CountDevices counts devices with a status.
func (s *Store) CountDevices(status string) (int, error) {
	var n int
	err := s.DB.QueryRow(`SELECT COUNT(*) FROM devices WHERE status=?`, status).Scan(&n)
	return n, err
}

// UpdateDevice stores the editable fields of a device.
func (s *Store) UpdateDevice(d *Device) error {
	res, err := s.Exec(`UPDATE devices SET name=?,status=?,groups=?,note=?,approved=?,approved_by=? WHERE id=?`,
		d.Name, d.Status, jsonList(d.Groups), d.Note, d.Approved, d.ApprovedBy, d.ID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	if d.Status != DeviceActive {
		_, err = s.Exec(`DELETE FROM device_addrs WHERE device_id=?`, d.ID)
	}
	return err
}

// SetDeviceToken replaces the token of a device (old token stops working).
func (s *Store) SetDeviceToken(id, hash, prefix string) error {
	res, err := s.Exec(`UPDATE devices SET token_hash=?,token_prefix=? WHERE id=?`, hash, prefix, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	_, err = s.Exec(`DELETE FROM device_addrs WHERE device_id=?`, id)
	return err
}

// DeviceSeen stores the client's metadata of a report.
func (s *Store) DeviceSeen(id, hostname, os, arch, version string, localIPs []string, at int64) error {
	_, err := s.Exec(`UPDATE devices SET hostname=?,os=?,arch=?,version=?,local_ips=?,last_seen=? WHERE id=?`,
		hostname, os, arch, version, jsonList(localIPs), at, id)
	return err
}

// TouchDeviceAddr records a report from an address. It reports whether
// the network was not approved for this device before (or had expired:
// validFrom = oldest last_seen that still counts). A device keeps at most
// keep addresses per family; the least recently seen are dropped.
func (s *Store) TouchDeviceAddr(a DeviceAddr, validFrom int64, keep int) (isNew bool, err error) {
	err = s.Tx(context.Background(), func(tx *sql.Tx) error {
		var last int64
		e := tx.QueryRow(`SELECT last_seen FROM device_addrs WHERE device_id=? AND net=?`, a.DeviceID, a.Net).Scan(&last)
		switch {
		case errors.Is(e, sql.ErrNoRows):
			isNew = true
		case e != nil:
			return e
		default:
			isNew = last < validFrom
		}
		first := a.LastSeen
		if !isNew {
			first = 0 // keep the stored first_seen
		}
		if _, e := tx.Exec(`INSERT INTO device_addrs(device_id,ip,net,family,first_seen,last_seen,host,inst) VALUES(?,?,?,?,?,?,?,?)
			ON CONFLICT(device_id,net) DO UPDATE SET ip=excluded.ip,last_seen=excluded.last_seen,host=excluded.host,inst=excluded.inst,
			first_seen=CASE WHEN ?=0 THEN device_addrs.first_seen ELSE excluded.first_seen END`,
			a.DeviceID, a.IP, a.Net, a.Family, a.LastSeen, a.LastSeen, a.Host, a.Inst, first); e != nil {
			return e
		}
		_, e = tx.Exec(`DELETE FROM device_addrs WHERE device_id=? AND family=? AND net NOT IN
			(SELECT net FROM device_addrs WHERE device_id=? AND family=? ORDER BY last_seen DESC LIMIT ?)`,
			a.DeviceID, a.Family, a.DeviceID, a.Family, keep)
		return e
	})
	return isNew, err
}

// DeleteDevice removes a device and its addresses.
func (s *Store) DeleteDevice(id string) error {
	res, err := s.Exec(`DELETE FROM devices WHERE id=?`, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	_, err = s.Exec(`DELETE FROM device_addrs WHERE device_id=?`, id)
	return err
}

// PruneDevices drops addresses not seen since addrBefore and pending
// registrations older than pendingBefore.
func (s *Store) PruneDevices(addrBefore, pendingBefore int64) (int64, error) {
	if _, err := s.Exec(`DELETE FROM device_addrs WHERE last_seen<?`, addrBefore); err != nil {
		return 0, err
	}
	res, err := s.Exec(`DELETE FROM devices WHERE status='pending' AND created<?`, pendingBefore)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// ActiveDeviceAddrs returns the addresses of active devices seen since
// validFrom, joined with name and groups of their device.
func (s *Store) ActiveDeviceAddrs(validFrom int64) ([]DeviceAddr, map[string]*Device, error) {
	rows, err := s.DB.Query(`SELECT a.device_id,a.ip,a.net,a.family,a.first_seen,a.last_seen,a.host,a.inst,d.name,d.groups
		FROM device_addrs a JOIN devices d ON d.id=a.device_id WHERE d.status='active' AND a.last_seen>=? ORDER BY a.net`, validFrom)
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()
	var out []DeviceAddr
	devs := map[string]*Device{}
	for rows.Next() {
		var a DeviceAddr
		var name, groups string
		if err := rows.Scan(&a.DeviceID, &a.IP, &a.Net, &a.Family, &a.FirstSeen, &a.LastSeen, &a.Host, &a.Inst, &name, &groups); err != nil {
			return nil, nil, err
		}
		if devs[a.DeviceID] == nil {
			d := &Device{ID: a.DeviceID, Name: name}
			_ = json.Unmarshal([]byte(groups), &d.Groups)
			devs[a.DeviceID] = d
		}
		out = append(out, a)
	}
	return out, devs, rows.Err()
}

// DistinctUAs counts the different user agents that sent requests from ip
// since sinceMs (unix ms) – a hint that several devices share the address.
func (s *Store) DistinctUAs(ip string, sinceMs int64) (int, error) {
	var n int
	err := s.DB.QueryRow(`SELECT COUNT(DISTINCT ua) FROM (SELECT ua FROM requests WHERE ip=? AND ts>=? LIMIT 5000)`, ip, sinceMs).Scan(&n)
	return n, err
}

// DeviceAddrsFor lists the addresses of one device seen since the given time.
func (s *Store) DeviceAddrsFor(id string, since int64) ([]DeviceAddr, error) {
	rows, err := s.DB.Query(`SELECT device_id,ip,net,family,first_seen,last_seen,host,inst FROM device_addrs WHERE device_id=? AND last_seen>=? ORDER BY last_seen DESC`, id, since)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []DeviceAddr
	for rows.Next() {
		var a DeviceAddr
		if err := rows.Scan(&a.DeviceID, &a.IP, &a.Net, &a.Family, &a.FirstSeen, &a.LastSeen, &a.Host, &a.Inst); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}
