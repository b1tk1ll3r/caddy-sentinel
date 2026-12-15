package core

// Device approval: a small service on end devices (sentinel-device, see
// client/) reports regularly to /.sentinel/device on Sentinel sites. The
// agent relays each report with the address it came from; for an active
// device the panel approves that address for a while and publishes the
// approved addresses with the state. Policies in a device mode admit only
// approved addresses (instead of, in addition to or as an alternative to the
// login). An address that is no longer reported expires by itself.
//
// Devices get in two ways: an administrator creates a device and hands its
// token to the installation (approved right away), or the client registers
// itself with the shared enrolment key and waits for approval in the panel.

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/b1tk1ll3r/caddy-sentinel/panel/internal/store"
	"github.com/b1tk1ll3r/caddy-sentinel/sentinel/protocol"
)

const (
	deviceTokenPrefix  = "sdv1_"
	deviceTokenBytes   = 32
	deviceMaxPending   = 200
	deviceFailsPerIP   = 20 // failed reports per address (IPv6: /64) in 15 minutes
	deviceEnrollsPerIP = 5  // registrations per address in 15 minutes
	devicePendingDays  = 7  // unapproved registrations are dropped after this
)

// DeviceConfig is the device approval configuration (setting "devices").
type DeviceConfig struct {
	Enabled bool `json:"enabled"`
	// Interval: seconds between two reports of a client (sent to it).
	Interval int `json:"interval"`
	// Valid: seconds an address stays approved after its last report.
	Valid int `json:"valid"`
	// IPv6Prefix: IPv6 addresses are approved as networks of this length.
	IPv6Prefix int `json:"ipv6_prefix"`
	// KeepAddrs: addresses per device and family (several uplinks).
	KeepAddrs int `json:"keep_addrs"`
	// Shared enrolment key (stored as SHA-256), groups for devices that
	// register with it.
	EnrollKeyHash    string   `json:"enroll_key_hash,omitempty"`
	EnrollKeyPrefix  string   `json:"enroll_key_prefix,omitempty"`
	EnrollKeyCreated int64    `json:"enroll_key_created,omitempty"`
	EnrollGroups     []string `json:"enroll_groups"`
}

func (c *DeviceConfig) normalize() {
	if c.Interval <= 0 {
		c.Interval = 60
	}
	if c.Valid <= 0 {
		c.Valid = 300
	}
	if c.IPv6Prefix <= 0 {
		c.IPv6Prefix = 64
	}
	if c.KeepAddrs <= 0 {
		c.KeepAddrs = 4
	}
	if c.EnrollGroups == nil {
		c.EnrollGroups = []string{}
	}
}

func (c *DeviceConfig) validate() error {
	switch {
	case c.Interval < 15 || c.Interval > 3600:
		return errors.New("Meldeintervall: 15 bis 3600 Sekunden")
	case c.Valid < 2*c.Interval:
		return errors.New("Gültigkeit muss mindestens doppelt so lang sein wie das Meldeintervall (eine verlorene Meldung darf das Gerät nicht aussperren)")
	case c.Valid > 86400:
		return errors.New("Gültigkeit: höchstens 86400 Sekunden (1 Tag)")
	case c.IPv6Prefix < 48 || c.IPv6Prefix > 128:
		return errors.New("IPv6-Präfix: 48 bis 128")
	case c.KeepAddrs < 1 || c.KeepAddrs > 16:
		return errors.New("Adressen pro Gerät: 1 bis 16")
	}
	return nil
}

func (e *Engine) deviceConfig() DeviceConfig {
	e.devMu.RLock()
	c := e.devCfg
	e.devMu.RUnlock()
	if c != nil {
		return *c
	}
	var cfg DeviceConfig
	_, _ = e.Store.GetSetting("devices", &cfg)
	cfg.normalize()
	e.devMu.Lock()
	e.devCfg = &cfg
	e.devMu.Unlock()
	return cfg
}

func (e *Engine) saveDeviceConfig(cfg DeviceConfig) error {
	cfg.normalize()
	cfg.EnrollGroups = cleanList(cfg.EnrollGroups)
	if err := cfg.validate(); err != nil {
		return err
	}
	if err := e.Store.SetSetting("devices", cfg); err != nil {
		return err
	}
	e.devMu.Lock()
	e.devCfg = &cfg
	e.devMu.Unlock()
	e.Rebuild("device settings")
	return nil
}

// newDeviceToken returns a token in the client's format.
func newDeviceToken() string {
	return deviceTokenPrefix + base64.RawURLEncoding.EncodeToString(randomBytes(deviceTokenBytes))
}

func validDeviceToken(t string) bool {
	rest, ok := strings.CutPrefix(t, deviceTokenPrefix)
	if !ok {
		return false
	}
	b, err := base64.RawURLEncoding.Strict().DecodeString(rest)
	return err == nil && len(b) == deviceTokenBytes
}

func randomBytes(n int) []byte {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return b
}

func hashHex(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}

// cleanDeviceText trims, drops control characters and limits the length of
// a value the client sent.
func cleanDeviceText(s string, n int) string {
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r < 0xa0) || r == 0x2028 || r == 0x2029 || (r >= 0x202a && r <= 0x202e) || (r >= 0x2066 && r <= 0x2069) {
			return -1
		}
		return r
	}, s)
	return truncateStr(strings.TrimSpace(s), n)
}

func cleanDeviceIPs(in []string) []string {
	out := []string{}
	for _, s := range in {
		if a, err := netip.ParseAddr(strings.TrimSpace(s)); err == nil {
			out = append(out, a.String())
		}
		if len(out) >= 16 {
			break
		}
	}
	return out
}

// kickDevices asks the device loop for a (debounced) state rebuild.
func (e *Engine) kickDevices() {
	select {
	case e.devKick <- struct{}{}:
	default:
	}
}

// DeviceReport handles a report the agent relays (POST /api/agent/device).
func (e *Engine) DeviceReport(rep protocol.DeviceReport) *protocol.DeviceReply {
	cfg := e.deviceConfig()
	if !cfg.Enabled {
		return &protocol.DeviceReply{Status: "off", Message: "Geräte-Freigabe ist im Panel ausgeschaltet"}
	}
	ip, err := netip.ParseAddr(rep.IP)
	if err != nil {
		return &protocol.DeviceReply{Status: "unknown", Message: "Absenderadresse unbekannt"}
	}
	ip = ip.Unmap()
	rep.Host = cleanDeviceText(rep.Host, 253)
	rep.UA = cleanDeviceText(rep.UA, 200)
	failKey := "dev:" + limitIP(ip.String())
	if !e.devFail.allowN(failKey, deviceFailsPerIP) {
		return &protocol.DeviceReply{Status: "limited", Retry: 900, Message: "zu viele fehlgeschlagene Meldungen von dieser Adresse"}
	}
	now := time.Now().Unix()
	if !validDeviceToken(rep.Token) {
		e.devFail.fail(failKey)
		return &protocol.DeviceReply{Status: "unknown", IP: ip.String(), Message: "Geräte-Token fehlt oder hat ein ungültiges Format"}
	}
	hash := hashHex(rep.Token)
	d, err := e.Store.DeviceByTokenHash(hash)
	switch {
	case errors.Is(err, store.ErrNotFound):
		var reply *protocol.DeviceReply
		d, reply = e.enrollDevice(cfg, rep, ip, hash, failKey, now)
		if reply != nil {
			return reply
		}
	case err != nil:
		e.log.Warn("device lookup", "err", err)
		return &protocol.DeviceReply{Status: "limited", Retry: 30, Message: "Panel vorübergehend nicht bereit"}
	}

	// metadata of the client (not on every report: one write per ~minute)
	hostname := cleanDeviceText(rep.Hostname, 255)
	osName := cleanDeviceText(rep.OS, 32)
	arch := cleanDeviceText(rep.Arch, 32)
	version := cleanDeviceText(rep.Version, 64)
	locals := cleanDeviceIPs(rep.LocalIPs)
	if now-d.LastSeen >= 30 || d.Hostname != hostname || d.Version != version || strings.Join(d.LocalIPs, ",") != strings.Join(locals, ",") {
		_ = e.Store.DeviceSeen(d.ID, hostname, osName, arch, version, locals, now)
	}

	base := protocol.DeviceReply{IP: ip.String(), Interval: cfg.Interval, Valid: cfg.Valid, Device: d.ID, Name: d.Name}
	switch d.Status {
	case store.DevicePending:
		base.Status, base.Message = "pending", "Gerät wartet auf Freigabe im Panel"
		base.Valid = 0
		return &base
	case store.DeviceDisabled:
		base.Status, base.Message = "disabled", "Gerät ist im Panel gesperrt"
		base.Valid = 0
		return &base
	case store.DeviceActive:
	default:
		return &protocol.DeviceReply{Status: "unknown", Message: "Gerätestatus unbekannt"}
	}

	net := protocol.DeviceNet(ip, cfg.IPv6Prefix)
	fam := 4
	if ip.Is6() {
		fam = 6
	}
	isNew, err := e.Store.TouchDeviceAddr(store.DeviceAddr{DeviceID: d.ID, IP: ip.String(), Net: net.String(), Family: fam, LastSeen: now,
		Host: rep.Host, Inst: rep.Inst}, now-int64(cfg.Valid), cfg.KeepAddrs)
	if err != nil {
		e.log.Warn("device address", "err", err)
		return &protocol.DeviceReply{Status: "limited", Retry: 30, Message: "Panel vorübergehend nicht bereit"}
	}
	// the agent may use this approval until it gets a state read after it
	base.Gen = e.devGen.Load()
	if isNew {
		base.Gen = e.devGen.Add(1)
		e.kickDevices()
		_ = e.Store.AddAccess(store.AccessEntry{User: "Gerät " + d.Name, Host: rep.Host, IP: ip.String(), UA: rep.UA, Result: "device",
			Detail: "Adresse freigegeben: " + net.String()})
		e.deviceManyAddrs(d, fam, now, cfg)
	}
	base.Status = "active"
	base.Message = "Adresse freigegeben"
	base.Net = net.String()
	base.Groups = d.Groups
	return &base
}

// enrollDevice registers an unknown token that came with the enrolment key
// as a pending device. It returns a reply when the report ends here.
func (e *Engine) enrollDevice(cfg DeviceConfig, rep protocol.DeviceReport, ip netip.Addr, hash, failKey string, now int64) (*store.Device, *protocol.DeviceReply) {
	unknown := &protocol.DeviceReply{Status: "unknown", IP: ip.String(), Message: "Gerät unbekannt – im Panel anlegen oder mit dem Registrierungsschlüssel anmelden"}
	if rep.EnrollKey == "" || cfg.EnrollKeyHash == "" {
		e.devFail.fail(failKey)
		return nil, unknown
	}
	if subtle.ConstantTimeCompare([]byte(hashHex(rep.EnrollKey)), []byte(cfg.EnrollKeyHash)) != 1 {
		e.devFail.fail(failKey)
		unknown.Message = "Registrierungsschlüssel ungültig"
		return nil, unknown
	}
	enrollKey := "devenroll:" + limitIP(ip.String())
	if !e.devFail.allowN(enrollKey, deviceEnrollsPerIP) {
		return nil, &protocol.DeviceReply{Status: "limited", Retry: 900, Message: "zu viele neue Geräte von dieser Adresse"}
	}
	if n, err := e.Store.CountDevices(store.DevicePending); err != nil || n >= deviceMaxPending {
		return nil, &protocol.DeviceReply{Status: "limited", Retry: 3600, Message: "zu viele Geräte warten auf Freigabe"}
	}
	name := cleanDeviceText(rep.Name, 80)
	host := cleanDeviceText(rep.Hostname, 255)
	if name == "" {
		name = truncateStr(host, 80)
	}
	if name == "" {
		name = "Gerät " + ip.String()
	}
	d := &store.Device{ID: "dev-" + RandomToken(6), Name: name, TokenHash: hash, TokenPrefix: rep.Token[:len(deviceTokenPrefix)+6],
		Status: store.DevicePending, Groups: cleanList(cfg.EnrollGroups), Enrolled: "key", Created: now, Hostname: host,
		OS: cleanDeviceText(rep.OS, 32), Arch: cleanDeviceText(rep.Arch, 32), Version: cleanDeviceText(rep.Version, 64),
		LocalIPs: cleanDeviceIPs(rep.LocalIPs), EnrollIP: ip.String(), Note: ""}
	if err := e.Store.CreateDevice(d); err != nil {
		// two reports of the same new client at once (IPv4 and IPv6)
		if d2, err2 := e.Store.DeviceByTokenHash(hash); err2 == nil {
			return d2, nil
		}
		e.log.Warn("device enrol", "err", err)
		return nil, &protocol.DeviceReply{Status: "limited", Retry: 60, Message: "Registrierung fehlgeschlagen"}
	}
	e.devFail.fail(enrollKey) // counts registrations per address
	detail, _ := json.Marshal(map[string]any{"device": d.ID, "hostname": d.Hostname, "os": d.OS, "version": d.Version, "site": rep.Host})
	e.AddEvent(store.Event{Type: "device", Severity: 2, IP: ip.String(), Host: rep.Host, Inst: rep.Inst,
		Title: fmt.Sprintf("Neues Gerät wartet auf Freigabe: %s", d.Name), Detail: detail}, true)
	return d, nil
}

// deviceManyAddrs reports a device that is active from more addresses at
// once than it usually needs – a copied token reports from elsewhere.
func (e *Engine) deviceManyAddrs(d *store.Device, fam int, now int64, cfg DeviceConfig) {
	addrs, err := e.Store.DeviceAddrsFor(d.ID, now-int64(cfg.Valid))
	if err != nil {
		return
	}
	var nets []string
	for _, a := range addrs {
		if a.Family == fam {
			nets = append(nets, a.Net)
		}
	}
	if len(nets) < 3 {
		return
	}
	if ok, _ := throttle.allow("devmany|"+d.ID, 6*time.Hour); !ok {
		return
	}
	e.AddEvent(store.Event{Type: "device", Severity: 2, Title: fmt.Sprintf("Gerät „%s“ meldet sich gleichzeitig von %d Adressen", d.Name, len(nets)),
		Detail: mustJSON(map[string]any{"device": d.ID, "nets": nets, "hint": "Mehrere Internetanschlüsse sind normal; sonst Token erneuern (es könnte kopiert worden sein)."})}, true)
}

// deviceState is the device part of the agent state.
func (e *Engine) deviceState() *protocol.DeviceState {
	ds, _ := e.deviceStateErr()
	return ds
}

func (e *Engine) deviceStateErr() (*protocol.DeviceState, error) {
	cfg := e.deviceConfig()
	if !cfg.Enabled {
		e.devInState.Store(false)
		return nil, nil
	}
	gen := e.devGen.Load() // before reading: approvals up to gen are in the list
	now := time.Now().Unix()
	ds := &protocol.DeviceState{Until: now + int64(cfg.Valid), IPv6Prefix: cfg.IPv6Prefix, Addrs: []protocol.DeviceAddr{}, Gen: gen}
	addrs, devs, err := e.Store.ActiveDeviceAddrs(now - int64(cfg.Valid))
	if err != nil {
		e.log.Warn("device state", "err", err)
		return ds, err
	}
	for _, a := range addrs {
		ip, err := netip.ParseAddr(a.IP)
		if err != nil {
			continue
		}
		d := devs[a.DeviceID]
		da := protocol.DeviceAddr{Net: protocol.DeviceNet(ip, cfg.IPv6Prefix).String(), Device: a.DeviceID, Until: a.LastSeen + int64(cfg.Valid)}
		if d != nil {
			da.Name, da.Groups = d.Name, d.Groups
		}
		ds.Addrs = append(ds.Addrs, da)
	}
	e.devInState.Store(len(ds.Addrs) > 0)
	return ds, nil
}

// deviceLoop rebuilds the state when an address is approved (debounced) and
// regularly while approvals exist, so their end times move on with the
// reports; it also drops old addresses and stale registrations.
func (e *Engine) deviceLoop(ctx context.Context) {
	tick := time.NewTicker(10 * time.Second)
	defer tick.Stop()
	last := time.Now()
	var pruned time.Time
	for {
		select {
		case <-ctx.Done():
			return
		case <-e.devKick:
			// collect the reports of the next moment into one rebuild
			select {
			case <-ctx.Done():
				return
			case <-time.After(time.Second):
			}
			select {
			case <-e.devKick:
			default:
			}
			e.Rebuild("device address")
			last = time.Now()
		case now := <-tick.C:
			cfg := e.deviceConfig()
			if cfg.Enabled && e.devInState.Load() && now.Sub(last) >= time.Duration(cfg.Valid/3)*time.Second {
				e.Rebuild("device refresh")
				last = now
			}
			if now.Sub(pruned) >= time.Hour {
				pruned = now
				if n, err := e.Store.PruneDevices(now.Add(-24*time.Hour).Unix(), now.Add(-devicePendingDays*24*time.Hour).Unix()); err != nil {
					e.log.Warn("prune devices", "err", err)
				} else if n > 0 {
					e.log.Info("dropped stale device registrations", "count", n)
				}
			}
		}
	}
}

// ---------------------------------------------------------------- API

func (s *Server) deviceRoutes(m *http.ServeMux) {
	m.HandleFunc("POST /api/agent/device", s.agentAuth(s.handleAgentDevice))
	m.HandleFunc("GET /api/devices", s.auth(s.handleDevices))
	m.HandleFunc("PUT /api/devices/settings", s.admin(s.handleDeviceSettings))
	m.HandleFunc("POST /api/devices/enroll-key", s.admin(s.handleDeviceEnrollKey))
	m.HandleFunc("DELETE /api/devices/enroll-key", s.admin(s.handleDeviceEnrollKeyDelete))
	m.HandleFunc("POST /api/devices", s.admin(s.handleDeviceCreate))
	m.HandleFunc("PUT /api/devices/{id}", s.admin(s.handleDeviceUpdate))
	m.HandleFunc("POST /api/devices/{id}/{action}", s.admin(s.handleDeviceAction))
	m.HandleFunc("DELETE /api/devices/{id}", s.admin(s.handleDeviceDelete))
}

func init() {
	for k, v := range map[string]string{
		"PUT /api/devices/settings":       "Geräte-Freigabe: Einstellungen gespeichert",
		"POST /api/devices/enroll-key":    "Geräte-Freigabe: Registrierungsschlüssel erzeugt",
		"DELETE /api/devices/enroll-key":  "Geräte-Freigabe: Registrierungsschlüssel gelöscht",
		"POST /api/devices":               "Gerät angelegt",
		"PUT /api/devices/{id}":           "Gerät geändert",
		"POST /api/devices/{id}/{action}": "Gerät",
		"DELETE /api/devices/{id}":        "Gerät entfernt",
	} {
		auditLabels[k] = v
	}
}

func (s *Server) handleAgentDevice(w http.ResponseWriter, r *http.Request) {
	var rep protocol.DeviceReport
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	if err := readJSON(r, &rep); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	rep.Inst = agentInst(r)
	writeJSON(w, 200, s.e.DeviceReport(rep))
}

type deviceAddrView struct {
	store.DeviceAddr
	Active bool `json:"active"`
	// Shared: other devices approved on the same network right now;
	// Clients: different browsers/programs seen from the address in the
	// last hour (IPv4) – both hint that more than this device gets in.
	Shared  int `json:"shared"`
	Clients int `json:"clients"`
}

type deviceView struct {
	store.Device
	Addrs []deviceAddrView `json:"addrs"`
}

func (s *Server) handleDevices(w http.ResponseWriter, r *http.Request) {
	cfg := s.e.deviceConfig()
	devs, err := s.e.Store.Devices()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	now := time.Now()
	from := now.Unix() - int64(cfg.Valid)
	perNet := map[string]map[string]bool{}
	for _, d := range devs {
		if d.Status != store.DeviceActive {
			continue
		}
		for _, a := range d.Addrs {
			if a.LastSeen >= from {
				if perNet[a.Net] == nil {
					perNet[a.Net] = map[string]bool{}
				}
				perNet[a.Net][d.ID] = true
			}
		}
	}
	uaCache := map[string]int{}
	out := make([]deviceView, 0, len(devs))
	counts := map[string]int{}
	for _, d := range devs {
		counts[d.Status]++
		v := deviceView{Device: d, Addrs: []deviceAddrView{}}
		for _, a := range d.Addrs {
			av := deviceAddrView{DeviceAddr: a, Active: d.Status == store.DeviceActive && a.LastSeen >= from}
			if av.Active {
				av.Shared = len(perNet[a.Net]) - 1
				if a.Family == 4 {
					n, ok := uaCache[a.IP]
					if !ok {
						n, _ = s.e.Store.DistinctUAs(a.IP, now.Add(-time.Hour).UnixMilli())
						uaCache[a.IP] = n
					}
					av.Clients = n
				}
			}
			v.Addrs = append(v.Addrs, av)
		}
		out = append(out, v)
	}
	// sites a client can report to: hosts of policies in a device mode
	var sites []string
	seen := map[string]bool{}
	var modes []map[string]string
	for _, p := range s.e.Policies() {
		if p.Devices.Mode == "" {
			continue
		}
		modes = append(modes, map[string]string{"id": p.ID, "name": p.Name, "mode": p.Devices.Mode})
		for _, h := range p.Hosts {
			if h != "" && !strings.HasPrefix(h, "*") && !seen[h] {
				seen[h] = true
				sites = append(sites, "https://"+h)
			}
		}
	}
	sort.Strings(sites)
	writeJSON(w, 200, map[string]any{
		"config": map[string]any{
			"enabled": cfg.Enabled, "interval": cfg.Interval, "valid": cfg.Valid, "ipv6_prefix": cfg.IPv6Prefix,
			"keep_addrs": cfg.KeepAddrs, "enroll_groups": cfg.EnrollGroups,
			"enroll_key": cfg.EnrollKeyHash != "", "enroll_key_prefix": cfg.EnrollKeyPrefix, "enroll_key_created": cfg.EnrollKeyCreated,
		},
		"devices": out, "counts": counts, "path": protocol.DevicePath, "sites": sites, "policies": modes,
	})
}

func (s *Server) handleDeviceSettings(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Enabled      bool     `json:"enabled"`
		Interval     int      `json:"interval"`
		Valid        int      `json:"valid"`
		IPv6Prefix   int      `json:"ipv6_prefix"`
		KeepAddrs    int      `json:"keep_addrs"`
		EnrollGroups []string `json:"enroll_groups"`
	}
	if err := readJSON(r, &req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	cfg := s.e.deviceConfig()
	cfg.Enabled, cfg.Interval, cfg.Valid, cfg.IPv6Prefix, cfg.KeepAddrs, cfg.EnrollGroups =
		req.Enabled, req.Interval, req.Valid, req.IPv6Prefix, req.KeepAddrs, req.EnrollGroups
	if err := s.e.saveDeviceConfig(cfg); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

func (s *Server) handleDeviceEnrollKey(w http.ResponseWriter, r *http.Request) {
	cfg := s.e.deviceConfig()
	key := "sdk_" + base64.RawURLEncoding.EncodeToString(randomBytes(24))
	cfg.EnrollKeyHash, cfg.EnrollKeyPrefix, cfg.EnrollKeyCreated = hashHex(key), key[:10], time.Now().Unix()
	if err := s.e.saveDeviceConfig(cfg); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "key": key})
}

func (s *Server) handleDeviceEnrollKeyDelete(w http.ResponseWriter, r *http.Request) {
	cfg := s.e.deviceConfig()
	cfg.EnrollKeyHash, cfg.EnrollKeyPrefix, cfg.EnrollKeyCreated = "", "", 0
	if err := s.e.saveDeviceConfig(cfg); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

type deviceReq struct {
	Name   string   `json:"name"`
	Groups []string `json:"groups"`
	Note   string   `json:"note"`
}

func (q *deviceReq) clean() error {
	q.Name = cleanDeviceText(q.Name, 80)
	q.Note = cleanDeviceText(q.Note, 500)
	q.Groups = cleanList(q.Groups)
	if q.Name == "" {
		return errors.New("Name des Geräts fehlt (z. B. „Laptop Müller“)")
	}
	if len(q.Groups) > 32 {
		return errors.New("höchstens 32 Gruppen")
	}
	for _, g := range q.Groups {
		if len(g) > 128 {
			return errors.New("Gruppenname zu lang")
		}
	}
	return nil
}

func (s *Server) handleDeviceCreate(w http.ResponseWriter, r *http.Request) {
	var req deviceReq
	if err := readJSON(r, &req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if err := req.clean(); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	tok := newDeviceToken()
	now := time.Now().Unix()
	u := userFrom(r).Username
	d := &store.Device{ID: "dev-" + RandomToken(6), Name: req.Name, TokenHash: hashHex(tok), TokenPrefix: tok[:len(deviceTokenPrefix)+6],
		Status: store.DeviceActive, Groups: req.Groups, Note: req.Note, Enrolled: "token", Created: now, CreatedBy: u, Approved: now, ApprovedBy: u}
	if err := s.e.Store.CreateDevice(d); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	w.Header().Set(auditOutcomeHeader, d.Name)
	writeJSON(w, 200, map[string]any{"ok": true, "id": d.ID, "token": tok})
}

func (s *Server) handleDeviceUpdate(w http.ResponseWriter, r *http.Request) {
	d, err := s.e.Store.Device(r.PathValue("id"))
	if err != nil {
		writeErr(w, 404, "Gerät nicht gefunden")
		return
	}
	var req deviceReq
	if err := readJSON(r, &req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if err := req.clean(); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	d.Name, d.Groups, d.Note = req.Name, req.Groups, req.Note
	if err := s.e.Store.UpdateDevice(d); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	w.Header().Set(auditOutcomeHeader, d.Name)
	s.e.Rebuild("device changed")
	writeJSON(w, 200, map[string]any{"ok": true})
}

func (s *Server) handleDeviceAction(w http.ResponseWriter, r *http.Request) {
	d, err := s.e.Store.Device(r.PathValue("id"))
	if err != nil {
		writeErr(w, 404, "Gerät nicht gefunden")
		return
	}
	u := userFrom(r).Username
	w.Header().Set(auditOutcomeHeader, d.Name)
	switch r.PathValue("action") {
	case "approve", "enable":
		d.Status = store.DeviceActive
		if d.Approved == 0 || r.PathValue("action") == "approve" {
			d.Approved, d.ApprovedBy = time.Now().Unix(), u
		}
	case "disable":
		d.Status = store.DeviceDisabled
	case "token":
		tok := newDeviceToken()
		if err := s.e.Store.SetDeviceToken(d.ID, hashHex(tok), tok[:len(deviceTokenPrefix)+6]); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		s.e.Rebuild("device token")
		writeJSON(w, 200, map[string]any{"ok": true, "token": tok})
		return
	default:
		writeErr(w, 400, "unbekannte Aktion (approve, enable, disable, token)")
		return
	}
	if err := s.e.Store.UpdateDevice(d); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	s.e.Rebuild("device " + r.PathValue("action"))
	writeJSON(w, 200, map[string]any{"ok": true})
}

func (s *Server) handleDeviceDelete(w http.ResponseWriter, r *http.Request) {
	d, err := s.e.Store.Device(r.PathValue("id"))
	if err != nil {
		writeErr(w, 404, "Gerät nicht gefunden")
		return
	}
	if err := s.e.Store.DeleteDevice(d.ID); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	w.Header().Set(auditOutcomeHeader, d.Name)
	s.e.Rebuild("device deleted")
	writeJSON(w, 200, map[string]any{"ok": true})
}

// deviceWarnings: policies in a device mode that cannot work as set up,
// and registrations waiting for approval.
func (e *Engine) deviceWarnings(inst string) []Warning {
	var out []Warning
	cfg := e.deviceConfig()
	oldAgents := map[string][]string{} // instance -> agents that do not know device modes
	for _, a := range e.agents.list() {
		if v := parseSemver(a.Version); a.Online && v != nil && (v[0] < 1 || v[0] == 1 && v[1] < 4) {
			oldAgents[a.Inst] = append(oldAgents[a.Inst], a.Version)
		}
	}
	for _, p := range e.Policies() {
		if p.Devices.Mode == "" || !p.On(inst) {
			continue
		}
		for ai, vs := range oldAgents {
			if p.On(ai) && (inst == "" || inst == ai) {
				out = append(out, Warning{Severity: 4, Kind: "devices", Inst: ai, Href: "#/instances",
					Title:  "Caddy-Instanz „" + e.InstanceName(ai) + "“ kennt die Geräte-Freigabe nicht – Policy „" + p.Name + "“ lässt dort ohne Geräteprüfung durch",
					Detail: "Agent-Version " + strings.Join(vs, ", ") + ": Caddy mit Sentinel-Modul ab v1.4.0 einspielen."})
			}
		}
		href := "#/policies/" + p.ID + "?tab=access"
		switch {
		case !cfg.Enabled && p.Devices.Mode != protocol.DeviceModeOr:
			out = append(out, Warning{Severity: 3, Kind: "devices", Title: "Policy „" + p.Name + "“ verlangt ein freigegebenes Gerät, die Geräte-Freigabe ist aber ausgeschaltet",
				Detail: "Niemand kommt hinein, bis die Geräte-Freigabe unter Zugriff → Geräte eingeschaltet ist.", Href: href})
		case !cfg.Enabled:
			out = append(out, Warning{Severity: 1, Kind: "devices", Title: "Policy „" + p.Name + "“: Geräte-Freigabe ausgeschaltet – nur die Anmeldung zählt", Href: href})
		case p.Devices.Mode == protocol.DeviceModeAnd && !p.Auth.Enabled:
			out = append(out, Warning{Severity: 1, Kind: "devices", Title: "Policy „" + p.Name + "“: „Gerät und Anmeldung“ ohne eingeschaltete Anmeldung wirkt wie „nur Gerät“", Href: href})
		case p.Devices.Mode == protocol.DeviceModeOr && !p.Auth.Enabled:
			out = append(out, Warning{Severity: 1, Kind: "devices", Title: "Policy „" + p.Name + "“: „Gerät oder Anmeldung“ ohne eingeschaltete Anmeldung wirkt wie „nur Gerät“", Href: href})
		}
	}
	if cfg.Enabled {
		if n, err := e.Store.CountDevices(store.DevicePending); err == nil && n > 0 {
			out = append(out, Warning{Severity: 2, Kind: "devices", Title: fmt.Sprintf("%d Gerät(e) warten auf Freigabe", n), Href: "#/access?tab=devices"})
		}
	}
	return out
}

// deviceApproved reports whether ip currently belongs to an approved device
// with one of the groups want (empty = any) – for the request trace.
func (e *Engine) deviceApproved(ip string, want []string) (string, bool) {
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return "", false
	}
	ds := e.traceDeviceState()
	if ds == nil {
		return "", false
	}
	key := protocol.DeviceNet(a, ds.IPv6Prefix).String()
	var names []string
	ok := false
	for _, d := range ds.Addrs {
		if d.Net == key && protocol.DeviceGroupMatch(want, d.Groups) {
			ok = true
			names = append(names, d.Name)
		}
	}
	return strings.Join(names, ", "), ok
}

// traceDeviceState: the impact preview traces thousands of requests – read
// the approvals once every few seconds, not per request.
var traceDev struct {
	sync.Mutex
	at time.Time
	ds *protocol.DeviceState
}

func (e *Engine) traceDeviceState() *protocol.DeviceState {
	traceDev.Lock()
	defer traceDev.Unlock()
	if time.Since(traceDev.at) > 3*time.Second {
		cfg := e.deviceConfig()
		traceDev.ds = nil
		if cfg.Enabled {
			now := time.Now().Unix()
			ds := &protocol.DeviceState{IPv6Prefix: cfg.IPv6Prefix}
			if addrs, devs, err := e.Store.ActiveDeviceAddrs(now - int64(cfg.Valid)); err == nil {
				for _, a := range addrs {
					ip, err := netip.ParseAddr(a.IP)
					if err != nil {
						continue
					}
					da := protocol.DeviceAddr{Net: protocol.DeviceNet(ip, cfg.IPv6Prefix).String(), Device: a.DeviceID}
					if d := devs[a.DeviceID]; d != nil {
						da.Name, da.Groups = d.Name, d.Groups
					}
					ds.Addrs = append(ds.Addrs, da)
				}
			}
			traceDev.ds = ds
		}
		traceDev.at = time.Now()
	}
	return traceDev.ds
}
