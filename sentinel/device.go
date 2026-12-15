package sentinel

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/b1tk1ll3r/caddy-sentinel/sentinel/protocol"
)

// Device approval (see protocol/device.go): the endpoint the device client
// reports to, and the lookup the policies use.

// devEntry is an approved network: the devices behind it. Every device
// keeps its own groups and its own end of validity – several devices
// behind one address (NAT) must not lend each other groups or time
// (audit H-12: an expired group stays expired).
type devEntry struct {
	members []devMember
}

type devMember struct {
	name   string
	groups []string
	until  int64 // 0: no end
}

func (e devEntry) name() string {
	var names []string
	for _, m := range e.members {
		if m.name != "" {
			names = append(names, m.name)
		}
	}
	switch len(names) {
	case 0:
		return ""
	case 1:
		return names[0]
	default:
		return fmt.Sprintf("%s (+%d)", names[0], len(names)-1)
	}
}

// match returns the devices of the network that are still valid and whose
// groups allow a policy requiring want.
func (e devEntry) match(want []string, now int64) (devEntry, bool) {
	var out devEntry
	for _, m := range e.members {
		if (m.until == 0 || now <= m.until) && protocol.DeviceGroupMatch(want, m.groups) {
			out.members = append(out.members, m)
		}
	}
	return out, len(out.members) > 0
}

// devOverlay: an address the panel approved a moment ago, used until a
// state arrives that was built after the approval (it carries the address
// – or not, when the device was disabled since).
type devOverlay struct {
	entry devEntry
	until int64
	gen   int64 // panel's device generation of the approval
	at    int64
}

// compileDevices builds the device lookup of a state. The panel sends
// every address as the network DeviceNet returns for it, so a lookup is a
// single map access.
func compileDevices(rs *runtimeState, ds *protocol.DeviceState) {
	rs.devices = map[netip.Prefix]*devEntry{}
	if ds == nil {
		return
	}
	rs.devUntil = ds.Until
	for _, a := range ds.Addrs {
		p, err := netip.ParsePrefix(a.Net)
		if err != nil {
			ad, err2 := netip.ParseAddr(a.Net)
			if err2 != nil {
				continue
			}
			p = netip.PrefixFrom(ad.Unmap(), ad.Unmap().BitLen())
		}
		if p.Addr().Is4In6() {
			p = netip.PrefixFrom(p.Addr().Unmap(), max(p.Bits()-96, 0))
		}
		// normalise to the lookup key (an entry of another length than the
		// state's IPv6 prefix is widened or narrowed the same way)
		p = protocol.DeviceNet(p.Addr(), ds.IPv6Prefix)
		e := rs.devices[p]
		if e == nil {
			e = &devEntry{}
			rs.devices[p] = e
		}
		e.members = append(e.members, devMember{name: a.Name, groups: a.Groups, until: a.Until})
	}
}

// deviceFor reports the approved device network a belongs to, if its
// devices may use a policy that requires the groups want.
func (c *core) deviceFor(st *runtimeState, a netip.Addr, want []string, now int64) (devEntry, bool) {
	ds := st.raw.Devices
	if ds == nil || !a.IsValid() {
		return devEntry{}, false
	}
	key := protocol.DeviceNet(a, ds.IPv6Prefix)
	// the list ends with its validity: an agent cut off from the panel
	// stops trusting old approvals (fail closed)
	if now <= st.devUntil {
		if e := st.devices[key]; e != nil {
			if m, ok := e.match(want, now); ok {
				return m, true
			}
		}
	}
	if v, ok := c.devOverlay.Load(key.String()); ok {
		o := v.(devOverlay)
		if o.until >= now && ds.Gen < o.gen {
			if m, ok := o.entry.match(want, now); ok {
				return m, true
			}
		}
	}
	return devEntry{}, false
}

// devLimiter bounds reports per client address on the agent (the panel
// limits failed attempts on top).
type devLimiter struct {
	mu     sync.Mutex
	window int64
	n      map[netip.Addr]int
}

const devReportsPerMinute = 30

func (l *devLimiter) allow(a netip.Addr, now int64) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if w := now / 60; w != l.window || l.n == nil {
		l.window, l.n = w, map[netip.Addr]int{}
	}
	if len(l.n) > 100000 {
		return false
	}
	l.n[a]++
	return l.n[a] <= devReportsPerMinute
}

// serveDevice answers POST /.sentinel/device: the report is relayed to the
// panel together with the address it came from – that address (not one the
// client claims) is what gets approved.
func (h *Handler) serveDevice(w http.ResponseWriter, r *http.Request, info *reqInfo, st *runtimeState, addr netip.Addr) error {
	c := h.core
	now := time.Now()
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	answer := func(code int, d protocol.DeviceReply) error {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		if d.Retry > 0 {
			w.Header().Set("Retry-After", strconv.Itoa(d.Retry))
		}
		b, _ := json.Marshal(struct {
			Status   string `json:"status"`
			IP       string `json:"ip,omitempty"`
			Interval int    `json:"interval,omitempty"`
			Valid    int    `json:"valid,omitempty"`
			Message  string `json:"message,omitempty"`
		}{d.Status, d.IP, d.Interval, d.Valid, d.Message})
		w.WriteHeader(code)
		n, _ := w.Write(b)
		info.rec.Status, info.rec.Bytes = code, int64(n)
		if code == http.StatusUnauthorized {
			info.rec.Action, info.rec.Why = protocol.ActionDevice, "Geräte-Meldung abgelehnt: "+d.Message
			info.secRel = true
		}
		info.rec.Dur = float64(time.Since(info.start).Microseconds()) / 1000
		c.report(info.rec, info.secRel)
		return nil
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		return answer(http.StatusMethodNotAllowed, protocol.DeviceReply{Status: "error", Message: "nur POST"})
	}
	if st.raw.Devices == nil {
		return answer(http.StatusForbidden, protocol.DeviceReply{Status: "off", Message: "Geräte-Freigabe ist nicht eingeschaltet"})
	}
	if !c.devLimit.allow(addr, now.Unix()) {
		return answer(http.StatusTooManyRequests, protocol.DeviceReply{Status: "limited", Message: "zu viele Meldungen", Retry: 60})
	}
	var rep protocol.DeviceReport
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<10))
	if err := dec.Decode(&rep); err != nil {
		return answer(http.StatusBadRequest, protocol.DeviceReply{Status: "error", Message: "ungültige Meldung"})
	}
	rep.IP, rep.Host, rep.UA, rep.Inst = addr.String(), info.rec.Host, truncate(r.UserAgent(), 200), ""
	res, err := c.deviceCall(r.Context(), rep)
	if err != nil {
		h.log.Debug("sentinel: device report failed")
		return answer(http.StatusServiceUnavailable, protocol.DeviceReply{Status: "error", Message: "Sentinel-Panel nicht erreichbar", Retry: 30})
	}
	if res.Status == "active" && res.Net != "" && res.Valid > 0 {
		c.devOverlay.Store(res.Net, devOverlay{entry: devEntry{members: []devMember{{name: res.Name, groups: res.Groups, until: now.Unix() + int64(res.Valid)}}}, until: now.Unix() + int64(res.Valid),
			gen: res.Gen, at: now.Unix()})
	}
	switch res.Status {
	case "active", "pending", "disabled":
		if res.Name != "" {
			info.rec.User = "Gerät " + truncate(res.Name, 80)
		}
		return answer(http.StatusOK, *res)
	case "unknown":
		return answer(http.StatusUnauthorized, *res)
	case "off":
		return answer(http.StatusForbidden, *res)
	case "limited":
		if res.Retry <= 0 {
			res.Retry = 60
		}
		return answer(http.StatusTooManyRequests, *res)
	}
	return answer(http.StatusBadGateway, protocol.DeviceReply{Status: "error", Message: "unerwartete Antwort des Panels"})
}

func (c *core) deviceCall(ctx context.Context, rep protocol.DeviceReport) (*protocol.DeviceReply, error) {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	body, _ := json.Marshal(rep)
	req, err := c.newReq(ctx, http.MethodPost, "/api/agent/device", bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, errors.New("panel: " + resp.Status)
	}
	var res protocol.DeviceReply
	if err := json.Unmarshal(raw, &res); err != nil {
		return nil, err
	}
	res.Message = strings.TrimSpace(res.Message)
	return &res, nil
}

// gcDevices drops expired immediate approvals.
func (c *core) gcDevices(now int64) {
	c.devOverlay.Range(func(k, v any) bool {
		if o := v.(devOverlay); o.until < now || now-o.at > 3600 {
			c.devOverlay.Delete(k)
		}
		return true
	})
}
