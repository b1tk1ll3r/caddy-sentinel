package protocol

import (
	"net/netip"
	"strings"
)

// Device approval: a small service on end devices (sentinel-device) reports
// regularly to POST /.sentinel/device on any Sentinel site. The address the
// report arrives from is approved for a while; policies in a device mode only
// let approved addresses in (instead of, in addition to or as an alternative
// to the login).

// DevicePath is the endpoint the device client reports to.
const DevicePath = "/.sentinel/device"

// Device policy modes.
const (
	DeviceModeOff  = ""     // no device check
	DeviceModeOnly = "only" // an approved device replaces the login
	DeviceModeAnd  = "and"  // approved device and login
	DeviceModeOr   = "or"   // approved device or login
)

// DevicePolicy is the device approval setting of a policy.
type DevicePolicy struct {
	Mode string `json:"mode,omitempty"`
	// Groups limits the policy to devices of these groups (empty = all).
	Groups []string `json:"groups,omitempty"`
}

// ValidDeviceMode reports a known mode.
func ValidDeviceMode(m string) bool {
	switch m {
	case DeviceModeOff, DeviceModeOnly, DeviceModeAnd, DeviceModeOr:
		return true
	}
	return false
}

// DeviceState is the part of the state the agents need.
type DeviceState struct {
	// Until: the list is valid until then (unix seconds). The panel
	// refreshes the state well before; an agent that has not heard from
	// the panel since treats the list as empty (fail closed).
	Until int64 `json:"until"`
	// IPv6Prefix: IPv6 addresses are approved as networks of this length
	// (64: temporary/privacy addresses of the same device keep matching).
	IPv6Prefix int          `json:"ipv6_prefix,omitempty"`
	Addrs      []DeviceAddr `json:"addrs,omitempty"`
	// Gen: the panel's device generation the list was read at. An agent
	// uses an approval it relayed itself (reply Gen) only while its state
	// is older than that approval.
	Gen int64 `json:"gen,omitempty"`
}

// DeviceAddr is one approved address (IP or network) of a device.
type DeviceAddr struct {
	Net    string   `json:"net"`
	Device string   `json:"device"`
	Name   string   `json:"name,omitempty"`
	Groups []string `json:"groups,omitempty"`
	// Until: the approval of this address ends then (unix seconds; last
	// report + validity).
	Until int64 `json:"until,omitempty"`
}

// DeviceNet returns the network an observed address is approved as: the
// address itself for IPv4, its /prefix network for IPv6.
func DeviceNet(a netip.Addr, v6prefix int) netip.Prefix {
	a = a.Unmap()
	if a.Is4() {
		return netip.PrefixFrom(a, 32)
	}
	if v6prefix <= 0 || v6prefix > 128 {
		v6prefix = 64
	}
	p, _ := a.Prefix(v6prefix)
	return p
}

// DeviceGroupMatch reports whether a device with groups may use a policy
// that requires want (empty = every device).
func DeviceGroupMatch(want, groups []string) bool {
	if len(want) == 0 {
		return true
	}
	for _, w := range want {
		for _, g := range groups {
			if strings.EqualFold(strings.TrimSpace(w), g) {
				return true
			}
		}
	}
	return false
}

// DeviceReport is a report of the device client as the agent relays it to
// the panel (POST /api/agent/device).
type DeviceReport struct {
	V         int      `json:"v"`
	Token     string   `json:"token"`
	EnrollKey string   `json:"enroll_key,omitempty"`
	Name      string   `json:"name,omitempty"`
	Hostname  string   `json:"hostname,omitempty"`
	OS        string   `json:"os,omitempty"`
	Arch      string   `json:"arch,omitempty"`
	Version   string   `json:"version,omitempty"`
	LocalIPs  []string `json:"local_ips,omitempty"`
	// set by the agent:
	IP   string `json:"ip,omitempty"`   // address the report came from
	Host string `json:"host,omitempty"` // site it was sent to
	UA   string `json:"ua,omitempty"`
	Inst string `json:"inst,omitempty"`
}

// DeviceReply answers a report. Status: active, pending, disabled,
// unknown (token unknown / key wrong), off (feature off), limited (too many
// attempts; Retry seconds).
type DeviceReply struct {
	Status   string   `json:"status"`
	IP       string   `json:"ip,omitempty"`
	Interval int      `json:"interval,omitempty"`
	Valid    int      `json:"valid,omitempty"`
	Message  string   `json:"message,omitempty"`
	Retry    int      `json:"retry,omitempty"`
	Device   string   `json:"device,omitempty"`
	Name     string   `json:"name,omitempty"`
	Groups   []string `json:"groups,omitempty"`
	// Net: the approved network (for the agent's immediate local use)
	Net string `json:"net,omitempty"`
	Gen int64  `json:"gen,omitempty"`
}
