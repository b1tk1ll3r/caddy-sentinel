package device

import (
	"net"
	"net/netip"
	"slices"
)

// LocalIPs lists the addresses of all interfaces that are up, except
// loopback, sorted so that the most useful come first (global before
// private before link-local) – EncodeRequest drops from the end. The list
// is informational for the panel; the unlocked address is always the
// source address the server sees.
func LocalIPs() []string {
	ifs, err := net.Interfaces()
	if err != nil {
		return nil
	}
	var addrs []netip.Addr
	for _, ifi := range ifs {
		if ifi.Flags&net.FlagUp == 0 || ifi.Flags&net.FlagLoopback != 0 {
			continue
		}
		as, err := ifi.Addrs()
		if err != nil {
			continue
		}
		for _, a := range as {
			var ip net.IP
			switch v := a.(type) {
			case *net.IPNet:
				ip = v.IP
			case *net.IPAddr:
				ip = v.IP
			}
			addr, ok := netip.AddrFromSlice(ip)
			if !ok {
				continue
			}
			addr = addr.Unmap().WithZone("")
			if addr.IsLoopback() || addr.IsUnspecified() || addr.IsMulticast() {
				continue
			}
			addrs = append(addrs, addr)
		}
	}
	return sortAddrs(addrs)
}

func addrRank(a netip.Addr) int {
	switch {
	case a.IsLinkLocalUnicast():
		return 3
	case a.IsPrivate():
		return 2
	case a.Is4():
		return 0
	default:
		return 1
	}
}

func sortAddrs(addrs []netip.Addr) []string {
	slices.SortFunc(addrs, func(a, b netip.Addr) int {
		if ra, rb := addrRank(a), addrRank(b); ra != rb {
			return ra - rb
		}
		return a.Compare(b)
	})
	addrs = slices.Compact(addrs)
	out := make([]string, len(addrs))
	for i, a := range addrs {
		out[i] = a.String()
	}
	return out
}
