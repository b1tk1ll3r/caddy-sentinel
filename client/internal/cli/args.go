package cli

import (
	"strings"

	"github.com/b1tk1ll3r/caddy-sentinel/client/internal/device"
)

// credential is a --token or a --key argument.
type credential struct {
	Token, Key string
}

func (c credential) set() bool { return c.Token != "" || c.Key != "" }

// serverArg is one --url with the credential that applies to it.
type serverArg struct {
	URL string
	credential
}

// installArgs are the parsed arguments of "install".
type installArgs struct {
	Servers   []serverArg
	Name      string
	NameSet   bool
	CAFile    string
	AllowHTTP bool
	LogLevel  string
}

// parseInstallArgs parses "install" arguments. Flags take "--flag value" or
// "--flag=value" (one or two dashes). Pairing rule: a --url uses the
// --token/--key that follows it (before the next --url); without one it uses
// the most recently given credential, and a leading --url without any
// earlier credential uses the next one given.
func parseInstallArgs(args []string) (*installArgs, error) {
	out := &installArgs{}
	type group struct {
		url   string
		creds []credential
	}
	var groups []group
	var pre []credential // credentials before the first --url

	addCred := func(c credential) {
		if len(groups) == 0 {
			pre = append(pre, c)
		} else {
			groups[len(groups)-1].creds = append(groups[len(groups)-1].creds, c)
		}
	}
	for i := 0; i < len(args); i++ {
		a := args[i]
		if !strings.HasPrefix(a, "-") || a == "-" || a == "--" {
			return nil, usageErr("unerwartetes Argument %q", a)
		}
		name, val, hasVal := strings.Cut(strings.TrimLeft(a, "-"), "=")
		value := func() (string, error) {
			if hasVal {
				return val, nil
			}
			if i+1 >= len(args) {
				return "", usageErr("--%s erwartet einen Wert", name)
			}
			i++
			return args[i], nil
		}
		switch name {
		case "url", "token", "key", "name", "ca-file", "log-level":
			v, err := value()
			if err != nil {
				return nil, err
			}
			v = strings.TrimSpace(v)
			if v == "" && name != "name" {
				return nil, usageErr("--%s darf nicht leer sein", name)
			}
			switch name {
			case "url":
				groups = append(groups, group{url: v})
			case "token":
				if !device.ValidToken(v) {
					return nil, usageErr("--token hat nicht das Format %s… (43 Zeichen base64url)", device.TokenPrefix)
				}
				addCred(credential{Token: v})
			case "key":
				if err := device.ValidEnrollKey(v); err != nil {
					return nil, usageErr("--key: %v", err)
				}
				addCred(credential{Key: v})
			case "name":
				out.Name, out.NameSet = v, true
			case "ca-file":
				out.CAFile = v
			case "log-level":
				if _, err := device.ParseLevel(v); err != nil {
					return nil, usageErr("--log-level: %v", err)
				}
				out.LogLevel = strings.ToLower(v)
			}
		case "allow-http":
			if hasVal {
				switch strings.ToLower(val) {
				case "1", "true", "yes", "ja":
					out.AllowHTTP = true
				case "0", "false", "no", "nein":
					out.AllowHTTP = false
				default:
					return nil, usageErr("--allow-http=%s: true oder false erwartet", val)
				}
			} else {
				out.AllowHTTP = true
			}
		default:
			return nil, usageErr("unbekannte Option %q", a)
		}
	}

	if len(groups) == 0 {
		if len(pre) > 0 {
			return nil, usageErr("--token/--key ohne --url")
		}
		return out, nil // update mode: keep the existing configuration
	}
	if len(pre) > 1 {
		return nil, usageErr("mehrere --token/--key vor der ersten --url – Zuordnung unklar")
	}
	var last credential
	if len(pre) == 1 {
		last = pre[0]
	}
	seen := map[string]bool{}
	for _, g := range groups {
		if len(g.creds) > 1 {
			return nil, usageErr("für --url %s sind mehrere --token/--key angegeben", g.url)
		}
		u, err := device.NormalizeURL(g.url, out.AllowHTTP)
		if err != nil {
			return nil, usageErr("%v", err)
		}
		if seen[u] {
			return nil, usageErr("--url %s ist doppelt angegeben", u)
		}
		seen[u] = true
		s := serverArg{URL: u}
		if len(g.creds) == 1 {
			last = g.creds[0]
		}
		s.credential = last
		out.Servers = append(out.Servers, s)
	}
	// leading URLs without an earlier credential take the next one given
	for i := len(out.Servers) - 1; i >= 0; i-- {
		if !out.Servers[i].set() && i+1 < len(out.Servers) {
			out.Servers[i].credential = out.Servers[i+1].credential
		}
	}
	if !out.Servers[0].set() {
		return nil, usageErr("--token oder --key fehlt")
	}
	return out, nil
}
