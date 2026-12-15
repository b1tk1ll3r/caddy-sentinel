// Package device implements the Caddy Sentinel device client: the report
// protocol (POST <site>/.sentinel/device), the per-server/per-family
// schedule, the configuration file and the status file written by the
// service. Platform specifics (service installation) live in package cli.
package device

import (
	"runtime"
	"strings"
)

// Version is set at build time:
//
//	-ldflags "-X github.com/b1tk1ll3r/caddy-sentinel/client/internal/device.Version=v1.4.0"
var Version = "dev"

// VersionNumber is Version without a leading "v" (as sent in reports).
func VersionNumber() string { return strings.TrimPrefix(Version, "v") }

// UserAgent is the User-Agent header of every report.
func UserAgent() string {
	return "sentinel-device/" + VersionNumber() + " (" + runtime.GOOS + "; " + runtime.GOARCH + ")"
}
