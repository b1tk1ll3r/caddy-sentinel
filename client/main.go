// Command sentinel-device is the device client of Caddy Sentinel: it runs
// as a Windows service or systemd service and reports the device to one or
// more Sentinel sites, which unlock the source addresses of these reports
// (policy "device unlock"). See README.md.
package main

import (
	"os"

	"github.com/b1tk1ll3r/caddy-sentinel/client/internal/cli"
)

func main() {
	os.Exit(cli.Main(os.Args[1:], os.Stdout, os.Stderr))
}
