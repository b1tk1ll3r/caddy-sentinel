#!/usr/bin/env bash
# Baut Caddy (mit Sentinel-Modul), das Sentinel-Panel und den Geräte-Client
# (sentinel-device für Linux und Windows) nach ./dist
#
#   ./build.sh                 # exakt die in go.mod/go.sum festgelegten Versionen
#   UPGRADE=1 ./build.sh       # neueste Caddy- und Coraza-Version
#   CADDY_VERSION=v2.10.2 ./build.sh
#   GOARCH=arm64 ./build.sh    # z. B. für einen Raspberry Pi (Panel braucht CGO → nativ bauen empfohlen)
set -euo pipefail
cd "$(dirname "$0")"
ROOT=$PWD
OUT=${OUT:-$ROOT/dist}
CADDY_VERSION=${CADDY_VERSION:-}
[ "${UPGRADE:-0}" = 1 ] && CADDY_VERSION=${CADDY_VERSION:-latest}
VERSION=${VERSION:-$(git describe --tags --always --dirty 2>/dev/null || echo dev)}
MOD=github.com/b1tk1ll3r/caddy-sentinel
mkdir -p "$OUT"

command -v go >/dev/null || { echo "Go fehlt (mindestens die Version, die die gewählte Caddy-Version verlangt – aktuell Go 1.26)"; exit 1; }
echo "==> Go: $(go version)"

upgrade() {
  # reproduzierbar: ohne UPGRADE/CADDY_VERSION bleiben die gelockten Versionen
  if [ "${PINNED:-0}" = "1" ] || [ -z "${CADDY_VERSION}" ]; then return; fi
  go get "github.com/caddyserver/caddy/v2@${CADDY_VERSION}" \
         github.com/corazawaf/coraza/v3@latest \
         github.com/corazawaf/coraza-coreruleset/v4@latest
}

echo "==> Caddy mit Sentinel-Modul (Caddy ${CADDY_VERSION:-aus go.mod})"
(
  cd "$ROOT/sentinel"
  upgrade
  [ -n "${CADDY_VERSION}" ] && go mod tidy
  go mod verify
  go test ./...
)
(
  cd "$ROOT/caddy"
  upgrade
  [ -n "${CADDY_VERSION}" ] && go mod tidy
  go mod verify
  CGO_ENABLED=0 go build -trimpath -tags coraza.disabled_operators.inspectFile -ldflags "-s -w -X ${MOD}/sentinel.Version=${VERSION}" -o "$OUT/caddy" .
)
"$OUT/caddy" version
"$OUT/caddy" list-modules | grep -q '^http.handlers.sentinel$' && echo "    Sentinel-Modul enthalten"

echo "==> Sentinel-Panel"
(
  cd "$ROOT/panel"
  # dieselben Caddy-, Coraza- und CRS-Versionen wie im Caddy-Build (das Panel
  # nutzt den Caddyfile-Adapter und Coraza selbst)
  upgrade
  [ -n "${CADDY_VERSION}" ] && go mod tidy
  go mod verify
  CGO_ENABLED=1 go build -trimpath -tags coraza.disabled_operators.inspectFile -ldflags "-s -w -X ${MOD}/panel/internal/core.Version=${VERSION}" -o "$OUT/caddy-sentinel" .
)
"$OUT/caddy-sentinel" -version

echo "==> Geräte-Client (sentinel-device)"
(
  # reines Go ohne Caddy-Abhängigkeiten: kein upgrade; GOOS/GOARCH aus der
  # Umgebung gelten für die erste Datei, die .exe ist immer windows/amd64
  cd "$ROOT/client"
  GOOS= GOARCH= go test ./...
  CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X ${MOD}/client/internal/device.Version=${VERSION}" -o "$OUT/sentinel-device" .
  CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -trimpath -ldflags "-s -w -X ${MOD}/client/internal/device.Version=${VERSION}" -o "$OUT/sentinel-device.exe" .
)

echo
echo "Fertig: $OUT/caddy, $OUT/caddy-sentinel und $OUT/sentinel-device(.exe)"
echo "Installation: sudo ./deploy/install.sh   (Release-Archive: ./scripts/build-release.sh, siehe docs/INSTALL.md)"
