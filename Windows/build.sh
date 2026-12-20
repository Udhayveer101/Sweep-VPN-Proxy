#!/bin/bash
# Build Sweep VPN for Windows: the patched usque (same pinned commit and patches
# as the Mac build) embedded in one tray app.
#   Windows/build.sh [version]   ->  Windows/dist/SweepVPN-<version>-windows-x64.exe
set -euo pipefail
VERSION="${1:-dev}"
HERE="$(cd "$(dirname "$0")" && pwd)"
PATCHES="$HERE/../Tools/usque"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

git -C "$WORK" init -q
git -C "$WORK" remote add origin https://github.com/Diniboy1123/usque
git -C "$WORK" fetch -q --depth 1 origin "$(cat "$PATCHES/BASE_COMMIT")"
git -C "$WORK" checkout -q FETCH_HEAD
git -C "$WORK" -c user.name=ci -c user.email=ci@localhost am -q \
  "$PATCHES/masque-keepalive.patch" "$PATCHES/masque-handshake-timeout.patch" "$PATCHES/masque-closed-pipe.patch" \
  "$PATCHES/flow-standby-rotation.patch" "$PATCHES/darwin-tun-framing.patch" \
  "$PATCHES/standby-backoff.patch" "$PATCHES/standby-age-log.patch" \
    "$PATCHES/hop-probe.patch" \
    "$PATCHES/wgtun.patch" \
    "$PATCHES/wgtun-windows.patch"
# On a Windows machine (CI), run the patched tree's own tests where they can
# reach the real thing: the ICMP API behind the hop probe, wintun's types.
if [ -n "${SWEEP_TEST_USQUE:-}" ]; then
  (cd "$WORK" && go test -count=1 -run 'Hop|ICMP|Wg|RegisterWG|Junk|Reserved' -v ./api/ ./cmd/ 2>&1 | grep -E '^(=== RUN|--- |ok|FAIL|PASS|\s+hopprobe)' )
fi
(cd "$WORK" && CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -trimpath -ldflags "-s -w" -o "$HERE/usque.exe" .)

# usque's TUN (gaming mode) loads wintun.dll from beside its own exe.
curl -fsSLo "$WORK/wintun.zip" https://www.wintun.net/builds/wintun-0.14.1.zip
echo "07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51  $WORK/wintun.zip" | \
  (shasum -a 256 -c - 2>/dev/null || sha256sum -c -)
# The Windows CI image has 7-Zip but no longer always has unzip.
if command -v unzip >/dev/null; then
  unzip -p "$WORK/wintun.zip" wintun/bin/amd64/wintun.dll > "$HERE/wintun.dll"
else
  7z e -so "$WORK/wintun.zip" wintun/bin/amd64/wintun.dll > "$HERE/wintun.dll"
fi

mkdir -p "$HERE/dist"
OUT="$HERE/dist/SweepVPN-$VERSION-windows-x64.exe"
(cd "$HERE" && CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -trimpath \
  -ldflags "-s -w -H windowsgui -X main.version=$VERSION" -o "$OUT" .)
(cd "$HERE/dist" && shasum -a 256 "$(basename "$OUT")" > "$(basename "$OUT").sha256" 2>/dev/null \
  || sha256sum "$(basename "$OUT")" > "$(basename "$OUT").sha256")
echo "built $OUT"
