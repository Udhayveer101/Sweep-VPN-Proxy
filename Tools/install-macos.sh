#!/bin/bash
# Put a locally built Sweep VPN in /Applications. Refuses the server build, whose
# kill switch can cut the Mac off the internet, and refuses to pull the app out
# from under a live connection.
#   Tools/install-macos.sh <Sweep VPN.app>     (CHECK_ONLY=1 stops before copying)
set -euo pipefail
APP="${1:?usage: install-macos.sh <Sweep VPN.app>}"
DEST="/Applications/Sweep VPN.app"

[ "$(plutil -extract SweepProxyOnly raw "$APP/Contents/Info.plist" 2>/dev/null || true)" = YES ] && [ ! -e "$APP/Contents/PlugIns" ] ||
  { echo "refusing: $APP is not the WARP-only build" >&2; exit 1; }
[ -x "$APP/Contents/Resources/warp/usque" ] && [ -x "$APP/Contents/Resources/warp/gamemode.sh" ] ||
  { echo "refusing: $APP has no WARP payload, so it could not connect" >&2; exit 1; }
"$APP/Contents/Resources/warp/usque" wgtun --help >/dev/null 2>&1 &&
  "$APP/Contents/Resources/warp/usque" nativetun --help 2>&1 | grep -q -- --hop-probe ||
  { echo "refusing: the bundled usque is out of date and gaming mode would not start" >&2; exit 1; }
codesign --verify --deep --strict "$APP"
xcrun stapler validate "$APP" >/dev/null 2>&1 ||
  { echo "refusing: $APP is not notarized, so macOS would not offer Touch ID" >&2; exit 1; }
[ -z "${CHECK_ONLY:-}" ] || { echo "ok to install: $APP"; exit 0; }
if pgrep -f "^$DEST/" >/dev/null; then
  echo "Sweep VPN is open. Disconnect and quit it first." >&2; exit 1
fi

# Copy first, so a failed copy leaves the installed app alone.
rm -rf "$DEST.new"
ditto "$APP" "$DEST.new"
codesign --verify --deep --strict "$DEST.new"
rm -rf "$DEST"
mv "$DEST.new" "$DEST"
echo "installed $DEST"
