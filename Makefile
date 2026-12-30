export PATH := /opt/homebrew/opt/rustup/bin:$(PATH)
RUSTUP :=
# Stamp native libs for the app floor, not the host OS, so they load on Sequoia.
export MACOSX_DEPLOYMENT_TARGET := 14.0
LOCAL  := Config/Local.xcconfig
# Signing identity and team come from your own Config/Local.xcconfig, not from
# the repo. Override on the command line if you keep them somewhere else.
TEAM   ?= $(shell sed -n 's/^[[:space:]]*DEVELOPMENT_TEAM[[:space:]]*=[[:space:]]*//p' $(LOCAL) 2>/dev/null)
CRATE  := DataPlane/sweepwg
TARGETS := aarch64-apple-ios aarch64-apple-ios-sim x86_64-apple-ios aarch64-apple-darwin x86_64-apple-darwin

.PHONY: deps-mac config dataplane warp-ios test test-go soak project ios ios-ipa macos install-macos bundle-warp notarize-macos release

# First thing to run after cloning. Creates the gitignored file that holds your
# team, your pinned key and your own Worker.
config:
	@if [ -f $(LOCAL) ]; then echo "$(LOCAL) already exists, leaving it alone"; \
	else cp $(LOCAL).example $(LOCAL); echo "created $(LOCAL) - fill it in"; fi

deps-mac:
	Tools/build-deps-mac.sh

dataplane:
	cd $(CRATE) && $(RUSTUP) $(foreach t,$(TARGETS),cargo build --release --target $(t) &&) true
	cd $(CRATE) && mkdir -p fat/sim fat/mac && \
	  lipo -create target/aarch64-apple-ios-sim/release/libsweepwg.a target/x86_64-apple-ios/release/libsweepwg.a -output fat/sim/libsweepwg.a && \
	  lipo -create target/aarch64-apple-darwin/release/libsweepwg.a target/x86_64-apple-darwin/release/libsweepwg.a -output fat/mac/libsweepwg.a
	rm -rf DataPlane/SweepWireGuard.xcframework
	xcodebuild -create-xcframework \
	  -library $(CRATE)/target/aarch64-apple-ios/release/libsweepwg.a -headers $(CRATE)/include \
	  -library $(CRATE)/fat/sim/libsweepwg.a -headers $(CRATE)/include \
	  -library $(CRATE)/fat/mac/libsweepwg.a -headers $(CRATE)/include \
	  -output DataPlane/SweepWireGuard.xcframework

test: test-go
	cd Core && swift test
	cd Kit && swift test
	cd $(CRATE) && $(RUSTUP) cargo test --release

# The Go data plane carries every packet and had no target here at all: its
# tests only ran as a side effect of `make warp-ios`, and the Windows ones ran
# nowhere. usque's own tests need the patched tree, so they stay with warp-ios.
test-go:
	cd Windows && go test ./...

project: $(LOCAL)
	xcodegen generate

$(LOCAL):
	@$(MAKE) config

warp-ios:
	DataPlane/warpmobile/build.sh

ios-ipa:
	Tools/release-ios.sh

ios: project
	xcodebuild -project SweepVPN.xcodeproj -scheme SweepVPN-iOS -sdk iphonesimulator ARCHS=arm64 \
	  -destination 'generic/platform=iOS Simulator' CODE_SIGN_IDENTITY="-" CODE_SIGNING_REQUIRED=NO build

# The Mac app people actually run: the WARP-only target the releases ship, signed
# with the same Developer ID, so a test install is the app users get and the
# keychain does not see a stranger. The SweepVPN-macOS target is the old server
# build. Never install it: its kill switch holds all traffic when its server
# config is missing or expired, which cut this Mac off the internet once.
MAC_APP := build/mac/Build/Products/Release/Sweep VPN.app
SIGN_ID ?= $(shell security find-identity -v -p codesigning | sed -n 's/.*"\(Developer ID Application: .*($(TEAM))\)"$$/\1/p' | head -1)

macos: project
	@[ -n "$(SIGN_ID)" ] || { echo "no Developer ID Application identity for team $(TEAM)" >&2; exit 1; }
	xcodebuild -project SweepVPN.xcodeproj -scheme SweepVPN-macOS-Direct -configuration Release \
	  -destination 'platform=macOS' -derivedDataPath build/mac \
	  CODE_SIGN_STYLE=Manual CODE_SIGN_IDENTITY="$(SIGN_ID)" DEVELOPMENT_TEAM=$(TEAM) \
	  SWEEP_TUNNEL_URL= SWEEP_TUNNEL_TOKEN= SWEEP_RELAY_MIRROR_URL= \
	  OTHER_CODE_SIGN_FLAGS=--timestamp CODE_SIGN_INJECT_BASE_ENTITLEMENTS=NO build

# usque and gaming mode's script ship inside the app; see Tools/bundle-warp.sh.
# usque is built from the current patches every time, as the release does: a
# stale copy lacks the commands gamemode.sh calls and exits during setup.
bundle-warp:
	Tools/usque/build.sh build/usque
	USQUE=build/usque SIGN_TIMESTAMP=--timestamp ./Tools/bundle-warp.sh "$(MAC_APP)" "$(SIGN_ID)"

# macOS offers Touch ID in the admin prompt only to a notarized app; any other
# gets the password field alone. Uploads to Apple's notary, publishes nothing.
# Same App Store Connect key as Tools/release-ios-testflight.sh.
ASC_KEY_ID ?= $(shell sed -n 's/^ASC_KEY=.*:-\(.*\)}"$$/\1/p' Tools/release-ios-testflight.sh)
ASC_ISSUER_ID ?= $(shell sed -n 's/^ASC_ISSUER=.*:-\(.*\)}"$$/\1/p' Tools/release-ios-testflight.sh)
ASC_KEY_PATH ?= $(HOME)/.appstoreconnect/private_keys/AuthKey_$(ASC_KEY_ID).p8
notarize-macos:
	ditto -c -k --keepParent "$(MAC_APP)" build/mac/notarize.zip
	xcrun notarytool submit build/mac/notarize.zip --wait \
	  --key "$(ASC_KEY_PATH)" --key-id "$(ASC_KEY_ID)" --issuer "$(ASC_ISSUER_ID)"
	xcrun stapler staple "$(MAC_APP)"

install-macos: macos bundle-warp notarize-macos
	Tools/install-macos.sh "$(MAC_APP)"

# Signed + notarized DMG, built on this Mac like Sweep's releases. Uses the
# Developer ID identity in the login keychain and the `sweep-notary` notarytool
# profile; publish with `gh release create vX build/release/SweepVPN-X.dmg*`.
release:
	VERSION=$(VERSION) TEAM_ID=$(TEAM) NOTARY_PROFILE=$${NOTARY_PROFILE:-sweep-notary} \
	  SWEEP_CONFIG_SIGNING_KEY=$$(sed -n 's/^[[:space:]]*SWEEP_CONFIG_SIGNING_KEY[[:space:]]*=[[:space:]]*//p' $(LOCAL)) \
	  Tools/release-macos.sh

# Measure the tunnel instead of guessing: throughput and every interruption.
# Run it before a change and after, same network, same hour.
soak:
	Tools/soak.sh $(MINUTES) $(PROXY)
