package main

import (
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"

	"fyne.io/systray"
	"golang.org/x/sys/windows"
)

// usque.exe is the patched usque built by build.sh (Tools/usque patches).
//
//go:embed usque.exe
var usqueBinary []byte

// wintun.dll (fetched by build.sh) must sit beside usque.exe: gaming mode's
// TUN device cannot be created without it.
//
//go:embed wintun.dll
var wintunDLL []byte

var version = "dev"

const proxyPort = 1080

const (
	defaultSNI  = "example.com"
	rotateTTL   = "90s" // GameModeController.Disguise.rotate.flowTTL
	instanceKey = `Local\SweepVPN`
	showKey     = `Local\SweepVPNShow`
)

type app struct {
	exe, dataDir, config, usque string
	log                         *rotatingLog
	warp                        *Warp
	ui                          *window

	mu      sync.Mutex
	enabled bool // the user wants this PC routed through the proxy
	proxyOn bool // the Windows proxy currently points at us

	warpState State
	warpMsg   string

	gameOn    bool   // the user wants gaming mode
	gameState string // stopped | starting | running | failed | stopping
	gameMsg   string
	gameBusy  bool
	gameGW    string
	routesMu  sync.Mutex // serialises route changes; they shell out
	routes    GameRoutes

	proxyError, lastError string
	setupBusy             bool
	setupError            string

	update       *Update
	updateState  string // idle | checking | uptodate | downloading | installing | failed
	updateError  string
	updateNotice string // what the last update did, until dismissed
	installing   bool

	check *checker // the "Check connection" sheet

	since time.Time // when this connection first came up; zero while off
	usage usageMeter
	drop  dropWatch

	mStatus, mGame, mSetup, mStartup, mUpdate *systray.MenuItem
}

func main() {
	restore := flag.Bool("restore-proxy", false, "put back the proxy settings Sweep changed, then exit")
	game := flag.Bool("game", false, "start with gaming mode on (set by the elevated relaunch)")
	background := flag.Bool("background", false, "start in the tray without opening the window (Start with Windows)")
	showVersion := flag.Bool("version", false, "print the version and exit")
	flag.StringVar(&updatedFrom, "updated-from", "", "set by the updater: the version this one replaced")
	flag.BoolVar(&updateNow, "update", false, "install a newer version, if there is one, without asking")
	flag.Parse()
	if *showVersion {
		fmt.Println(version)
		return
	}
	startInGameMode = *game
	enableDPIAwareness()

	name, _ := windows.UTF16PtrFromString(instanceKey)
	if *restore {
		// Only look: creating the mutex here would make a "Start with Windows"
		// launch racing this one at sign-in believe Sweep was already running.
		if h, err := windows.OpenMutex(windows.SYNCHRONIZE, false, name); err == nil {
			windows.CloseHandle(h)
		} else if err != windows.ERROR_ACCESS_DENIED {
			_ = RestoreSystemProxy()
		}
		return
	}

	// An update or the UAC relaunch starts us while the old process is still
	// on its way out, so wait for it briefly before calling it a second copy.
	var owned bool
	for i := 0; i < 25 && !owned; i++ {
		h, err := windows.CreateMutex(nil, false, name)
		switch {
		case err == nil:
			owned, instance = true, h
		case h != 0:
			windows.CloseHandle(h)
		}
		if !owned {
			time.Sleep(200 * time.Millisecond)
		}
	}
	if !owned {
		// Bring the running copy's window forward instead of a dead-end dialog.
		// An elevated copy (gaming mode) is out of reach from here.
		ev, _ := windows.UTF16PtrFromString(showKey)
		if h, err := windows.OpenEvent(windows.EVENT_MODIFY_STATE, false, ev); err == nil {
			_ = windows.SetEvent(h)
			windows.CloseHandle(h)
		} else {
			msgBox("Sweep VPN is already running (as administrator, for gaming mode). Look for its icon near the clock.", windows.MB_ICONINFORMATION)
		}
		return
	}

	a, err := newApp()
	if err != nil {
		msgBox("Sweep VPN could not start: "+err.Error(), windows.MB_ICONERROR)
		return
	}
	openAtStart = !*background || startInGameMode
	systray.Run(a.onReady, a.onExit)
}

// instance is the single-instance mutex. The updater gives it up early so the
// new version can start while this one waits to see that it did.
var instance windows.Handle

func releaseInstance() {
	if instance != 0 {
		windows.CloseHandle(instance)
		instance = 0
	}
}

var (
	updatedFrom string // -updated-from
	updateNow   bool   // -update
)

// openAtStart: a normal launch opens the window like the Mac app; Start with
// Windows starts quietly in the tray.
var openAtStart bool

func newApp() (*app, error) {
	exe, _ := os.Executable()
	roaming, err := os.UserConfigDir() // %APPDATA%
	if err != nil {
		return nil, err
	}
	local, err := os.UserCacheDir() // %LOCALAPPDATA%
	if err != nil {
		return nil, err
	}
	a := &app{exe: exe, dataDir: filepath.Join(local, "SweepVPN"),
		config:    filepath.Join(roaming, "SweepVPN", "warp", "config.json"),
		gameState: "stopped", updateState: "idle"}
	if err := os.MkdirAll(a.dataDir, 0o700); err != nil {
		return nil, err
	}
	if a.log, err = openRotatingLog(filepath.Join(a.dataDir, "sweep.log")); err != nil {
		return nil, err
	}

	// The previous version renamed itself aside so we could take its place.
	clearOldExe(a.exe)

	sum := sha256.Sum256(usqueBinary)
	a.usque = filepath.Join(a.dataDir, "usque-"+hex.EncodeToString(sum[:4])+".exe")
	if err := unpack(a.usque, usqueBinary, 0o700); err != nil {
		return nil, fmt.Errorf("could not unpack WARP: %w", err)
	}
	if err := unpack(filepath.Join(a.dataDir, "wintun.dll"), wintunDLL, 0o600); err != nil {
		return nil, fmt.Errorf("could not unpack wintun: %w", err)
	}
	a.warp = &Warp{Exe: a.usque, Config: a.config, SNI: a.sni(), Port: proxyPort, Log: a.log, OnState: a.onWarpState}
	if err := logCrashes(filepath.Join(a.dataDir, "crash.log"), version); err != nil {
		a.logf("no crash log: %v", err)
	}
	if markRunning(a.runningMarker()) {
		a.logf("the last run did not exit cleanly (crashed, killed, or the PC went down); see crash.log")
	}
	a.logf("sweep %s started", version)
	return a, nil
}

// runningMarker exists while the app runs; only onExit removes it.
func (a *app) runningMarker() string { return filepath.Join(a.dataDir, "running") }

func (a *app) logf(format string, args ...any) {
	fmt.Fprintf(a.log, time.Now().Format("2006-01-02 15:04:05 ")+format+"\n", args...)
}

func (a *app) registered() bool {
	_, err := os.Stat(a.config)
	return err == nil
}

func (a *app) sni() string {
	if s := getString("SNI"); s != "" {
		return s
	}
	return defaultSNI
}

func (a *app) flowTTL() string {
	if getBool("GameRotate") {
		return rotateTTL
	}
	return "0"
}

func (a *app) onReady() {
	// A crash or shutdown while routing leaves the proxy pointing at a closed
	// port; put the user's settings back before anything else.
	_ = RestoreSystemProxy()
	armRestoreAtSignIn(false, a.exe)
	// 1.4 wrote the Run entry without -background; rewrite it so signing in
	// does not throw the window in the user's face.
	if startsWithWindows() {
		_ = setStartWithWindows(true, a.exe)
	}

	systray.SetIcon(icon(140, 140, 140))
	systray.SetTitle("Sweep VPN")
	systray.SetTooltip("Sweep VPN")
	systray.SetOnTapped(func() { a.ui.show() })
	mOpen := systray.AddMenuItem("Open Sweep VPN", "Show the Sweep VPN window")
	systray.AddSeparator()
	a.mStatus = systray.AddMenuItem("Off", "")
	a.mStatus.Disable()
	systray.AddSeparator()
	a.mGame = systray.AddMenuItem("Connect", "Send everything, games and their UDP included, through WARP. Needs administrator rights.")
	a.mSetup = systray.AddMenuItem("Set up WARP…", "Register this PC with Cloudflare WARP (free, no account)")
	systray.AddSeparator()
	a.mStartup = systray.AddMenuItemCheckbox("Start with Windows", "", startsWithWindows())
	a.mUpdate = systray.AddMenuItem("Update available…", "Download and install a newer version of Sweep VPN")
	a.mUpdate.Hide()
	mLog := systray.AddMenuItem("Open log", "")
	systray.AddSeparator()
	mQuit := systray.AddMenuItem("Quit Sweep VPN", "")

	a.ui = newWindow(a)
	a.check = newChecker(a.ui.push)
	a.changed()

	if openAtStart {
		if !a.registered() {
			a.ui.openSheet("setup") // picked up when the page loads
		}
		go a.ui.show() // off the tray's thread: WebView2 takes a moment
	}
	go a.watchShowRequests()
	go a.watchGameRoutes()
	go a.watchSession()

	// Everything an update could have broken has run by now.
	if updatedFrom != "" {
		a.logf("updated from %s", updatedFrom)
		confirmUpdate(updatedFrom)
	}
	// After the update is confirmed: connecting may hand over to an elevated
	// copy. That copy gets -game, so this runs once either way.
	if a.registered() && (startInGameMode || getBool("ConnectOnOpen")) {
		go a.setGameMode(true)
	}
	if n := getString(noticeValue); n != "" {
		setString(noticeValue, "")
		a.mu.Lock()
		a.updateNotice = n
		a.mu.Unlock()
		a.changed()
	}

	// Quiet unless there is something to offer; the ticker is for the PCs
	// that stay signed in for weeks.
	go func() {
		a.checkForUpdate(false)
		for range time.Tick(snoozeInterval) {
			a.checkForUpdate(false)
		}
	}()

	go func() {
		for {
			select {
			case <-mOpen.ClickedCh:
				a.ui.show()
			case <-a.mGame.ClickedCh:
				go a.toggleGame()
			case <-a.mUpdate.ClickedCh:
				go a.installUpdate()
			case <-a.mSetup.ClickedCh:
				a.ui.show()
				a.ui.openSheet("setup")
			case <-a.mStartup.ClickedCh:
				a.setStartup(!a.mStartup.Checked())
			case <-mLog.ClickedCh:
				open(a.log.path)
			case <-mQuit.ClickedCh:
				a.logf("quit: chosen in the tray menu")
				systray.Quit()
				return
			}
		}
	}()
}

// watchShowRequests brings the window forward when Sweep is launched again.
func (a *app) watchShowRequests() {
	name, _ := windows.UTF16PtrFromString(showKey)
	ev, err := windows.CreateEvent(nil, 0, 0, name)
	if err != nil {
		return
	}
	for {
		if s, err := windows.WaitForSingleObject(ev, windows.INFINITE); err != nil || s != windows.WAIT_OBJECT_0 {
			return
		}
		a.ui.show()
	}
}

var exitOnce sync.Once

// onExit puts the network back the way the user had it. Safe to call twice:
// the updater calls it before the swap and systray calls it again on Quit.
func (a *app) onExit() {
	exitOnce.Do(func() {
		// With no "quit:" or "update:" line above this one, Windows asked the
		// app to close (sign-out or shutdown).
		a.logf("sweep exiting: stopping the session and removing its routes")
		a.mu.Lock()
		a.enabled = false // no late Running re-arms the proxy
		if a.proxyOn {
			a.proxyOn = false
			_ = RestoreSystemProxy()
		}
		armRestoreAtSignIn(false, a.exe)
		a.gameOn = false
		a.mu.Unlock()
		a.warp.Stop()
		// Routes outlive the process unless we take them down, which would
		// leave the PC pointed at a tunnel that no longer exists.
		a.routesMu.Lock()
		if err := a.routes.Remove(); err != nil {
			a.logf("exit: could not remove the routes: %v", err)
		}
		a.routesMu.Unlock()
		_ = os.Remove(a.runningMarker())
	})
}

// startInGameMode is set by the elevated relaunch, which passes -game.
var startInGameMode bool

// setGameMode routes the whole PC through WARP at the packet level.
//
// Gaming mode and the proxy mode both claim the same traffic, so turning one
// on takes the other down first. It needs administrator rights for wintun and
// the routing table; without them the app relaunches itself through UAC.
func (a *app) setGameMode(on bool) {
	if on && !a.registered() {
		a.changed()
		a.ui.show()
		a.ui.openSheet("setup")
		return
	}
	a.mu.Lock()
	if a.gameBusy {
		a.mu.Unlock()
		a.changed()
		return
	}
	a.gameBusy = true
	a.mu.Unlock()
	a.changed() // answer the click now; the rest can take seconds
	defer func() {
		a.mu.Lock()
		a.gameBusy = false
		a.mu.Unlock()
		a.changed()
	}()

	if on && !IsElevated() {
		if err := RelaunchElevated(); err != nil {
			a.alert("Gaming mode needs administrator rights: " + err.Error())
			return
		}
		a.logf("quit: handing over to an administrator copy for gaming mode")
		systray.Quit() // the elevated instance takes over
		return
	}

	if !on {
		a.stopGame()
		return
	}

	// The proxy mode must go first: two things claiming the same traffic is
	// how a machine ends up routing in a circle.
	a.stopProxy()

	gateway, err := DefaultGateway()
	if err != nil {
		a.alert("Gaming mode needs a network connection: " + err.Error())
		return
	}
	a.mu.Lock()
	a.gameOn, a.gameGW, a.gameState, a.gameMsg = true, gateway, "starting", ""
	a.since, a.usage, a.drop = time.Time{}, usageMeter{}, dropWatch{}
	a.mu.Unlock()
	a.changed()
	a.warp.SetMode(true, a.flowTTL(), a.sni(), a.wireGuard(true))
	a.warp.Start() // onWarpState applies the routes once the device is up
}

func (a *app) stopGame() {
	a.mu.Lock()
	was := a.gameOn
	a.gameOn, a.gameState, a.gameMsg = false, "stopping", ""
	a.since = time.Time{}
	a.mu.Unlock()
	defer func() {
		a.mu.Lock()
		if !a.gameOn {
			a.gameState = "stopped"
		}
		a.mu.Unlock()
	}()
	if !was {
		return
	}
	a.changed()
	a.logf("gaming mode off: disconnect requested")
	a.warp.Stop()
	a.warp.SetMode(false, "0", a.sni(), "")
	a.routesMu.Lock()
	err := a.routes.Remove()
	a.routesMu.Unlock()
	if err != nil {
		a.alert("Could not put the routing back: " + err.Error())
	}
}

// watchGameRoutes puts gaming mode's routes back after the network drops them.
// A running WireGuard session reports no state change when that happens.
func (a *app) watchGameRoutes() {
	for range time.Tick(5 * time.Second) {
		a.mu.Lock()
		on := a.gameOn
		a.mu.Unlock()
		if !on || a.warp.State() != Running {
			continue
		}
		a.routesMu.Lock()
		table, err := routeTable()
		gw := repairGateway(table, a.gameEndpoints())
		a.routesMu.Unlock()
		if err == nil && gw != "" {
			a.logf("game routes lost; restoring via %s", gw)
			a.applyGameRoutes()
		}
	}
}

func (a *app) gameEndpoints() []string {
	eps := []string{MasqueEndpoint(a.config)}
	if wg := WireGuardEndpoint(a.wgIdentity()); wg != "" {
		eps = append(eps, wg)
	}
	return eps
}

// applyGameRoutes points the PC at the tunnel. It runs on every Running, not
// just the first (a respawned or restarted usque builds a new wintun adapter,
// and Windows drops the routes that pointed at the old one), and again whenever
// watchGameRoutes finds them gone.
func (a *app) applyGameRoutes() {
	a.routesMu.Lock()
	defer a.routesMu.Unlock()
	a.mu.Lock()
	on, gw := a.gameOn, a.gameGW
	a.mu.Unlock()
	if !on {
		return
	}
	err := WaitForInterface(gameInterface, 30*time.Second)
	if err == nil {
		// The network may not be the one gaming mode was turned on in. The
		// /1 halves do not hide the physical default from this.
		if now, gwErr := DefaultGateway(); gwErr == nil {
			gw = now
		}
		err = a.routes.Apply(gameInterface, gw, a.gameEndpoints()...)
	}
	a.mu.Lock()
	still := a.gameOn
	if still && err == nil {
		a.gameState, a.gameMsg = "running", ""
		if a.since.IsZero() {
			a.since = time.Now()
		}
	} else if still {
		a.gameState, a.gameMsg = "failed", "Could not route through the tunnel: "+err.Error()
	}
	a.mu.Unlock()
	if !still {
		_ = a.routes.Remove() // turned off while we were applying
	}
	if err != nil {
		a.logf("game routes: %v", err)
	} else if still {
		a.logf("gaming mode routed through %s over %s", gameInterface, a.warp.Transport())
		// A network that would not let the registration through directly
		// will through the tunnel; it is then there for the next connect.
		go a.wireGuard(true)
	}
	a.changed()
}

func (a *app) wgIdentity() string { return filepath.Join(filepath.Dir(a.config), "wg-warp.json") }

var wgRegistering sync.Mutex

// wireGuard returns gaming mode's WireGuard registration, making it first if
// asked to and it is missing, or "" to stay on MASQUE. It is a second
// anonymous device under the terms accepted at setup, as on iOS. HKCU
// GameWireGuard=0 turns the transport off.
func (a *app) wireGuard(register bool) string {
	if !getBoolDefault("GameWireGuard", true) {
		return ""
	}
	path := a.wgIdentity()
	if WireGuardEndpoint(path) != "" {
		return path
	}
	if !register {
		return ""
	}
	wgRegistering.Lock()
	defer wgRegistering.Unlock()
	if WireGuardEndpoint(path) != "" {
		return path
	}
	_ = os.Remove(path) // unreadable: wgregister leaves an existing file alone
	if err := runOnce(a.usque, []string{"wgregister", "--identity", path}, "WireGuard registration"); err != nil {
		a.logf("wireguard: %v; gaming mode uses MASQUE", err)
		return ""
	}
	if WireGuardEndpoint(path) == "" {
		a.logf("wireguard: registration saved no usable identity; gaming mode uses MASQUE")
		return ""
	}
	a.logf("wireguard: registered this PC")
	return path
}

// gameInterface is the wintun device name usque creates for nativetun.
const gameInterface = "usque"

// toggleGame is the one Connect/Disconnect, for the window and the tray.
func (a *app) toggleGame() {
	a.mu.Lock()
	on := !a.gameOn
	a.mu.Unlock()
	a.setGameMode(on)
}

// stopProxy takes the Windows proxy down, leaving WARP to the caller.
func (a *app) stopProxy() {
	a.mu.Lock()
	a.enabled = false
	var err error
	if a.proxyOn {
		a.proxyOn = false
		err = RestoreSystemProxy()
		armRestoreAtSignIn(false, a.exe)
	}
	a.mu.Unlock()
	if err != nil {
		a.alert("Could not put the Windows proxy settings back: " + err.Error())
	}
}

// onWarpState turns the Windows proxy on only once WARP is listening. After
// that it stays on through reconnects: a connection refused while WARP comes
// back is better than traffic quietly leaving outside it (same as the Mac).
func (a *app) onWarpState(s State, msg string) {
	a.mu.Lock()
	a.warpState, a.warpMsg = s, msg
	enabled, game := a.enabled, a.gameOn
	if enabled && !game && s == Running && !a.proxyOn {
		if err := SetSystemProxy(proxyPort); err != nil {
			a.proxyError = "Could not set the Windows proxy: " + err.Error()
		} else {
			a.proxyOn, a.proxyError = true, ""
			armRestoreAtSignIn(true, a.exe)
		}
	}
	if game {
		switch s {
		case Starting:
			a.gameState = "starting"
		case Failed:
			a.gameState, a.gameMsg = "failed", msg
		}
	}
	a.mu.Unlock()
	a.changed()

	if game && s == Running {
		go a.applyGameRoutes()
	}
	// Never give up while the user wants to be connected.
	if s == Failed && (enabled || game) {
		time.AfterFunc(15*time.Second, func() {
			a.mu.Lock()
			still := a.enabled || a.gameOn
			a.mu.Unlock()
			if still && a.warp.State() == Failed && a.registered() {
				a.logf("retrying WARP after a failure")
				a.warp.Start()
			}
		})
	}
}

// statusLine is the one-line summary the tray and the window share.
func (a *app) statusLine() (title string, r, g, b byte) {
	transport := a.warp.Transport() // takes the supervisor's lock: before ours
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.gameOn {
		switch a.gameState {
		case "running":
			return "Gaming mode on: this PC's IPv4 traffic goes through WARP (" + transport + ")", 52, 199, 89
		case "failed":
			return "Problem: " + a.gameMsg, 255, 59, 48
		}
		return "Connecting", 255, 159, 10
	}
	if !a.registered() {
		return "WARP is not set up", 140, 140, 140
	}
	switch a.warpState {
	case Running:
		if a.proxyOn {
			return "Connected: apps that use the Windows proxy go through WARP", 52, 199, 89
		}
		return fmt.Sprintf("WARP ready on 127.0.0.1:%d (SNI %s)", proxyPort, a.sni()), 52, 199, 89
	case Starting:
		return "Connecting to WARP (SNI " + a.sni() + ")", 255, 159, 10
	case Failed:
		return "Problem: " + a.warpMsg, 255, 59, 48
	}
	return "Off", 140, 140, 140
}

// changed pushes the current state to the tray and the window. Cheap enough
// to call after every transition.
func (a *app) changed() {
	title, r, g, b := a.statusLine()
	systray.SetIcon(icon(r, g, b))
	systray.SetTooltip(truncate("Sweep VPN: "+title, 120))
	a.mStatus.SetTitle(truncate(title, 90))
	a.mu.Lock()
	game, update := a.gameOn, a.update
	a.mu.Unlock()
	if game {
		a.mGame.SetTitle("Disconnect")
	} else {
		a.mGame.SetTitle("Connect")
	}
	if a.registered() {
		a.mSetup.SetTitle("WARP is set up")
		a.mSetup.Disable()
	} else {
		a.mSetup.SetTitle("Set up WARP…")
		a.mSetup.Enable()
	}
	if update != nil {
		a.mUpdate.SetTitle("Update to " + update.Version + "…")
		a.mUpdate.Show()
	} else {
		a.mUpdate.Hide()
	}
	a.ui.push()
}

func check(m *systray.MenuItem, on bool) {
	if on {
		m.Check()
	} else {
		m.Uncheck()
	}
}

// alert shows an error in the window when it is open, where the Mac app shows
// it, and falls back to a dialog for someone working from the tray.
func (a *app) alert(msg string) {
	a.logf("alert: %s", msg)
	if a.ui.visible() {
		a.mu.Lock()
		a.lastError = msg
		a.mu.Unlock()
		a.changed()
		return
	}
	msgBox(msg, windows.MB_ICONERROR)
}

// register runs the one-time WARP setup (WarpSetupGuide on the Mac). The
// window only calls it after the user ticked Cloudflare's terms.
func (a *app) register(license, team string) {
	a.mu.Lock()
	if a.setupBusy {
		a.mu.Unlock()
		return
	}
	a.setupBusy, a.setupError = true, ""
	a.mu.Unlock()
	a.changed()
	err := Register(a.usque, a.config, license, team)
	a.mu.Lock()
	a.setupBusy = false
	if err != nil {
		a.setupError = err.Error()
	}
	a.mu.Unlock()
	if err != nil {
		a.logf("register failed: %v", err)
	}
	a.changed()
}

func (a *app) setStartup(on bool) {
	if err := setStartWithWindows(on, a.exe); err != nil {
		a.alert("Could not change Start with Windows: " + err.Error())
	}
	check(a.mStartup, startsWithWindows())
	a.changed()
}

func truncate(s string, n int) string {
	if r := []rune(s); len(r) > n {
		return string(r[:n-1]) + "…"
	}
	return s
}

func msgBox(text string, flags uint32) int32 {
	t, _ := windows.UTF16PtrFromString(text)
	c, _ := windows.UTF16PtrFromString("Sweep VPN")
	r, _ := windows.MessageBox(0, t, c, flags|windows.MB_SETFOREGROUND)
	return r
}

func open(path string) {
	verb, _ := windows.UTF16PtrFromString("open")
	p, _ := windows.UTF16PtrFromString(path)
	_ = windows.ShellExecute(0, verb, p, nil, nil, windows.SW_SHOWNORMAL)
}
