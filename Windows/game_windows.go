//go:build windows

package main

import (
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/windows"
)

// Gaming mode routes the whole PC through WARP at the packet level.
//
// The tray app's normal mode sets a WinINet proxy, which only apps that read
// that setting use. Games do not: they send gameplay over UDP, which this ISP
// drops outright, so they bypass the tunnel entirely. A wintun device catches
// every packet instead, and MASQUE CONNECT-IP carries the UDP inside one
// ordinary HTTPS flow.
//
// Needs administrator rights (wintun and the routing table), so the tray app
// re-launches itself elevated when the user turns this on.

// defaultMasqueEndpoint is usque's DefaultEndpointH2V4, dialled with --http2
// when the registration carries no endpoint_h2_v4.
const defaultMasqueEndpoint = "162.159.198.2"

// MasqueEndpoint is the address usque will dial for this registration. The
// pin must match it exactly, or the tunnel's own packets route into the
// tunnel they carry.
func MasqueEndpoint(config string) string {
	var c struct {
		EndpointH2V4 string `json:"endpoint_h2_v4"`
	}
	if b, err := os.ReadFile(config); err == nil && json.Unmarshal(b, &c) == nil {
		if ip := net.ParseIP(c.EndpointH2V4); ip != nil && ip.To4() != nil {
			return ip.String()
		}
	}
	return defaultMasqueEndpoint
}

// WireGuardEndpoint is the address wgtun will dial for this registration, or
// "" when the file is not a usable one.
func WireGuardEndpoint(identity string) string {
	var id struct {
		Config struct {
			Peers []struct {
				Endpoint struct {
					V4 string `json:"v4"`
				} `json:"endpoint"`
			} `json:"peers"`
		} `json:"config"`
	}
	b, err := os.ReadFile(identity)
	if err != nil || json.Unmarshal(b, &id) != nil || len(id.Config.Peers) == 0 {
		return ""
	}
	host, _, err := net.SplitHostPort(id.Config.Peers[0].Endpoint.V4)
	if ip := net.ParseIP(host); err == nil && ip != nil && ip.To4() != nil {
		return ip.String()
	}
	return ""
}

// GameRoutes owns every routing-table change gaming mode makes, so teardown is
// exactly the inverse of setup and a crash cannot strand the PC on a dead
// tunnel.
type GameRoutes struct {
	iface     string   // wintun interface name, e.g. "usque"
	gateway   string   // the physical default gateway, restored on the way out
	endpoints []string // the MASQUE and WireGuard servers, pinned to the physical link
	applied   bool
}

var privateRanges = [][2]string{{"10.0.0.0", "255.0.0.0"}, {"192.168.0.0", "255.255.0.0"}}

// IsElevated reports whether this process can change the routing table.
func IsElevated() bool {
	var sid *windows.SID
	if err := windows.AllocateAndInitializeSid(
		&windows.SECURITY_NT_AUTHORITY, 2,
		windows.SECURITY_BUILTIN_DOMAIN_RID,
		windows.DOMAIN_ALIAS_RID_ADMINS,
		0, 0, 0, 0, 0, 0, &sid); err != nil {
		return false
	}
	defer windows.FreeSid(sid)

	member, err := windows.Token(0).IsMember(sid)
	return err == nil && member
}

// RelaunchElevated restarts this executable with a UAC prompt, passing -game so
// the new instance comes up with gaming mode already on. Returns once the
// prompt is answered; the caller should exit if it succeeded.
func RelaunchElevated(extraArgs ...string) error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	args := strings.Join(append([]string{"-game"}, extraArgs...), " ")

	verb, _ := syscall.UTF16PtrFromString("runas")
	file, _ := syscall.UTF16PtrFromString(exe)
	params, _ := syscall.UTF16PtrFromString(args)

	// SW_SHOWNORMAL; the tray icon is the visible result.
	return windows.ShellExecute(0, verb, file, params, nil, 1)
}

// DefaultGateway returns the current IPv4 default gateway.
func DefaultGateway() (gateway string, err error) {
	table, err := routeTable()
	if err != nil {
		return "", err
	}
	if gateway = defaultGateway(table); gateway == "" {
		return "", fmt.Errorf("no IPv4 default gateway")
	}
	return gateway, nil
}

func routeTable() (string, error) {
	cmd := exec.Command("route", "print", "-4")
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true} // no console flash from a GUI app
	out, err := cmd.Output()
	if err != nil {
		return "", fmt.Errorf("route print: %w", err)
	}
	return string(out), nil
}

// Apply points the default route at the tunnel.
//
// Safe to call again on routes already applied: a repair must not remove the
// split default first, or traffic leaves outside the tunnel meanwhile.
//
// Two halves rather than replacing the default route: they win on
// longest-prefix match, so the original default stays untouched and teardown
// is a delete instead of a restore.
func (g *GameRoutes) Apply(iface, gateway string, endpoints ...string) error {
	if g.applied && g.gateway != gateway {
		for _, lan := range privateRanges {
			_ = run("route", "delete", lan[0], "mask", lan[1], g.gateway)
		}
	}
	g.iface, g.gateway, g.endpoints = iface, gateway, endpoints

	// The tunnel's own packets must keep using the physical link, or they
	// would route into the tunnel they carry. Both transports' servers are
	// pinned whichever is in use: a fallback must not have to wait for it.
	g.applied = true
	for _, ep := range endpoints {
		// A pin left by a run that crashed, or one pointing at another
		// network's gateway, makes "route add" fail: clear it first.
		_ = run("route", "delete", ep, "mask", "255.255.255.255")
		if err := run("route", "add", ep, "mask", "255.255.255.255", gateway); err != nil {
			_ = g.Remove()
			return fmt.Errorf("pin tunnel endpoint %s: %w", ep, err)
		}
	}

	for _, half := range [][2]string{{"0.0.0.0", "128.0.0.0"}, {"128.0.0.0", "128.0.0.0"}} {
		err := run("netsh", "interface", "ipv4", "add", "route", half[0]+"/1", iface, "store=active")
		if err != nil { // already there
			err = run("netsh", "interface", "ipv4", "set", "route", half[0]+"/1", iface, "store=active")
		}
		if err != nil {
			_ = g.Remove()
			return fmt.Errorf("route %s via %s: %w", half[0], iface, err)
		}
	}

	// Private ranges stay on the physical link, as on the Mac: WARP cannot
	// reach them, and a network whose resolvers are private otherwise loses
	// every lookup. 172.16/12 is left out: it holds the tunnel's own address.
	for _, lan := range privateRanges {
		_ = run("route", "add", lan[0], "mask", lan[1], gateway)
	}

	if err := run("netsh", "interface", "ipv4", "set", "dnsservers",
		"name="+iface, "static", "1.1.1.1", "primary"); err != nil {
		// DNS is a comfort, not a requirement: the tunnel still carries
		// queries to whatever resolver the system already had.
		return nil
	}
	return nil
}

// Remove undoes everything Apply did. Safe to call twice and on a partial
// setup, so every failure path can call it unconditionally.
func (g *GameRoutes) Remove() error {
	if !g.applied {
		return nil
	}
	var firstErr error
	note := func(err error) {
		if err != nil && firstErr == nil {
			firstErr = err
		}
	}

	// Routes first: leaving the split default while the tunnel goes away
	// would black-hole the PC.
	for _, half := range []string{"0.0.0.0/1", "128.0.0.0/1"} {
		note(run("netsh", "interface", "ipv4", "delete", "route", half, g.iface, "store=active"))
	}
	for _, ep := range g.endpoints {
		// Not noted: a pin that was never added is not a failure to restore.
		_ = run("route", "delete", ep, "mask", "255.255.255.255", g.gateway)
	}
	for _, lan := range privateRanges {
		_ = run("route", "delete", lan[0], "mask", lan[1], g.gateway)
	}
	g.applied = false
	return firstErr
}

func run(name string, args ...string) error {
	cmd := exec.Command(name, args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s %s: %w: %s", name, strings.Join(args, " "),
			err, strings.TrimSpace(string(out)))
	}
	return nil
}

// WaitForInterface blocks until the wintun device exists and has an IPv4
// address, or the deadline passes. usque creates it asynchronously after
// launch. Asks the OS directly: netsh's output is localized, so matching its
// text failed every time on non-English Windows.
func WaitForInterface(name string, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if ifc, err := net.InterfaceByName(name); err == nil {
			if addrs, err := ifc.Addrs(); err == nil {
				for _, ad := range addrs {
					if ip, ok := ad.(*net.IPNet); ok && ip.IP.To4() != nil {
						return nil
					}
				}
			}
		}
		time.Sleep(500 * time.Millisecond)
	}
	return fmt.Errorf("interface %q never came up", name)
}
