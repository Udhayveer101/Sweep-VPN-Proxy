package main

import (
	"context"
	"net"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

const sessionTick = 15 * time.Second

// watchSession keeps the time and data figures, and raises the drop alert.
func (a *app) watchSession() {
	probe := newChecker(nil)
	last := time.Now()
	for range time.Tick(sessionTick) {
		a.mu.Lock()
		on, state := a.gameOn, a.gameState
		a.mu.Unlock()
		now := time.Now()
		if !on {
			last = now
			continue
		}
		a.sampleUsage()
		if getBool("DropAlert") {
			// "running" alone is not proof: the state stays put while usque
			// reconnects, so ask what actually gets through.
			up := false
			if state == "running" {
				t := probe.trace(context.Background())
				up = t != nil && t.warp
			}
			now = time.Now()
			a.mu.Lock()
			alert := a.gameOn && a.drop.observe(up, now.Sub(last))
			a.mu.Unlock()
			if alert {
				a.logf("alert: the VPN has been down for a minute")
				a.ui.notify("Sweep VPN is down", "It has not been connected for about a minute. Open Sweep to check.")
			}
		}
		last = now
		a.ui.push()
	}
}

// sampleUsage reads the tunnel adapter's byte counters.
func (a *app) sampleUsage() {
	a.mu.Lock()
	running := a.gameOn && a.gameState == "running"
	a.mu.Unlock()
	if !running {
		return
	}
	ifc, err := net.InterfaceByName(gameInterface)
	if err != nil {
		return
	}
	row := windows.MibIfRow2{InterfaceIndex: uint32(ifc.Index)}
	if windows.GetIfEntry2Ex(windows.MibIfEntryNormal, &row) != nil {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	a.usage.add(row.InterfaceLuid, row.InOctets, row.OutOctets)
}

var (
	shell32           = windows.NewLazySystemDLL("shell32.dll")
	procShellNotify   = shell32.NewProc("Shell_NotifyIconW")
	procFindWindowExW = windows.NewLazySystemDLL("user32.dll").NewProc("FindWindowExW")
)

// notifyIconData is NOTIFYICONDATAW.
type notifyIconData struct {
	Size             uint32
	Wnd              windows.HWND
	ID               uint32
	Flags            uint32
	CallbackMessage  uint32
	Icon             windows.Handle
	Tip              [128]uint16
	State, StateMask uint32
	Info             [256]uint16
	Version          uint32
	InfoTitle        [64]uint16
	InfoFlags        uint32
	GuidItem         windows.GUID
	BalloonIcon      windows.Handle
}

// trayWindow is systray's hidden window: its class name is shared by every
// program built on that library, so the process has to match too.
func trayWindow() windows.HWND {
	class, _ := windows.UTF16PtrFromString("SystrayClass")
	var after uintptr
	for {
		h, _, _ := procFindWindowExW.Call(0, after, uintptr(unsafe.Pointer(class)), 0)
		if h == 0 {
			return 0
		}
		var pid uint32
		_, _ = windows.GetWindowThreadProcessId(windows.HWND(h), &pid)
		if pid == windows.GetCurrentProcessId() {
			return windows.HWND(h)
		}
		after = h
	}
}

// notify shows a Windows notification from the tray icon.
func (w *window) notify(title, body string) {
	const (
		nimModify = 1
		nifInfo   = 0x10
		niifWarn  = 2
		trayID    = 100 // fyne.io/systray's icon
	)
	hwnd := trayWindow()
	if hwnd == 0 {
		return
	}
	d := notifyIconData{Wnd: hwnd, ID: trayID, Flags: nifInfo, InfoFlags: niifWarn}
	d.Size = uint32(unsafe.Sizeof(d))
	t, _ := windows.UTF16FromString(title)
	b, _ := windows.UTF16FromString(body)
	copy(d.InfoTitle[:len(d.InfoTitle)-1], t)
	copy(d.Info[:len(d.Info)-1], b)
	_, _, _ = procShellNotify.Call(nimModify, uintptr(unsafe.Pointer(&d)))
}
