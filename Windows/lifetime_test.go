package main

import (
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

type lockedBuf struct {
	mu sync.Mutex
	b  strings.Builder
}

func (l *lockedBuf) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuf) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

// Failed used to reach the status line only, so a usque that could not be
// launched (quarantined between respawns, say) left nothing to send.
func TestFailedStateReachesTheLog(t *testing.T) {
	dir := t.TempDir()
	cfg := filepath.Join(dir, "config.json")
	if err := os.WriteFile(cfg, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	for want, w := range map[string]*Warp{
		"Could not launch WARP": {Exe: filepath.Join(dir, "gone.exe"), Config: cfg},
		"not set up":            {Config: filepath.Join(dir, "missing.json")},
	} {
		log := &lockedBuf{}
		w.Log = log
		w.Start()
		if !strings.Contains(log.String(), want) {
			t.Errorf("log lacks %q: %q", want, log.String())
		}
	}
}

// WarpController's `restarting`: while a restart is waiting out its backoff, a
// further fault must not arm a second deadline and count the same wedge twice.
// A reconnect in that wait does not cancel the restart (nor does it on macOS),
// so the log has to say it happened.
func TestAPendingRestartIsNotArmedTwice(t *testing.T) {
	old := recoveryGrace
	recoveryGrace = 20 * time.Millisecond
	defer func() { recoveryGrace = old }()
	log := &lockedBuf{}
	w := &Warp{Log: log}
	c := dummyCmd()
	w.cmd = c
	w.mu.Lock()
	w.noteFailure("Failed to connect tunnel", time.Now())
	w.mu.Unlock()
	time.Sleep(100 * time.Millisecond) // expired; the 2s backoff is running
	w.mu.Lock()
	defer w.mu.Unlock()
	defer func() { w.cmd = nil }() // the pending restart finds nothing to kill
	if w.noteFailure("Failed to connect tunnel", time.Now().Add(restartFloor+time.Second)) {
		t.Fatal("a second deadline was armed while a restart was pending")
	}
	w.noteRecovered()
	if !strings.Contains(log.String(), "restarting anyway") {
		t.Fatalf("log: %q", log.String())
	}
}

func TestASelfHealIsLogged(t *testing.T) {
	log := &lockedBuf{}
	w := &Warp{Log: log}
	w.cmd = dummyCmd()
	w.mu.Lock()
	defer w.mu.Unlock()
	w.noteFailure("Failed to connect tunnel", time.Now())
	w.noteRecovered()
	if !strings.Contains(log.String(), "reconnected by itself") {
		t.Fatalf("log: %q", log.String())
	}
}

// A panic goes to stderr, which a GUI app does not have.
func TestCrashIsWrittenToAFile(t *testing.T) {
	if path := os.Getenv("SWEEP_CRASH_LOG"); path != "" {
		if err := logCrashes(path, "test"); err != nil {
			t.Fatal(err)
		}
		go panic("boom in a goroutine")
		select {}
	}
	path := filepath.Join(t.TempDir(), "crash.log")
	c := exec.Command(os.Args[0], "-test.run=^TestCrashIsWrittenToAFile$")
	c.Env = append(os.Environ(), "SWEEP_CRASH_LOG="+path)
	if err := c.Run(); err == nil {
		t.Fatal("the child was meant to crash")
	}
	got, _ := os.ReadFile(path)
	if !strings.Contains(string(got), "boom in a goroutine") {
		t.Fatalf("crash log: %q", got)
	}
}

// go-webview2 ends the app with log.Fatal on a WebView2 error, which takes the
// session with it and is not a panic.
func TestALogFatalIsWrittenToTheCrashFile(t *testing.T) {
	if path := os.Getenv("SWEEP_FATAL_LOG"); path != "" {
		if err := logCrashes(path, "test"); err != nil {
			t.Fatal(err)
		}
		log.Fatal("webview gave up")
	}
	path := filepath.Join(t.TempDir(), "crash.log")
	c := exec.Command(os.Args[0], "-test.run=TestALogFatalIsWrittenToTheCrashFile")
	c.Env = append(os.Environ(), "SWEEP_FATAL_LOG="+path)
	if c.Run() == nil {
		t.Fatal("the child was meant to exit with an error")
	}
	got, _ := os.ReadFile(path)
	if !strings.Contains(string(got), "webview gave up") {
		t.Fatalf("crash log: %q", got)
	}
}

func TestAKilledRunIsNoticedAtTheNextStart(t *testing.T) {
	marker := filepath.Join(t.TempDir(), "running")
	if markRunning(marker) {
		t.Fatal("nothing ran before")
	}
	if !markRunning(marker) {
		t.Fatal("the last run never cleared its marker")
	}
	_ = os.Remove(marker) // a clean exit
	if markRunning(marker) {
		t.Fatal("a clean exit was reported as a kill")
	}
}
