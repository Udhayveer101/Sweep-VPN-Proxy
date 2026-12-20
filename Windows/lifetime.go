package main

import (
	"fmt"
	"log"
	"os"
	"runtime/debug"
	"time"
)

// What can end a session without leaving a line in sweep.log: the app crashing
// or being killed. Both are recorded here, for the user to send.

// logCrashes appends the Go runtime's crash report, and whatever the standard
// logger says before it exits the process (go-webview2's log.Fatal), to path; a
// GUI app has no stderr to show them on. The header dates whatever follows it.
func logCrashes(path, version string) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	// f stays open for log; the runtime duplicates the handle for itself.
	log.SetOutput(f)
	fmt.Fprintf(f, "--- sweep %s started %s\n", version, time.Now().Format("2006-01-02 15:04:05"))
	return debug.SetCrashOutput(f, debug.CrashOptions{})
}

// markRunning leaves a file that only a clean exit removes, and reports whether
// the last run left it behind.
func markRunning(path string) (unclean bool) {
	_, err := os.Stat(path)
	_ = os.WriteFile(path, nil, 0o600)
	return err == nil
}
