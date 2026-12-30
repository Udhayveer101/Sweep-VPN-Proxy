package main

import (
	"fmt"
	"time"
)

// What the app keeps about the current connection, for the Check connection
// sheet and the drop alert (Session.swift). Display only: nothing here reaches
// the tunnel.

// usageMeter adds up the tunnel adapter's counters across usque restarts.
type usageMeter struct {
	total   uint64
	adapter uint64
	in, out uint64
}

// add feeds one reading. A new adapter, or a counter that went backwards,
// counts from zero.
func (m *usageMeter) add(adapter, in, out uint64) {
	same := adapter == m.adapter
	for _, c := range [][2]uint64{{m.in, in}, {m.out, out}} {
		if same && c[1] >= c[0] {
			m.total += c[1] - c[0]
		} else {
			m.total += c[1]
		}
	}
	m.adapter, m.in, m.out = adapter, in, out
}

const (
	dropLimit = time.Minute
	// Time asleep must not count as time down.
	dropLongestStep = 30 * time.Second
)

// dropWatch decides when the drop alert is due. Flows die and heal every few
// minutes on some networks, so only a whole minute down counts.
type dropWatch struct {
	armed, fired, isDown bool
	down                 time.Duration
}

// observe takes whether the VPN was carrying traffic just now and the time
// since the previous look. True once per outage.
func (w *dropWatch) observe(up bool, elapsed time.Duration) bool {
	if up {
		*w = dropWatch{armed: true}
		return false
	}
	// A connection that never came up is on screen already.
	if !w.armed {
		return false
	}
	if w.isDown {
		w.down += min(max(elapsed, 0), dropLongestStep)
	}
	w.isDown = true
	if w.fired || w.down < dropLimit {
		return false
	}
	w.fired = true
	return true
}

// sessionInfo is what the window shows about this connection, worded like
// SessionSummary on the Mac. Data is "" until something has been carried.
type sessionInfo struct {
	Time string `json:"time"`
	Data string `json:"data"`
}

// summarize returns nil when not connected.
func summarize(since, now time.Time, bytes uint64) *sessionInfo {
	if since.IsZero() {
		return nil
	}
	s := &sessionInfo{Time: "Under a minute"}
	minutes := max(0, int(now.Sub(since)/time.Minute))
	if minutes >= 60 {
		s.Time = fmt.Sprintf("%d h %d min", minutes/60, minutes%60)
	} else if minutes >= 1 {
		s.Time = fmt.Sprintf("%d min", minutes)
	}
	switch {
	case bytes >= 1e9:
		s.Data = fmt.Sprintf("%.1f GB", float64(bytes)/1e9)
	case bytes >= 1e6:
		s.Data = fmt.Sprintf("%d MB", bytes/1e6)
	case bytes > 0:
		s.Data = fmt.Sprintf("%d KB", max(1, bytes/1000))
	}
	return s
}
