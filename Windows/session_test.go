package main

import (
	"testing"
	"time"
)

func TestUsageMeterSurvivesARestart(t *testing.T) {
	var m usageMeter
	m.add(7, 100, 10)
	m.add(7, 300, 30) // +220
	m.add(7, 50, 5)   // usque restarted: counters from zero
	m.add(9, 60, 6)   // a new adapter
	if want := uint64(110 + 220 + 55 + 66); m.total != want {
		t.Fatalf("total = %d, want %d", m.total, want)
	}
}

func TestDropAlertWaitsAMinuteAndFiresOnce(t *testing.T) {
	const tick = 15 * time.Second
	var w dropWatch
	for i := 0; i < 20; i++ {
		if w.observe(false, tick) {
			t.Fatal("alerted for a connection that never came up")
		}
	}
	w.observe(true, tick)
	// A brief drop stays silent.
	for i := 0; i < 3; i++ {
		if w.observe(false, tick) {
			t.Fatal("alerted within a minute")
		}
	}
	w.observe(true, tick)
	fired := 0
	for i := 0; i < 12; i++ {
		if w.observe(false, tick) {
			fired++
			if i != 4 {
				t.Fatalf("fired at look %d, want the fifth", i)
			}
		}
	}
	if fired != 1 {
		t.Fatalf("fired %d times", fired)
	}
}

func TestDropAlertIgnoresSleep(t *testing.T) {
	var w dropWatch
	w.observe(true, time.Second)
	w.observe(false, time.Second)
	if w.observe(false, 8*time.Hour) {
		t.Fatal("time asleep counted as time down")
	}
}

func TestSummarize(t *testing.T) {
	now := time.Now()
	for _, c := range []struct {
		ago   time.Duration
		bytes uint64
		want  sessionInfo
	}{
		{20 * time.Second, 0, sessionInfo{"Under a minute", ""}},
		{5 * time.Minute, 340_000_000, sessionInfo{"5 min", "340 MB"}},
		{72 * time.Minute, 2_400_000_000, sessionInfo{"1 h 12 min", "2.4 GB"}},
	} {
		if got := *summarize(now.Add(-c.ago), now, c.bytes); got != c.want {
			t.Errorf("got %q, want %q", got, c.want)
		}
	}
	if summarize(time.Time{}, now, 5) != nil {
		t.Error("text while not connected")
	}
}
