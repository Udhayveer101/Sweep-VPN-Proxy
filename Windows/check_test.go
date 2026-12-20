package main

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"testing"
	"time"
)

func TestParseTrace(t *testing.T) {
	if got := parseTrace("ip=203.0.113.1\nloc=IN\nwarp=on\n"); got == nil || !got.warp || got.country != "IN" {
		t.Fatalf("on: %+v", got)
	}
	if got := parseTrace("warp=plus\r\n"); got == nil || !got.warp {
		t.Fatalf("plus: %+v", got)
	}
	if got := parseTrace("warp=off\n"); got == nil || got.warp {
		t.Fatalf("off: %+v", got)
	}
	// A captive portal or error page is "couldn't check", never "off".
	if got := parseTrace("<html>sign in</html>"); got != nil {
		t.Fatalf("portal: %+v", got)
	}
}

func TestSpeedLabelOnlyClaimsWhatBothChecksSaw(t *testing.T) {
	on, off := &trace{warp: true}, &trace{}
	if got := speedLabel(on, on); got != "Measured with VPN" {
		t.Fatal(got)
	}
	if got := speedLabel(off, off); got != "Measured without VPN" {
		t.Fatal(got)
	}
	for _, p := range [][2]*trace{{on, off}, {off, on}, {nil, on}, {on, nil}} {
		if got := speedLabel(p[0], p[1]); got[:8] == "Measured" {
			t.Fatalf("%v: %s", p, got)
		}
	}
}

func testChecker(t *testing.T, h http.HandlerFunc) *checker {
	s := httptest.NewServer(h)
	t.Cleanup(s.Close)
	c := newChecker(nil)
	c.base, c.down, c.up, c.timeout = s.URL, 2_000_000, 300_000, 5*time.Second
	return c
}

func TestCheckAndSpeedTest(t *testing.T) {
	var uploaded int64
	c := testChecker(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/cdn-cgi/trace":
			io.WriteString(w, "loc=IN\nwarp=on\n")
		case "/__down":
			n, _ := strconv.Atoi(r.URL.Query().Get("bytes"))
			w.Write(make([]byte, n))
		case "/__up":
			uploaded, _ = io.Copy(io.Discard, r.Body)
		}
	})
	c.open()
	if s := c.snapshot(); s.Protection != "on" || s.Country != "IN" || s.Speed != "" {
		t.Fatalf("open: %+v", s)
	}
	c.speedTest()
	s := c.snapshot()
	if s.Speed != "done" || s.Down <= 0 || s.Up <= 0 || s.Label != "Measured with VPN" || uploaded != 300_000 {
		t.Fatalf("speed: %+v uploaded %d", s, uploaded)
	}
}

func TestRefusedRequestMeasuresNothing(t *testing.T) {
	c := testChecker(t, func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(429) })
	c.speedTest()
	if s := c.snapshot(); s.Down != 0 || s.Up != 0 || s.Protection != "unknown" {
		t.Fatalf("%+v", s)
	}
}

// Closing the sheet must stop the transfer and leave the old run's result unsaid.
func TestCloseStopsTheTest(t *testing.T) {
	started, stopped := make(chan struct{}), make(chan struct{})
	c := testChecker(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/__down" {
			w.Write(make([]byte, 1000))
			w.(http.Flusher).Flush()
			close(started)
			<-r.Context().Done()
			close(stopped)
		}
	})
	done := make(chan struct{})
	go func() { c.speedTest(); close(done) }()
	<-started
	c.close()
	for _, ch := range []chan struct{}{stopped, done} {
		select {
		case <-ch:
		case <-time.After(3 * time.Second):
			t.Fatal("still running after close")
		}
	}
	if s := c.snapshot(); s.Speed == "done" {
		t.Fatalf("%+v", s)
	}
}

// The real endpoints, on request only: it moves about 35 MB.
func TestLiveCheckEndpoints(t *testing.T) {
	if os.Getenv("SWEEP_LIVE_SPEED") == "" {
		t.Skip("set SWEEP_LIVE_SPEED=1 to run")
	}
	c := newChecker(nil)
	tr, down, up := c.trace(context.Background()), c.download(context.Background()), c.upload(context.Background())
	t.Logf("live: trace=%+v down=%.1f up=%.1f Mbps", tr, down, up)
	if tr == nil || down == 0 || up == 0 {
		t.Fail()
	}
}
