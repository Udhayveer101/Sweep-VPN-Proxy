package main

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// "Am I protected?" and the speed test behind the home screen's "Check
// connection" link (ConnectionCheck.swift). Display only: nothing here is
// stored, logged, or fed into server choice.

const (
	checkBase     = "https://speed.cloudflare.com"
	checkDown     = 25_000_000
	checkUp       = 10_000_000
	checkTimeout  = 10 * time.Second
	checkConnWait = 2 * time.Second // connecting, on top of the transfer's own time
)

// checkState is what ui.html renders for the sheet.
type checkState struct {
	Protection string  `json:"protection"` // "" | checking | on | off | unknown
	Country    string  `json:"country"`
	Speed      string  `json:"speed"` // "" | download | upload | done
	Down       float64 `json:"down"`  // Mbps; 0 is not measured
	Up         float64 `json:"up"`
	Label      string  `json:"label"`
}

type trace struct {
	warp    bool
	country string
}

// parseTrace reads /cdn-cgi/trace. Without a warp= line there is no answer,
// which is not the same as "off".
func parseTrace(text string) *trace {
	fields := map[string]string{}
	for _, line := range strings.Split(text, "\n") {
		if k, v, ok := strings.Cut(strings.TrimSpace(line), "="); ok {
			fields[k] = v
		}
	}
	warp, ok := fields["warp"]
	if !ok {
		return nil
	}
	// "plus" is a WARP+ account.
	return &trace{warp: warp == "on" || warp == "plus", country: fields["loc"]}
}

// speedLabel is what a result may be called, from the check before and after.
func speedLabel(before, after *trace) string {
	switch {
	case before == nil || after == nil:
		return "Couldn't check whether the VPN was on."
	case before.warp != after.warp:
		return "The connection changed during the test. Run it again."
	case after.warp:
		return "Measured with VPN"
	}
	return "Measured without VPN"
}

func mbps(n int64, d time.Duration) float64 {
	if n <= 0 || d <= 0 {
		return 0
	}
	return float64(n) * 8 / d.Seconds() / 1e6
}

// checkClient is held to IPv4: on a network with IPv6 that traffic leaves
// outside the tunnel, and the answer would not be about the VPN.
func checkClient() *http.Client {
	dialer := &net.Dialer{}
	return &http.Client{Transport: &http.Transport{
		Proxy:             nil,
		DisableKeepAlives: true, // never reuse a connection from before a connect
		DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
			return dialer.DialContext(ctx, "tcp4", addr)
		},
	}}
}

type checker struct {
	base       string // checkBase, or a test server
	down, up   int
	timeout    time.Duration
	changed    func()
	mu         sync.Mutex
	state      checkState
	cancel     context.CancelFunc
	generation int
}

func newChecker(changed func()) *checker {
	return &checker{base: checkBase, down: checkDown, up: checkUp, timeout: checkTimeout, changed: changed}
}

func (c *checker) snapshot() checkState {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.state
}

// begin cancels whatever was running and returns the new run's context.
func (c *checker) begin() (context.Context, int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.cancel != nil {
		c.cancel()
	}
	ctx, cancel := context.WithCancel(context.Background())
	c.cancel = cancel
	c.generation++
	return ctx, c.generation
}

// set applies an update unless a newer run or close has replaced this one.
func (c *checker) set(run int, f func(*checkState)) bool {
	c.mu.Lock()
	ok := run == c.generation
	if ok {
		f(&c.state)
	}
	c.mu.Unlock()
	if ok && c.changed != nil {
		c.changed()
	}
	return ok
}

func setProtection(s *checkState, t *trace) {
	switch {
	case t == nil:
		s.Protection, s.Country = "unknown", ""
	case t.warp:
		s.Protection, s.Country = "on", t.country
	default:
		s.Protection, s.Country = "off", t.country
	}
}

// open is the sheet appearing: the check alone, about 1 KB.
func (c *checker) open() {
	ctx, run := c.begin()
	c.set(run, func(s *checkState) { *s = checkState{Protection: "checking"} })
	t := c.trace(ctx)
	c.set(run, func(s *checkState) { setProtection(s, t) })
}

// close stops the transfer too: a test left running keeps a game stuttering.
func (c *checker) close() {
	c.begin()
}

func (c *checker) speedTest() {
	ctx, run := c.begin()
	c.set(run, func(s *checkState) { s.Speed, s.Down, s.Up, s.Label = "download", 0, 0, "" })
	before := c.trace(ctx)
	down := c.download(ctx)
	if !c.set(run, func(s *checkState) { s.Speed, s.Down = "upload", down }) {
		return
	}
	up := c.upload(ctx)
	after := c.trace(ctx)
	c.set(run, func(s *checkState) {
		setProtection(s, after)
		s.Speed, s.Up = "done", up
		if down == 0 && up == 0 {
			s.Label = "The speed test could not run. Check your internet and try again."
		} else {
			s.Label = speedLabel(before, after)
		}
	})
}

// send does one request under the time limit. The limit running out mid
// transfer is not an error to the callers, which count what moved.
func (c *checker) send(ctx context.Context, method, path string, body io.Reader, length int64) (*http.Response, context.CancelFunc, error) {
	ctx, cancel := context.WithTimeout(ctx, c.timeout+checkConnWait)
	req, err := http.NewRequestWithContext(ctx, method, c.base+path, body)
	if err != nil {
		cancel()
		return nil, nil, err
	}
	req.ContentLength = length
	req.Header.Set("User-Agent", "SweepVPN")
	resp, err := checkClient().Do(req)
	if err == nil && resp.StatusCode != http.StatusOK {
		resp.Body.Close()
		err = errors.New(resp.Status)
	}
	if err != nil {
		cancel()
		return nil, nil, err
	}
	return resp, cancel, nil
}

func (c *checker) trace(ctx context.Context) *trace {
	resp, cancel, err := c.send(ctx, "GET", "/cdn-cgi/trace", nil, 0)
	if err != nil {
		return nil
	}
	defer cancel()
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if err != nil {
		return nil
	}
	return parseTrace(string(b))
}

func (c *checker) download(ctx context.Context) float64 {
	resp, cancel, err := c.send(ctx, "GET", "/__down?bytes="+strconv.Itoa(c.down), nil, 0)
	if err != nil {
		return 0
	}
	defer cancel()
	defer resp.Body.Close()
	start := time.Now()
	stop := time.AfterFunc(c.timeout, cancel)
	defer stop.Stop()
	n, _ := io.Copy(io.Discard, resp.Body)
	return mbps(n, time.Since(start))
}

// zeros is the upload body, counting what the transport has taken.
type zeros struct {
	left int
	read atomic.Int64
	at   atomic.Int64 // when the first byte was taken, UnixNano
}

func (z *zeros) Read(p []byte) (int, error) {
	if z.left == 0 {
		return 0, io.EOF
	}
	z.at.CompareAndSwap(0, time.Now().UnixNano())
	n := min(len(p), z.left)
	clear(p[:n])
	z.left -= n
	z.read.Add(int64(n))
	return n, nil
}

func (c *checker) upload(ctx context.Context) float64 {
	body := &zeros{left: c.up}
	timed, stop := context.WithTimeout(ctx, c.timeout)
	defer stop()
	resp, cancel, err := c.send(timed, "POST", "/__up", body, int64(c.up))
	if err != nil {
		// Out of time: count what was handed over. Refused or unreachable
		// measures nothing.
		if !errors.Is(timed.Err(), context.DeadlineExceeded) || ctx.Err() != nil {
			return 0
		}
	} else {
		resp.Body.Close()
		cancel()
	}
	first := body.at.Load()
	if first == 0 {
		return 0
	}
	return mbps(body.read.Load(), time.Since(time.Unix(0, first)))
}
