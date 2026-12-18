package main

import (
	"context"
	"io"
	"math"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

// What a Pi made with monitoring says it is doing (k15-arm's MON=1; its tools/mon.py is
// what this follows): such a system writes eleven numbers of 32 bits in hex over the end of
// what port 80 says to everyone, the last 88 digits of the line "k15 " and 128 digits. In
// order: processors that take frames, seconds since the last reset, the temperature in
// 1/1000 degrees (0: not said), what the firmware says of throttling, each of four
// processors' naps, TLS handshakes, requests answered, frames lost to a full ring. The Pi
// makes them anew once a second. Anyone who reaches port 80 reads them, and nothing signs
// them: they are what whoever answers there says.

// monNaps: a second's naps of a processor with nothing to do (k15-arm's start.s: the event
// stream's bit 10); what is missing of them between two readings it was at work
const monNaps = 54_000_000.0 / 2048

const (
	monCPUs = iota // the numbers, in the line's order
	monUp
	monTemp
	monThr
	monNap     // four of them
	monHS      = monNap + 4
	monReq     = monHS + 1
	monLost    = monReq + 1
	monNumbers = monLost + 1
)

var monLine = regexp.MustCompile(`k15 ([0-9a-f]{128})\n$`)

// monThrottle: the firmware's bits (now; 16 above each, since the Pi started)
var monThrottle = []string{"too little voltage", "the clock capped", "throttled", "at the soft temperature limit"}

// Mon: a Pi's numbers, as the page shows them
type Mon struct {
	Up       uint32  `json:"up"`                 // seconds since its last reset
	Temp     float64 `json:"temp,omitempty"`     // degrees C (0: the firmware has not said)
	Firmware string  `json:"firmware,omitempty"` // what the firmware complains of ("": nothing)
	Earlier  bool    `json:"earlier,omitempty"`  // none of that now: only since it started
	Lost     uint32  `json:"lost"`               // frames lost
	Rates    bool    `json:"rates,omitempty"`    // the rest is there: there was a reading before
	Over     uint32  `json:"over,omitempty"`     // the seconds between the two readings
	Busy     []int   `json:"busy,omitempty"`     // each processor, in percent
	HS       float64 `json:"hs"`                 // TLS handshakes a second
	Req      float64 `json:"req"`                // requests a second
}

// monNumbersOf: the eleven numbers of what port 80 said; false if it has no such line
func monNumbersOf(body []byte) (n [monNumbers]uint32, ok bool) {
	m := monLine.FindSubmatch(body)
	if m == nil {
		return n, false
	}
	d := m[1][len(m[1])-8*monNumbers:]
	for i := range n {
		v, err := strconv.ParseUint(string(d[8*i:8*i+8]), 16, 32)
		if err != nil {
			return n, false
		}
		n[i] = uint32(v)
	}
	return n, true
}

// monFirmware: what the firmware complains of now, else what it did since the Pi started
// (earlier true), else nothing
func monFirmware(thr uint32) (says string, earlier bool) {
	var now, was []string
	for b, name := range monThrottle {
		if thr>>b&1 != 0 {
			now = append(now, name)
		} else if thr>>(16+b)&1 != 0 {
			was = append(was, name)
		}
	}
	if len(now) > 0 {
		return strings.Join(now, ", "), false
	}
	return strings.Join(was, ", "), len(was) > 0
}

// monOf: what n says, and with before, a reading of that Pi some seconds earlier, the rates
// between the two. The seconds are the Pi's own: it counts them as it makes the numbers.
func monOf(n [monNumbers]uint32, before *[monNumbers]uint32) *Mon {
	m := &Mon{Up: n[monUp], Temp: float64(n[monTemp]) / 1000, Lost: n[monLost]}
	if n[monTemp] != 0 {
		m.Firmware, m.Earlier = monFirmware(n[monThr])
	}
	if before == nil || n[monUp] <= before[monUp] {
		return m
	}
	dt := float64(n[monUp] - before[monUp])
	m.Rates, m.Over = true, n[monUp]-before[monUp]
	for i := range min(n[monCPUs], 4) {
		naps := float64(n[monNap+i] - before[monNap+i]) // (they wrap at 32 bits, and so does this)
		m.Busy = append(m.Busy, int(math.Round(100*min(1, max(0, 1-naps/(monNaps*dt))))))
	}
	m.HS, m.Req = float64(n[monHS]-before[monHS])/dt, float64(n[monReq]-before[monReq])/dt
	return m
}

// askMon: GET / on port 80 at addr (host:port), and the numbers at the end of its answer
func askMon(ctx context.Context, addr string) (n [monNumbers]uint32, ok bool) {
	tr := &http.Transport{Proxy: nil, DisableKeepAlives: true}
	defer tr.CloseIdleConnections()
	c := &http.Client{Transport: tr, Timeout: 3 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+addr+"/", nil)
	if err != nil {
		return n, false
	}
	resp, err := c.Do(req)
	if err != nil {
		return n, false
	}
	defer resp.Body.Close()
	if resp.Header.Get("Server") != "k15" {
		return n, false
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<16))
	return monNumbersOf(body)
}

// the reading before, of each Pi (by its name): what the rates are counted from
var monBefore = struct {
	sync.Mutex
	of map[string][monNumbers]uint32
}{of: map[string][monNumbers]uint32{}}

// monGap: with no reading before (or one too old to say how busy the Pi is now), a second
// one is taken so long after the first
var monGap = 2 * time.Second

// readMon: the numbers of the Pi called name, whose port 80 is at addr, or nil if it says
// none there. The rates are those since the page asked last (a minute, mostly); the first
// time, since monGap ago.
func readMon(ctx context.Context, name, addr string) *Mon {
	n, ok := askMon(ctx, addr)
	if !ok {
		return nil
	}
	monBefore.Lock()
	before, had := monBefore.of[name]
	monBefore.of[name] = n
	monBefore.Unlock()
	if had && n[monUp] > before[monUp] && n[monUp]-before[monUp] <= 300 {
		return monOf(n, &before)
	}
	select {
	case <-ctx.Done():
		return monOf(n, nil)
	case <-time.After(monGap):
	}
	next, ok := askMon(ctx, addr)
	if !ok {
		return monOf(n, nil)
	}
	return monOf(next, &n) // (the reading kept is the first: the next rates are a whole minute's)
}
