package main

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"
)

// monBody: what port 80 of a Pi made with monitoring says, with these numbers
func monBody(n ...uint32) string {
	s := strings.Repeat("0", 128-8*len(n))
	for _, v := range n {
		s += fmt.Sprintf("%08x", v)
	}
	return "k15 " + s + "\n"
}

// the numbers at the end of what port 80 says, and what is made of two readings
func TestMonNumbers(t *testing.T) {
	// (as the Pi 4 said them: 4 processors, up 921 s, 50.111 C, nothing from the firmware)
	n, ok := monNumbersOf([]byte("k15 000000000000000000000000000000000000000000000004000003990000c3bf0000000000000000000000000000000000000000000000000000000000000000\n"))
	if !ok || n[monCPUs] != 4 || n[monUp] != 921 || n[monTemp] != 50111 || n[monThr] != 0 || n[monLost] != 0 {
		t.Fatalf("%v %v", ok, n)
	}
	for _, body := range []string{"", "k15 " + strings.Repeat("0", 127) + "\n", "k15 " + strings.Repeat("0", 128), monBody(1) + "more",
		"k15 " + strings.Repeat("G", 128) + "\n"} {
		if _, ok := monNumbersOf([]byte(body)); ok {
			t.Errorf("numbers in %q", body)
		}
	}

	idle := uint32(263672) // ten seconds' naps of a processor with nothing to do
	a := [monNumbers]uint32{4, 100, 41500, 0, 0xffffff00, 5, 5, 5, 1000, 2000, 3}
	b := [monNumbers]uint32{4, 110, 42250, 0x50000, 0xffffff00 + idle, 5 + idle/2, 5, 5 + 2*idle, 1250, 2020, 3}
	m := monOf(b, &a)
	want := &Mon{Up: 110, Temp: 42.25, Firmware: "too little voltage, throttled", Earlier: true, Lost: 3, Rates: true, Over: 10,
		Busy: []int{0, 50, 100, 0}, HS: 25, Req: 2}
	if !reflect.DeepEqual(m, want) {
		t.Errorf("two readings:\n %+v\n %+v", m, want)
	}
	// one reading, or a Pi that started again between the two: no rates
	for _, before := range []*[monNumbers]uint32{nil, &b} {
		if m := monOf(a, before); m.Rates || m.Busy != nil || m.Up != 100 || m.Temp != 41.5 || m.Firmware != "" {
			t.Errorf("no rates: %+v", m)
		}
	}
	// the firmware: what it says now comes before what it said earlier; none of it without a temperature
	if says, earlier := monFirmware(0x50005 | 2); says != "too little voltage, the clock capped, throttled" || earlier {
		t.Errorf("%q %v", says, earlier)
	}
	if m := monOf([monNumbers]uint32{1, 5, 0, 0xf}, nil); m.Firmware != "" || m.Temp != 0 {
		t.Errorf("no temperature: %+v", m)
	}
	// (a machine with more processors than the line has places for)
	if m := monOf([monNumbers]uint32{8, 9}, &[monNumbers]uint32{8, 8}); len(m.Busy) != 4 {
		t.Errorf("%+v", m)
	}
}

// readMon: a k15 with the line is read twice the first time, once after; anything else says nothing
func TestReadMon(t *testing.T) {
	gap := monGap
	monGap = 10 * time.Millisecond
	defer func() { monGap = gap }()
	up, asked, server, line := uint32(50), 0, "k15", true
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked++
		up += 2
		w.Header().Set("Server", server)
		w.Header().Set("Location", "https://pi.test/")
		w.WriteHeader(301)
		if line {
			fmt.Fprint(w, monBody(2, up, 39400, 0, 26367*up, 26367*up/2, 0, 0, 10*up, 30*up, 0))
		}
	}))
	defer srv.Close()
	ctx, at := context.Background(), strings.TrimPrefix(srv.URL, "http://")
	m := readMon(ctx, "pi.test", at)
	if m == nil || asked != 2 || !m.Rates || m.Over != 2 || !reflect.DeepEqual(m.Busy, []int{0, 50}) || m.HS != 10 || m.Req != 30 || m.Temp != 39.4 {
		t.Fatalf("the first time (asked %d times): %+v", asked, m)
	}
	// (the reading kept is the first of the two: the next rates are from there)
	if m := readMon(ctx, "pi.test", at); m == nil || asked != 3 || m.Over != 4 || m.HS != 10 {
		t.Fatalf("the second time (asked %d times): %+v", asked, m)
	}
	line = false
	if m := readMon(ctx, "pi.test", at); m != nil {
		t.Errorf("no line: %+v", m)
	}
	line, server = true, "nginx"
	if m := readMon(ctx, "pi.test", at); m != nil {
		t.Errorf("not k15: %+v", m)
	}
}

// Whatever answers on a Pi's port 80 is read: anything on the network can stand there. Of
// any bytes: no panic; numbers only from a line that is one; and what is made of them is
// what the page can show (percent from 0 to 100, of four processors at most, rates that are
// numbers and not below zero, JSON).
func FuzzMon(f *testing.F) {
	f.Add([]byte(monBody(4, 921, 50111, 0, 1, 2, 3, 4, 5, 6, 7)), []byte(monBody(4, 900, 50000)))
	f.Add([]byte(monBody(0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0, 0, 0, 0xffffffff, 0xffffffff, 0xffffffff)), []byte(monBody(0, 0)))
	f.Add([]byte(monBody(0, 1)), []byte(monBody(9, 0, 1, 0xf000f)))
	f.Add([]byte("k15 \n"), []byte(""))
	f.Add([]byte("HTTP/1.1 301 Moved Permanently\r\n\r\nk15 "+strings.Repeat("f", 128)+"\n"), []byte("k15 "+strings.Repeat("0", 129)+"\n"))
	f.Fuzz(func(t *testing.T, body, earlier []byte) {
		n, ok := monNumbersOf(body)
		if ok != (len(body) >= 133 && body[len(body)-1] == '\n' && string(body[len(body)-133:len(body)-129]) == "k15 " &&
			strings.Trim(string(body[len(body)-129:len(body)-1]), "0123456789abcdef") == "") {
			t.Fatalf("numbers %v of %q", ok, body)
		}
		if !ok {
			return
		}
		before, had := monNumbersOf(earlier)
		for _, m := range []*Mon{monOf(n, nil), monOf(n, &before), monOf(before, &n)} {
			if _, err := json.Marshal(m); err != nil {
				t.Fatalf("%+v: %v", m, err)
			}
			if len(m.Busy) > 4 || m.HS < 0 || m.Req < 0 || math.IsNaN(m.HS+m.Req+m.Temp) || math.IsInf(m.HS+m.Req+m.Temp, 0) || m.Temp < 0 ||
				m.Rates != (m.Over > 0) || !m.Rates && (m.Busy != nil || m.HS != 0 || m.Req != 0) {
				t.Fatalf("%+v", m)
			}
			for _, b := range m.Busy {
				if b < 0 || b > 100 {
					t.Fatalf("%+v", m)
				}
			}
			if (m.Firmware == "") != (m.Temp == 0 || m.Firmware == "" && !m.Earlier) || m.Earlier && m.Firmware == "" {
				t.Fatalf("the firmware: %+v", m)
			}
		}
		_ = had
	})
}
