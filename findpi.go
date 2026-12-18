package main

import (
	"context"
	"net"
	"net/http"
	"net/netip"
	"sort"
	"sync"
	"time"
)

// Find my Pi: once the card is in the Pi, the page asks here, every few seconds, whether it
// answers. k15 says "Server: k15" in every answer, on port 80 too (where it sends visitors
// to https://, or serves the front page), which needs no certificate to ask: so a plain
// HEAD / on port 80 tells a k15 from anything else.

// apiFindPi: ?addr=A asks A alone (a fixed address, or the site's name); ?scan=1 asks every
// address of this machine's network (its block of 256), for a Pi that got one by DHCP.
// {found: [addresses that answer as k15]}
func (st *Studio) apiFindPi(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 6*time.Second)
	defer cancel()
	var addrs []string
	if a := r.URL.Query().Get("addr"); a != "" {
		if !validName(a) {
			fail(w, http.StatusBadRequest, "not an address")
			return
		}
		addrs = []string{a}
	} else if r.URL.Query().Get("scan") == "1" {
		mine, pfx, err := lanIPv4()
		if err != nil {
			writeJSON(w, http.StatusOK, map[string]any{"found": []string{}, "none": "This machine is on no home network that k15-studio can look through."})
			return
		}
		for _, a := range block256(mine, pfx) {
			addrs = append(addrs, a.String())
		}
	} else {
		fail(w, http.StatusBadRequest, "addr or scan")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"found": findK15(ctx, addrs, isK15)})
}

// block256: the addresses of the block of 256 this machine is in (of its network), but its
// own, the network's and its broadcast address
func block256(mine netip.Addr, pfx netip.Prefix) []netip.Addr {
	m := mine.As4()
	var out []netip.Addr
	for i := 1; i < 255; i++ {
		a := netip.AddrFrom4([4]byte{m[0], m[1], m[2], byte(i)})
		if a != mine && pfx.Contains(a) && a != pfx.Masked().Addr() {
			out = append(out, a)
		}
	}
	return out
}

// findK15: of the addresses, those that answer as k15 (all at once: one that is not there
// takes the dial's whole timeout, and a network is 254 of them)
func findK15(ctx context.Context, addrs []string, k15 func(context.Context, string) bool) []string {
	found := []string{}
	var mu sync.Mutex
	var wg sync.WaitGroup
	sem := make(chan struct{}, 256)
	for _, a := range addrs {
		wg.Add(1)
		go func() {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
			case <-ctx.Done():
				return
			}
			defer func() { <-sem }()
			if k15(ctx, a) {
				mu.Lock()
				found = append(found, a)
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	sort.Strings(found)
	return found
}

var probe = &http.Client{
	Timeout:       1500 * time.Millisecond,
	CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	Transport: &http.Transport{
		Proxy:             nil, // (a proxy would answer for the Pi)
		DialContext:       (&net.Dialer{Timeout: 1200 * time.Millisecond}).DialContext,
		DisableKeepAlives: true,
	},
}

// isK15: a HEAD / on port 80 of a is answered with Server: k15
func isK15(ctx context.Context, a string) bool { return answersK15(ctx, "http://"+urlHost(a)+"/") }

func answersK15(ctx context.Context, url string) bool {
	req, err := http.NewRequestWithContext(ctx, http.MethodHead, url, nil)
	if err != nil {
		return false
	}
	resp, err := probe.Do(req)
	if err != nil {
		return false
	}
	resp.Body.Close()
	return resp.Header.Get("Server") == "k15"
}
