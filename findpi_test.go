package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"testing"
)

func TestBlock256(t *testing.T) {
	got := block256(netip.MustParseAddr("192.168.1.105"), netip.MustParsePrefix("192.168.1.105/24"))
	if len(got) != 253 || got[0].String() != "192.168.1.1" || got[len(got)-1].String() != "192.168.1.254" {
		t.Fatalf("%d addresses, %v … %v", len(got), got[0], got[len(got)-1])
	}
	if slices.Contains(got, netip.MustParseAddr("192.168.1.105")) {
		t.Fatal("this machine's own address is looked at")
	}
	// a /25: only its half of the block
	got = block256(netip.MustParseAddr("10.0.0.130"), netip.MustParsePrefix("10.0.0.130/25"))
	if got[0].String() != "10.0.0.129" || got[len(got)-1].String() != "10.0.0.254" {
		t.Fatalf("a /25: %v … %v", got[0], got[len(got)-1])
	}
}

func TestFindK15(t *testing.T) {
	k15 := map[string]bool{"10.0.0.7": true, "10.0.0.3": true}
	var addrs []string
	for _, a := range block256(netip.MustParseAddr("10.0.0.1"), netip.MustParsePrefix("10.0.0.1/24")) {
		addrs = append(addrs, a.String())
	}
	got := findK15(context.Background(), addrs, func(_ context.Context, a string) bool { return k15[a] })
	if !slices.Equal(got, []string{"10.0.0.3", "10.0.0.7"}) {
		t.Fatalf("found %v", got)
	}
}

// k15 is told from another server by its Server header, also in a redirect (port 80 sends
// visitors to https://), which is not followed
func TestAnswersK15(t *testing.T) {
	for _, c := range []struct {
		server string
		code   int
		want   bool
	}{{"k15", 301, true}, {"k15", 200, true}, {"nginx", 200, false}, {"", 404, false}} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodHead {
				t.Errorf("asked with %s", r.Method)
			}
			if c.server != "" {
				w.Header().Set("Server", c.server)
			}
			if c.code == 301 {
				w.Header().Set("Location", "https://192.0.2.1/")
			}
			w.WriteHeader(c.code)
		}))
		if got := answersK15(context.Background(), srv.URL+"/"); got != c.want {
			t.Errorf("Server: %q, %d: %v", c.server, c.code, got)
		}
		srv.Close()
	}
}
