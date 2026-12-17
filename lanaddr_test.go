package main

import (
	"context"
	"net/netip"
	"testing"
)

func TestLANCandidates(t *testing.T) {
	a := netip.MustParseAddr
	cases := []struct {
		mine, pfx   string
		first, last string
		n           int
	}{
		{"192.168.1.105", "192.168.1.105/24", "192.168.1.50", "192.168.1.209", 20},
		{"192.168.1.50", "192.168.1.50/24", "192.168.1.51", "192.168.1.209", 19},    // (not this machine's)
		{"10.0.7.9", "10.0.7.9/16", "10.0.7.50", "10.0.7.209", 20},                  // (its block of 256)
		{"192.168.1.130", "192.168.1.130/25", "192.168.1.178", "192.168.1.187", 10}, // (.128/25: .50 on is .178; .200 on is outside)
		{"192.168.1.5", "192.168.1.5/26", "192.168.1.50", "192.168.1.59", 10},
	}
	for _, c := range cases {
		got := candidates(a(c.mine), netip.MustParsePrefix(c.pfx))
		if len(got) != c.n || got[0] != a(c.first) || got[len(got)-1] != a(c.last) {
			t.Errorf("%s in %s: %v", c.mine, c.pfx, got)
		}
		p := netip.MustParsePrefix(c.pfx)
		for _, g := range got {
			if !p.Contains(g) || g == a(c.mine) || g == p.Masked().Addr() {
				t.Errorf("%s in %s: %s should not be a candidate", c.mine, c.pfx, g)
			}
		}
	}
}

func TestFreeAddr(t *testing.T) {
	mine, pfx := netip.MustParseAddr("192.168.1.105"), netip.MustParsePrefix("192.168.1.0/24")
	taken := map[string]bool{"192.168.1.50": true, "192.168.1.51": true}
	got, ok := freeAddr(context.Background(), mine, pfx, func(_ context.Context, a netip.Addr) bool { return taken[a.String()] })
	if !ok || got.String() != "192.168.1.52" {
		t.Errorf("got %v %v, want 192.168.1.52", got, ok)
	}
	_, ok = freeAddr(context.Background(), mine, pfx, func(context.Context, netip.Addr) bool { return true })
	if ok {
		t.Error("every one answers: none should be free")
	}
}
