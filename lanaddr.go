package main

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strings"
	"sync"
	"time"
)

// A Pi at home is simplest with an address of its own (a certificate is for a name, and what
// DHCP gives is known only once it runs): the page asks for one, on this machine's network,
// that nothing answers on now.

// apiLANAddr: {ip, net, mine}, or {} where this machine is on no private IPv4 network, or
// every address looked at answers.
func (st *Studio) apiLANAddr(w http.ResponseWriter, r *http.Request) {
	mine, pfx, err := lanIPv4()
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	ip, ok := freeAddr(ctx, mine, pfx, answers)
	if !ok {
		writeJSON(w, http.StatusOK, map[string]any{})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ip": ip.String(), "net": pfx.Masked().String(), "mine": mine.String()})
}

// lanIPv4: this machine's address on the network its default route leaves by (a UDP socket
// "connected" to a documentation address: nothing is sent), and that network; private only.
func lanIPv4() (netip.Addr, netip.Prefix, error) {
	c, err := net.Dial("udp4", "192.0.2.1:9")
	if err != nil {
		return netip.Addr{}, netip.Prefix{}, err
	}
	local := c.LocalAddr().(*net.UDPAddr).AddrPort().Addr().Unmap()
	c.Close()
	if !local.IsPrivate() {
		return netip.Addr{}, netip.Prefix{}, errors.New("not a private network")
	}
	ifs, err := net.Interfaces()
	if err != nil {
		return netip.Addr{}, netip.Prefix{}, err
	}
	for _, i := range ifs {
		addrs, _ := i.Addrs()
		for _, a := range addrs {
			n, ok := a.(*net.IPNet)
			if !ok {
				continue
			}
			ip, _ := netip.AddrFromSlice(n.IP)
			if ip.Unmap() != local {
				continue
			}
			bits, _ := n.Mask.Size()
			if bits < 16 || bits > 30 {
				return netip.Addr{}, netip.Prefix{}, errors.New("a network of an unusual size")
			}
			return local, netip.PrefixFrom(local, bits), nil
		}
	}
	return netip.Addr{}, netip.Prefix{}, errors.New("no interface has it")
}

// candidates: where on the network to look, in order: .50 to .59 of the last octet's block,
// then .200 to .209 (below and above where routers commonly hand out addresses), each inside
// the network, neither its first nor its last, nor this machine's.
func candidates(mine netip.Addr, pfx netip.Prefix) []netip.Addr {
	base := pfx.Masked().Addr().As4()
	size := uint32(1) << (32 - pfx.Bits())
	start := uint32(base[0])<<24 | uint32(base[1])<<16 | uint32(base[2])<<8 | uint32(base[3])
	if size > 256 { // (a larger network: the block of 256 this machine is in)
		m := mine.As4()
		start = uint32(m[0])<<24 | uint32(m[1])<<16 | uint32(m[2])<<8
		size = 256
	}
	var out []netip.Addr
	for _, off := range []uint32{50, 51, 52, 53, 54, 55, 56, 57, 58, 59, 200, 201, 202, 203, 204, 205, 206, 207, 208, 209} {
		if off >= size-1 {
			continue
		}
		v := start + off
		a := netip.AddrFrom4([4]byte{byte(v >> 24), byte(v >> 16), byte(v >> 8), byte(v)})
		if a != mine && pfx.Contains(a) && a != pfx.Masked().Addr() {
			out = append(out, a)
		}
	}
	return out
}

// freeAddr: the first candidate that does not answer (asked of all at once).
func freeAddr(ctx context.Context, mine netip.Addr, pfx netip.Prefix, answer func(context.Context, netip.Addr) bool) (netip.Addr, bool) {
	cs := candidates(mine, pfx)
	taken := make([]bool, len(cs))
	var wg sync.WaitGroup
	for i, a := range cs {
		wg.Add(1)
		go func() { defer wg.Done(); taken[i] = answer(ctx, a) }()
	}
	wg.Wait()
	if ctx.Err() != nil {
		return netip.Addr{}, false
	}
	for i, a := range cs {
		if !taken[i] {
			return a, true
		}
	}
	return netip.Addr{}, false
}

// answers: whether a machine is at a: one that refuses a connection is there as much as one
// that takes it; and (Linux) one that answered the ARP request the attempts made, even if
// its ports are closed to us.
func answers(ctx context.Context, a netip.Addr) bool {
	var d net.Dialer
	cctx, cancel := context.WithTimeout(ctx, 800*time.Millisecond)
	defer cancel()
	for _, port := range []string{"443", "80", "22"} {
		c, err := d.DialContext(cctx, "tcp4", net.JoinHostPort(a.String(), port))
		if err == nil {
			c.Close()
			return true
		}
		if isRefused(err) {
			return true
		}
		if cctx.Err() != nil {
			break
		}
	}
	return inARP(a)
}

func isRefused(err error) bool {
	return strings.Contains(err.Error(), "refused") || strings.Contains(err.Error(), "reset by peer")
}

// inARP: /proc/net/arp has a's hardware address (flags 0x2: complete). Elsewhere: false.
func inARP(a netip.Addr) bool {
	b, err := os.ReadFile("/proc/net/arp")
	if err != nil {
		return false
	}
	for _, line := range strings.Split(string(b), "\n")[1:] {
		f := strings.Fields(line)
		if len(f) >= 4 && f[0] == a.String() && f[2] == "0x2" && f[3] != "00:00:00:00:00:00" {
			return true
		}
	}
	return false
}
