package main

import (
	"context"
	"crypto/x509"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// how a site is said to answer: k15 with a good certificate, a test one, one that is not
// good, something else than k15, and nothing at all
func TestAskHTTPS(t *testing.T) {
	server := "k15"
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", server)
		w.WriteHeader(301)
	}))
	defer srv.Close()
	addr := strings.TrimPrefix(srv.URL, "https://")
	ours := x509.NewCertPool()
	ours.AddCert(srv.Certificate())
	ctx := context.Background()

	up, ms, until, note := askHTTPS(ctx, "example.com", addr, ours, false)
	if !up || note != "" || ms < 0 || !until.Equal(srv.Certificate().NotAfter) {
		t.Fatalf("its own CA: up %v, note %q, until %v", up, note, until)
	}
	if up, _, _, note := askHTTPS(ctx, "127.0.0.1", addr, ours, false); !up || note != "" {
		t.Fatalf("by its IP address: up %v, note %q", up, note)
	}
	if up, _, _, note := askHTTPS(ctx, "example.com", addr, nil, false); !up || !strings.HasPrefix(note, "Its certificate is not good") {
		t.Fatalf("the system's roots: up %v, note %q", up, note)
	}
	if _, _, _, note := askHTTPS(ctx, "example.com", addr, nil, true); note != "A test certificate: browsers warn of it." {
		t.Fatalf("a test certificate: note %q", note)
	}
	if _, _, _, note := askHTTPS(ctx, "other.test", addr, ours, false); !strings.HasPrefix(note, "Its certificate is not good") {
		t.Fatalf("another name: note %q", note)
	}
	server = "nginx"
	if _, _, _, note := askHTTPS(ctx, "example.com", addr, ours, false); note != "Something else answers there, not k15." {
		t.Fatalf("not k15: note %q", note)
	}
	srv.Close()
	if up, _, _, note := askHTTPS(ctx, "example.com", addr, ours, false); up || note == "" {
		t.Fatalf("nothing there: up %v, note %q", up, note)
	}
}

func TestKeepPi(t *testing.T) {
	st := &Studio{data: t.TempDir()}
	st.keepPi("b.test", &PiSite{Name: "b.test", Addr: "10.0.0.2"}, nil)
	st.keepPi("a.test", &PiSite{Name: "a.test", DHCP: true}, nil)
	st.keepPi("a.test", nil, func(p *PiSite) { p.Addr = "10.0.0.9" })
	l := st.loadPis()
	if len(l) != 2 || l[0].Name != "a.test" || l[0].Addr != "10.0.0.9" || !l[0].DHCP || l[1].Addr != "10.0.0.2" {
		t.Fatalf("%+v", l)
	}
	st.keepPi("B.TEST", nil, nil)
	if l := st.loadPis(); len(l) != 1 {
		t.Fatalf("not removed: %+v", l)
	}
}
