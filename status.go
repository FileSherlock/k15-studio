package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"
)

// Your sites, and whether they answer: the published ones (published.json) and the Pis a
// card was written for here (pis.json). While the page is open it asks every minute
// (/api/status); nothing is asked when it is closed, and nothing is sent anywhere but to
// the sites themselves. A Pi made with monitoring is also asked on port 80 what it is doing
// (mon.go).

// A Pi a card was written for
type PiSite struct {
	Name  string          `json:"name"`
	Addr  string          `json:"addr"`           // its fixed address, or where it was found last
	DHCP  bool            `json:"dhcp,omitempty"` // its address is the router's: looked for when it is not where it was
	When  time.Time       `json:"when"`
	Build string          `json:"build"` // its build's folder: ca.pem, to check its certificate with
	Form  json.RawMessage `json:"form"`  // what the form said, to write a card again (see readForm)
}

func (st *Studio) pisPath() string { return filepath.Join(st.data, "pis.json") }

func (st *Studio) loadPis() []PiSite {
	var l []PiSite
	if b, err := os.ReadFile(st.pisPath()); err == nil {
		json.Unmarshal(b, &l)
	}
	return l
}

// keepPi puts p in the place of what was said of that Pi before (nil: nothing); edit, where
// it is given, changes what is kept instead
func (st *Studio) keepPi(name string, p *PiSite, edit func(*PiSite)) error {
	st.mu.Lock()
	defer st.mu.Unlock()
	l := st.loadPis()
	if edit != nil {
		for i := range l {
			if strings.EqualFold(l[i].Name, name) {
				edit(&l[i])
			}
		}
	} else {
		l = slices.DeleteFunc(l, func(o PiSite) bool { return strings.EqualFold(o.Name, name) })
		if p != nil {
			l = append(l, *p)
		}
	}
	slices.SortFunc(l, func(a, b PiSite) int { return strings.Compare(a.Name, b.Name) })
	b, err := json.MarshalIndent(l, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(st.pisPath(), append(b, '\n'), 0o600)
}

// apiForgetPi: a Pi is no longer in the list (nothing is done to it)
func (st *Studio) apiForgetPi(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Name string `json:"name"`
	}
	if err := readJSON(r, &in); err != nil {
		fail(w, http.StatusBadRequest, "bad request")
		return
	}
	if err := st.keepPi(in.Name, nil, nil); err != nil {
		fail(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

// A Status: how a site answered just now
type Status struct {
	Name  string    `json:"name"`
	Kind  string    `json:"kind"` // published, pi
	Up    bool      `json:"up"`
	MS    int64     `json:"ms,omitempty"`    // how long its answer took
	Addr  string    `json:"addr,omitempty"`  // a Pi: where it answered (or was looked for)
	Until time.Time `json:"until,omitzero"`  // its certificate's end, as it sent it
	Note  string    `json:"note,omitempty"`  // what is wrong, though it answers; or why it does not
	Moved bool      `json:"moved,omitempty"` // a Pi by DHCP: found at another address than before
	Mon   *Mon      `json:"mon,omitempty"`   // a Pi made with monitoring: what it says it is doing (mon.go)
}

var lastScan struct {
	sync.Mutex
	at time.Time
}

func (st *Studio) apiStatus(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	pub, pis := st.loadPublished(), st.loadPis()
	out := make([]Status, len(pub)+len(pis))
	var wg sync.WaitGroup
	for i, p := range pub {
		wg.Add(1)
		go func() { defer wg.Done(); out[i] = checkPublished(ctx, p) }()
	}
	for i, p := range pis {
		wg.Add(1)
		go func() {
			defer wg.Done()
			s := st.checkPi(ctx, p)
			if s.Up && s.Addr != "" { // (one made with monitoring says more on port 80: any other, nothing)
				s.Mon = readMon(ctx, p.Name, net.JoinHostPort(s.Addr, "80"))
			}
			out[len(pub)+i] = s
		}()
	}
	wg.Wait()
	writeJSON(w, http.StatusOK, map[string]any{"sites": out, "at": time.Now()})
}

// checkPublished: a HEAD / over HTTPS, the certificate as browsers check it (a test
// certificate is not, and is said to be one)
func checkPublished(ctx context.Context, p Published) Status {
	s := Status{Name: p.Name, Kind: "published"}
	s.Up, s.MS, s.Until, s.Note = askHTTPS(ctx, p.Name, net.JoinHostPort(p.Name, "443"), nil, p.Staging)
	return s
}

// checkPi: at its address, over HTTPS, checked with its own CA. A Pi by DHCP that is not
// there any more is looked for on this machine's network (once in two minutes at most),
// and where it is found is kept.
func (st *Studio) checkPi(ctx context.Context, p PiSite) Status {
	s := Status{Name: p.Name, Kind: "pi", Addr: p.Addr}
	roots := piRoots(p.Build)
	if p.Addr != "" {
		s.Up, s.MS, s.Until, s.Note = askHTTPS(ctx, p.Name, net.JoinHostPort(p.Addr, "443"), roots, false)
		if s.Up || !p.DHCP {
			return s
		}
	}
	if !p.DHCP {
		return s
	}
	lastScan.Lock()
	if time.Since(lastScan.at) < 2*time.Minute {
		lastScan.Unlock()
		return s
	}
	lastScan.at = time.Now()
	lastScan.Unlock()
	mine, pfx, err := lanIPv4()
	if err != nil {
		return s
	}
	var addrs []string
	for _, a := range block256(mine, pfx) {
		addrs = append(addrs, a.String())
	}
	for _, a := range findK15(ctx, addrs, isK15) {
		up, ms, until, note := askHTTPS(ctx, p.Name, net.JoinHostPort(a, "443"), roots, false)
		if !up || note != "" { // (another k15, of another site)
			continue
		}
		s = Status{Name: p.Name, Kind: "pi", Up: true, MS: ms, Addr: a, Until: until, Moved: a != p.Addr}
		st.keepPi(p.Name, nil, func(k *PiSite) { k.Addr = a })
		return s
	}
	return s
}

// piRoots: the private CA of a Pi's build, if it has one (nil: a certificate of the user's,
// which the system's roots check)
func piRoots(build string) *x509.CertPool {
	b, err := os.ReadFile(filepath.Join(build, "ca.pem"))
	if err != nil {
		return nil
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(b) {
		return nil
	}
	return pool
}

// askHTTPS: HEAD / of name, at addr, over TLS. Up: it answered at all (a certificate that is
// wrong is said in note, as is an answer that is not k15's)
func askHTTPS(ctx context.Context, name, addr string, roots *x509.CertPool, staging bool) (up bool, ms int64, until time.Time, note string) {
	var verifyErr error
	conf := &tls.Config{ServerName: name, InsecureSkipVerify: true, // (verified below, to say why not)
		VerifyConnection: func(cs tls.ConnectionState) error {
			// (an IP address as DNSName: x509 checks the certificate's IP addresses for it)
			opts := x509.VerifyOptions{DNSName: name, Roots: roots, Intermediates: x509.NewCertPool()}
			for _, c := range cs.PeerCertificates[1:] {
				opts.Intermediates.AddCert(c)
			}
			if _, err := cs.PeerCertificates[0].Verify(opts); err != nil {
				verifyErr = err
			}
			return nil // (it is said, and the site is asked all the same)
		}}
	if isIP(name) {
		conf.ServerName = ""
	}
	tr := &http.Transport{
		Proxy: nil,
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "tcp", addr)
		},
		TLSClientConfig:   conf,
		DisableKeepAlives: true,
	}
	defer tr.CloseIdleConnections()
	c := &http.Client{Transport: tr, Timeout: 6 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	req, err := http.NewRequestWithContext(ctx, http.MethodHead, "https://"+urlHost(name)+"/", nil)
	if err != nil {
		return false, 0, time.Time{}, err.Error()
	}
	t0 := time.Now()
	resp, err := c.Do(req)
	if err != nil {
		return false, 0, time.Time{}, shortNetErr(err)
	}
	resp.Body.Close()
	ms = time.Since(t0).Milliseconds()
	if resp.TLS != nil && len(resp.TLS.PeerCertificates) > 0 {
		until = resp.TLS.PeerCertificates[0].NotAfter
	}
	switch {
	case resp.Header.Get("Server") != "k15":
		note = "Something else answers there, not k15."
	case verifyErr != nil && staging:
		note = "A test certificate: browsers warn of it."
	case verifyErr != nil:
		note = "Its certificate is not good: " + verifyErr.Error() + "."
	}
	return true, ms, until, note
}

// shortNetErr: why a site did not answer, in a few words
func shortNetErr(err error) string {
	s := err.Error()
	switch {
	case strings.Contains(s, "refused"):
		return "Nothing listens there (connection refused)."
	case strings.Contains(s, "no such host"):
		return "Its name leads nowhere (DNS)."
	case strings.Contains(s, "timeout"), strings.Contains(s, "deadline"):
		return "No answer."
	case strings.Contains(s, "unreachable"), strings.Contains(s, "no route"):
		return "Not reachable from here."
	}
	return "It did not answer: " + s
}
