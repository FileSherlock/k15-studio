package k15

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io"
	"log"
	"math/big"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

func readFile(t testing.TB, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// identityBytes: the disk's last 64 KiB as idPut writes them (zeros after the text)
func identityBytes(parts ...[]byte) []byte {
	b := []byte("k15 identity\n")
	for _, p := range parts {
		b = append(b, p...)
	}
	return append(b, make([]byte, 65536-len(b))...)
}

// What the far side sends counts as an identity only when its key is the certificate's:
// not a certificate where the key should be, not another identity's key, not text that
// was not written as one
func TestIDSplit(t *testing.T) {
	dir := t.TempDir()
	a, b := filepath.Join(dir, "a"), filepath.Join(dir, "b")
	for _, d := range []string{a, b} {
		if err := makeIdentity(d, []string{"site.test"}); err != nil {
			t.Fatal(err)
		}
	}
	keyA, pemA := readFile(t, filepath.Join(a, "server.key")), readFile(t, filepath.Join(a, "server.pem"))
	keyB := readFile(t, filepath.Join(b, "server.key"))
	out := filepath.Join(dir, "out")

	if !idSplit(identityBytes(keyA, pemA, []byte("# ca\n"), pemA), out) {
		t.Fatal("a key and its certificate are not taken")
	}
	for _, f := range []string{"server.key", "server.pem", "ca.pem"} {
		fi, err := os.Stat(filepath.Join(out, f))
		if err != nil {
			t.Fatal(err)
		}
		if fi.Mode().Perm() != 0o600 {
			t.Errorf("%s: %v", f, fi.Mode().Perm())
		}
	}
	if got := readFile(t, filepath.Join(out, "server.key")); !bytes.Equal(got, keyA) {
		t.Errorf("the key comes out as %q", got)
	}

	for what, data := range map[string][]byte{
		"another identity's key":                  identityBytes(keyB, pemA),
		"the certificate where the key should be": identityBytes(pemA, pemA),
		"no key":               identityBytes(pemA),
		"no certificate":       identityBytes(keyA),
		"lines that end in CR": bytes.ReplaceAll(identityBytes(keyA, pemA), []byte("\n"), []byte("\r\n")),
		"no first line":        append(append(append([]byte{}, keyA...), pemA...), make([]byte, 1000)...),
		"nothing":              make([]byte, 65536),
	} {
		if idSplit(data, out) {
			t.Errorf("%s is taken for an identity", what)
		}
	}
	// (and nothing of the identity before is left there to be taken for it)
	if _, err := os.Stat(filepath.Join(out, "ca.pem")); err == nil {
		t.Error("ca.pem of the identity before is still there")
	}
}

// A new key, and a request for its certificate that holds the names, as said
func TestKeyNew(t *testing.T) {
	long := strings.Repeat("a", 60) + ".site.test" // (70 characters: no common name)
	for _, names := range [][]string{{"site.test", "www.site.test", "192.0.2.1"}, {long, "site.test"}} {
		dir := t.TempDir()
		said, err := keyNew(dir, names)
		if err != nil {
			t.Fatal(err)
		}
		var want []string
		for _, n := range names {
			if strings.HasPrefix(n, "192.") {
				want = append(want, "IP:"+n)
			} else {
				want = append(want, "DNS:"+n)
			}
		}
		if said != strings.Join(want, ",") {
			t.Errorf("said %s", said)
		}
		blk, _ := pem.Decode(readFile(t, filepath.Join(dir, "csr.pem")))
		csr, err := x509.ParseCertificateRequest(blk.Bytes)
		if err != nil {
			t.Fatal(err)
		}
		if err := csr.CheckSignature(); err != nil {
			t.Error(err)
		}
		cn := names[0]
		if len(cn) > 64 {
			cn = ""
		}
		if csr.Subject.CommonName != cn {
			t.Errorf("common name %q", csr.Subject.CommonName)
		}
		var got []string
		for _, n := range csr.DNSNames {
			got = append(got, "DNS:"+n)
		}
		for _, a := range csr.IPAddresses {
			got = append(got, "IP:"+a.String())
		}
		slices.Sort(got)
		slices.Sort(want)
		if !slices.Equal(got, want) {
			t.Errorf("the request is for %v", got)
		}
		k, err := readKey(filepath.Join(dir, "server.key"))
		if err != nil {
			t.Fatal(err)
		}
		if !k.PublicKey.Equal(csr.PublicKey) {
			t.Error("the request is not for the key")
		}
		if fi, _ := os.Stat(filepath.Join(dir, "server.key")); fi.Mode().Perm() != 0o600 {
			t.Errorf("server.key: %v", fi.Mode().Perm())
		}
	}
}

// testCA: a certificate authority of the test's own, which it can make certificates with
type testCA struct {
	t    testing.TB
	key  *ecdsa.PrivateKey
	cert *x509.Certificate
	pool *x509.CertPool
}

var serial int64

func newTestCA(t testing.TB) *testCA {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test CA"},
		NotBefore: time.Now().AddDate(-1, 0, 0), NotAfter: time.Now().AddDate(1, 0, 0),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, _ := x509.ParseCertificate(der)
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	return &testCA{t, key, cert, pool}
}

// issue: a key and a certificate for names, from the CA, between the times given, into dir
// (server.key, server.pem: the certificate and the CA's)
func (ca *testCA) issue(dir string, names []string, from, to time.Time) *x509.Certificate {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	serial++
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(serial + 1), NotBefore: from, NotAfter: to,
		DNSNames: names, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, &key.PublicKey, ca.key)
	if err != nil {
		ca.t.Fatal(err)
	}
	kder, _ := x509.MarshalPKCS8PrivateKey(key)
	os.MkdirAll(dir, 0o700)
	write(ca.t, filepath.Join(dir, "server.key"), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kder}))
	write(ca.t, filepath.Join(dir, "server.pem"), append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.cert.Raw})...))
	c, _ := x509.ParseCertificate(der)
	return c
}

// trustOnly: while the test runs, the CA is the only one believed, and https is at port
func trustOnly(t testing.TB, ca *testCA, port string) {
	oldPort, oldPool := httpsPort, rootPool
	httpsPort, rootPool = port, func() (*x509.CertPool, error) { return ca.pool, nil }
	t.Cleanup(func() { httpsPort, rootPool = oldPort, oldPool })
}

// serveHTTPS: a site at 127.0.0.1:port with the identity in dir
func serveHTTPS(t testing.TB, dir, port string) {
	pair, err := tls.LoadX509KeyPair(filepath.Join(dir, "server.pem"), filepath.Join(dir, "server.key"))
	if err != nil {
		t.Fatal(err)
	}
	l, err := tls.Listen("tcp", "127.0.0.1:"+port, &tls.Config{Certificates: []tls.Certificate{pair}})
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("k15")) }),
		ErrorLog: log.New(io.Discard, "", 0)} // (the handshakes refused on purpose)
	go srv.Serve(l)
	t.Cleanup(func() { srv.Close() })
}

func TestLacksGoodFor(t *testing.T) {
	ca := newTestCA(t)
	dir := t.TempDir()
	c := ca.issue(dir, []string{"site.test", "*.site.test"}, time.Now().Add(-time.Hour), time.Now().Add(10*24*time.Hour))
	if no := lacks(c, []string{"site.test", "www.site.test", "other.test", "a.b.site.test"}); !slices.Equal(no, []string{"other.test", "a.b.site.test"}) {
		t.Errorf("lacks %v", no)
	}
	if no := Lacks(filepath.Join(dir, "server.pem"), []string{"site.test", "other.test"}); !slices.Equal(no, []string{"other.test"}) {
		t.Errorf("Lacks %v", no)
	}
	if no := lacks(nil, []string{"site.test"}); len(no) != 1 {
		t.Error("no certificate is good for a name")
	}
	for days, want := range map[int]bool{0: true, 9: true, 11: false, 30: false} {
		if goodFor(c, days) != want {
			t.Errorf("a certificate with 10 days to go, good for %d: %v", days, !want)
		}
	}
	old := ca.issue(t.TempDir(), []string{"site.test"}, time.Now().Add(-48*time.Hour), time.Now().Add(-24*time.Hour))
	if goodFor(old, 0) {
		t.Error("a certificate that has ended is good for 0 days")
	}
}

// A certificate is believed when the CA stands behind it, the key proves it is the one it
// is about, and the site shows it (whether its time is over or not: what is asked is
// whose key it is)
func TestCertificates(t *testing.T) {
	ca := newTestCA(t)
	port := freePort(t)
	trustOnly(t, ca, port)
	dir := t.TempDir()
	good := ca.issue(filepath.Join(dir, "good"), []string{"site.test"}, time.Now().Add(-time.Hour), time.Now().Add(24*time.Hour))
	ca.issue(filepath.Join(dir, "other"), []string{"site.test"}, time.Now().Add(-time.Hour), time.Now().Add(24*time.Hour))
	ended := ca.issue(filepath.Join(dir, "ended"), []string{"site.test"}, time.Now().Add(-48*time.Hour), time.Now().Add(-24*time.Hour))
	chain, key, otherKey := filepath.Join(dir, "good", "server.pem"), filepath.Join(dir, "good", "server.key"), filepath.Join(dir, "other", "server.key")

	if !trusted(chain) || !came(key, chain, false) {
		t.Error("a certificate the CA stands behind, with its key, is not believed")
	}
	if came(otherKey, chain, false) || came(otherKey, chain, true) {
		t.Error("a certificate is taken with another key")
	}
	if !proves(key, good) || proves(otherKey, good) || proves(chain, good) {
		t.Error("proves")
	}
	nobody := newTestCA(t)
	nobody.issue(filepath.Join(dir, "self"), []string{"site.test"}, time.Now().Add(-time.Hour), time.Now().Add(24*time.Hour))
	selfChain, selfKey := filepath.Join(dir, "self", "server.pem"), filepath.Join(dir, "self", "server.key")
	if trusted(selfChain) || came(selfKey, selfChain, false) || !came(selfKey, selfChain, true) {
		t.Error("a certificate nobody believes: believed, or not taken with --staging")
	}

	ctx := context.Background()
	serveHTTPS(t, filepath.Join(dir, "ended"), port)
	c, err := liveCert(ctx, "127.0.0.1", "site.test")
	if err != nil || !bytes.Equal(c.Raw, ended.Raw) {
		t.Fatalf("the site's certificate, ended: %v", err)
	}
	if _, err := liveCert(ctx, "127.0.0.1", "other.test"); err == nil {
		t.Error("a certificate is taken for a name it is not for")
	}
	port2 := freePort(t)
	httpsPort = port2
	serveHTTPS(t, filepath.Join(dir, "self"), port2)
	if _, err := liveCert(ctx, "127.0.0.1", "site.test"); err == nil {
		t.Error("a certificate that nobody stands behind is taken")
	}
}

// logEnv: an Env that keeps what is said
type logEnv struct {
	mu    sync.Mutex
	lines []string
}

func (e *logEnv) Log(s string) {
	e.mu.Lock()
	e.lines = append(e.lines, s)
	e.mu.Unlock()
}
func (e *logEnv) Context() context.Context { return context.Background() }
func (e *logEnv) Exec(cmd *exec.Cmd) error { return cmd.Run() }

// up: a verified fetch of the site, and of its other names (or one that checks nothing,
// with --staging)
func TestUp(t *testing.T) {
	t.Parallel()
	ca := newTestCA(t)
	port := freePort(t)
	trustOnly(t, ca, port)
	dir := t.TempDir()
	ca.issue(dir, []string{"site.test", "www.site.test"}, time.Now().Add(-time.Hour), time.Now().Add(24*time.Hour))
	serveHTTPS(t, dir, port)
	e := &logEnv{}
	m := &machine{e: e, p: &Publish{}}
	if !up(m, "127.0.0.1", "site.test", false, []string{"www.site.test", "other.test"}) {
		t.Fatal("the site is not up")
	}
	all := strings.Join(e.lines, "\n")
	for _, want := range []string{"k15 is up: https://site.test/ (a verified fetch", "https://www.site.test/ too", "not as https://other.test/"} {
		if !strings.Contains(all, want) {
			t.Errorf("not said: %s\n%s", want, all)
		}
	}
	rootPool = func() (*x509.CertPool, error) { return x509.NewCertPool(), nil } // (nobody's believed)
	if !up(m, "127.0.0.1", "site.test", true, nil) {
		t.Error("with --staging, a site whose certificate nobody believes is not up")
	}
}

// ssh takes the known_hosts file as one, whatever its folder is called
func TestKnownHostsOpt(t *testing.T) {
	for path, want := range map[string]string{
		"/dev/shm/k15.1/known_hosts":      `UserKnownHostsFile="/dev/shm/k15.1/known_hosts"`,
		"/tmp/First Last/50% \"x\"/known": `UserKnownHostsFile="/tmp/First Last/50%% \"x\"/known"`,
	} {
		if got := knownHostsOpt(path); got != want {
			t.Errorf("%s: %s, not %s", path, got, want)
		}
	}
	ssh, err := exec.LookPath("ssh")
	if err != nil {
		t.Skip("no ssh")
	}
	// (ssh takes 32 names at most: of this one, unquoted, it would make 41)
	path := "/tmp/" + strings.Repeat("w ", 40) + "/50%/known"
	out, err := exec.Command(ssh, "-F", "none", "-G", "-o", knownHostsOpt(path), "host.test").CombinedOutput()
	if err != nil || !strings.Contains(string(out), "userknownhostsfile "+path+"\n") {
		t.Errorf("ssh -G: %v, without %q:\n%s", err, path, out)
	}
}
