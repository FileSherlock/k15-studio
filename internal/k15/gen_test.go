package k15

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// (gen.py writes the system's public part too, ec.inc, step.inc and curve.inc: in the systems
// built in, they are none of an image's)
var genFiles = []string{"ca.pem", "name", "conf.inc", "gen.inc", "regs.inc"}

// runGenPy: k15's tools/gen.py OUT, as make runs it
func runGenPy(t testing.TB, k15, out string, o GenOptions) {
	cmd := exec.Command("python3", "-B", filepath.Join(k15, "tools", "gen.py"), out)
	cmd.Dir = k15
	cmd.Env = append(os.Environ(), "CERT="+o.Cert, "NAME="+o.Name, "SAN="+strings.Join(o.SANs, " "), "KEYLESS=")
	if b, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("gen.py: %v\n%s", err, b)
	}
}

func TestGenAgainstPython(t *testing.T) {
	k15 := k15Checkout(t)
	dir := t.TempDir()
	made := filepath.Join(dir, "cert-made")
	os.MkdirAll(filepath.Join(dir, "first"), 0o700)
	ok, err := Gen(filepath.Join(dir, "first"), GenOptions{Cert: made, Name: "studio.test", SANs: []string{"www.studio.test", "192.0.2.7", "2001:db8::7", "*.wild.test"}})
	if err != nil || !ok {
		t.Fatalf("Gen made no identity: %v", err)
	}
	if _, err := Gen(filepath.Join(dir, "not-there"), GenOptions{Cert: made}); err == nil {
		t.Fatal("Gen into a folder that is not there")
	}
	cases := []GenOptions{
		{Cert: made, Name: "studio.test"},
		{Cert: made, Name: "x.wild.test"},  // covered by the wildcard: it is the name
		{Cert: made, Name: "other.test"},   // not in the certificate: its first name is
		{Cert: made, Name: "STUDIO.test."}, // (covers() lowers, and takes the dot away)
		{Cert: made},
	}
	for _, d := range []string{"cert", "cert-k15test", "cert-k15test2", "cert-real", "cert-redir", "cert-ln"} {
		if c := filepath.Join(k15, d); exists(filepath.Join(c, "server.key")) && exists(filepath.Join(c, "server.pem")) {
			cases = append(cases, GenOptions{Cert: c, Name: "k15priv.test"}, GenOptions{Cert: c, Name: "k2.test"}, GenOptions{Cert: c})
		}
	}
	for i, o := range cases {
		py, gout := filepath.Join(dir, "py", string(rune('a'+i))), filepath.Join(dir, "go", string(rune('a'+i)))
		os.MkdirAll(py, 0o700)
		os.MkdirAll(gout, 0o700)
		runGenPy(t, k15, py, o)
		if made, err := Gen(gout, o); err != nil || made {
			t.Fatalf("%v: Gen: %v (made %v)", o, err, made)
		}
		sameFiles(t, py, gout, genFiles...)
		if fi, err := os.Stat(filepath.Join(gout, "regs.inc")); err != nil || fi.Mode().Perm() != 0o600 {
			t.Errorf("regs.inc is not for its owner's eyes only: %v", fi.Mode())
		}
		name, _ := os.ReadFile(filepath.Join(gout, "name"))
		t.Logf("%s NAME=%q: name %q", filepath.Base(o.Cert), o.Name, name)
	}
}

// What gen.py's make_identity makes of the same key and the same serial number: the same
// certificates, byte for byte.
func TestIdentityAgainstPython(t *testing.T) {
	k15 := k15Checkout(t)
	dir := t.TempDir()
	defer func(f func(int) []byte) { urandom = f }(urandom)
	serial := []byte{0xde, 0xad, 0xbe, 0xef, 1, 2, 3, 4}
	urandom = func(n int) []byte { return serial[:n] }
	names := []string{"k15.test", "also.k15.test", "192.0.2.9", "2001:db8::9", "::ffff:192.0.2.10", "xn--bcher-kva.test"}
	gcert, pcert := filepath.Join(dir, "go"), filepath.Join(dir, "py")
	if err := makeIdentity(gcert, names); err != nil {
		t.Fatal(err)
	}
	script := `import sys, os
k15, key, out, serial = sys.argv[1:5]
sys.path.insert(0, k15 + "/tools")
import gen
from cryptography.hazmat.primitives import serialization
k = serialization.load_pem_private_key(open(key, "rb").read(), None)
gen.ec.generate_private_key = lambda curve: k
gen.os.urandom = lambda n: bytes.fromhex(serial)[:n]
gen.CERT = out
gen.make_identity(sys.argv[5:])
`
	args := append([]string{"-B", "-c", script, k15, filepath.Join(gcert, "server.key"), pcert, hex.EncodeToString(serial)}, names...)
	if b, err := exec.Command("python3", args...).CombinedOutput(); err != nil {
		t.Fatalf("make_identity: %v\n%s", err, b)
	}
	sameFiles(t, pcert, gcert, "server.pem", "ca.pem")
	// the key: the same key (how it is written is OpenSSL's business, and Go's)
	a, err1 := readKey(filepath.Join(pcert, "server.key"))
	b, err2 := readKey(filepath.Join(gcert, "server.key"))
	if err1 != nil || err2 != nil || !a.Equal(b) {
		t.Fatalf("the keys differ: %v %v", err1, err2)
	}
	if fi, _ := os.Stat(filepath.Join(gcert, "server.key")); fi.Mode().Perm() != 0o600 {
		t.Errorf("server.key: %v", fi.Mode())
	}
	// and openssl takes the chain: the leaf verifies under the CA
	if _, err := exec.LookPath("openssl"); err == nil {
		out, err := exec.Command("openssl", "verify", "-CAfile", filepath.Join(gcert, "ca.pem"), filepath.Join(gcert, "server.pem")).CombinedOutput()
		if err != nil {
			t.Errorf("openssl verify: %v: %s", err, out)
		}
	}
}

func TestParseCert(t *testing.T) {
	dir := t.TempDir()
	if err := makeIdentity(dir, []string{"a.test", "192.0.2.1", "2001:db8::1"}); err != nil {
		t.Fatal(err)
	}
	chain, err := readChain(filepath.Join(dir, "server.pem"))
	if err != nil || len(chain) != 1 {
		t.Fatal(err)
	}
	if got := strings.Join(chain[0].names, " "); got != "a.test 192.0.2.1 2001:db8::1" {
		t.Errorf("names: %q", got)
	}
	ca, _ := readChain(filepath.Join(dir, "ca.pem"))
	if !sameName(chain[0].issuer, ca[0].subject) {
		t.Error("the leaf's issuer is not the CA's subject")
	}
	// Go's own parser takes both
	for _, f := range []string{"server.pem", "ca.pem"} {
		b, _ := os.ReadFile(filepath.Join(dir, f))
		blk, _ := pem.Decode(b)
		c, err := x509.ParseCertificate(blk.Bytes)
		if err != nil {
			t.Errorf("%s: %v", f, err)
			continue
		}
		if f == "server.pem" {
			if err := c.CheckSignatureFrom(mustCA(t, dir)); err != nil {
				t.Errorf("the leaf's signature: %v", err)
			}
		}
	}
	if !covers("*.x.test", "a.x.test") || covers("*.x.test", "x.test") || covers("*.x.test", "a.b.x.test") || !covers("A.Test.", "a.test") {
		t.Error("covers")
	}
}

func mustCA(t *testing.T, dir string) *x509.Certificate {
	b, _ := os.ReadFile(filepath.Join(dir, "ca.pem"))
	blk, _ := pem.Decode(b)
	c, err := x509.ParseCertificate(blk.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := c.PublicKey.(*ecdsa.PublicKey); !ok {
		t.Fatal("the CA's key")
	}
	return c
}

var _ = bytes.Equal
