package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// The studio's jobs as they run from the page: each ends well, and what it leaves is for its
// owner's eyes only. They need nothing but this program (no checkout, no assembler): with
// a PATH that has none of python3, make, nasm and git in it, this shows it:
//
//	go test -c -o /tmp/s && PATH= /tmp/s -test.run Real
func TestJobsForReal(t *testing.T) {
	for _, p := range []string{"python3", "make", "nasm", "git"} {
		if _, err := exec.LookPath(p); err == nil {
			t.Logf("(%s is on the PATH: run with a PATH without it to see that the jobs do not use it)", p)
		}
	}
	data, err := dataDir(filepath.Join(t.TempDir(), "data"))
	if err != nil {
		t.Fatal(err)
	}
	st := newStudio(data)
	site := filepath.Join(t.TempDir(), "my site")
	os.MkdirAll(filepath.Join(site, "css"), 0o755)
	os.WriteFile(filepath.Join(site, "index.html"), []byte("<!doctype html><title>k15</title><p>"+strings.Repeat("studio ", 400)), 0o644)
	os.WriteFile(filepath.Join(site, "css", "a.css"), []byte("p{color:#333}"), 0o644)
	fw := t.TempDir()
	os.WriteFile(filepath.Join(fw, "start4.elf"), []byte("\x7fELF a firmware"), 0o644)
	os.WriteFile(filepath.Join(fw, "fixup4.dat"), []byte("fixup"), 0o644)
	os.WriteFile(filepath.Join(fw, "bcm2711-rpi-4-b.dtb"), []byte{0xd0, 0x0d, 0xfe, 0xed, 0, 0, 0, 8}, 0o644)

	for _, f := range []Form{
		{Target: "x86", Action: "build", Site: site, Name: "studio.test", SANs: []string{"www.studio.test"}, CertMode: "private",
			Headers: []string{"X-Frame-Options: DENY"}, HSTS: "300"},
		{Target: "x86", Action: "build", Site: site, Name: "192.0.2.80", Fixed: true, IP: "192.0.2.80", Port80: "page", NoCompress: true, CertMode: "private"},
		{Target: "arm", Action: "build", Site: site, Name: "arm.studio.test", IP6: "2001:db8::80", CertMode: "private"},
		{Target: "rpi4", Site: site, Name: "pi.studio.test", CertMode: "private", Firmware: "folder", FirmwareDir: fw},
		{Target: "rpi4", Site: site, Name: "mon.studio.test", Port80: "page", Mon: true, Boost: true, CertMode: "private", Firmware: "folder", FirmwareDir: fw},
		{Target: "x86", Action: "build", Site: site, Name: "own.studio.test", CertMode: "own", CertDir: ownCert(t, "own.studio.test")},
		{Target: "arm", Action: "build", Site: site, Name: "own.studio.test", CertMode: "own", CertDir: ownCert(t, "own.studio.test")},
	} {
		t.Run(f.Target+"-"+f.Name, func(t *testing.T) {
			j, errs := st.plan(&f)
			if errs != nil {
				t.Fatal(errs)
			}
			j.state, j.started = "running", time.Now()
			j.run()
			v := j.view(0)
			if v.State != "ok" {
				t.Fatalf("%s: %s\n%s", v.State, v.Error, strings.Join(v.Lines, "\n"))
			}
			for _, l := range v.Lines {
				if strings.HasPrefix(l, "image:") || strings.Contains(l, "and behind it the descriptor") || strings.Contains(l, "without its key") {
					t.Log(l)
				}
			}
			if f.Mon { // (monitoring: the system that says its numbers, and port 80's redirect with the line for them)
				out := filepath.Join(data, "builds", "rpi4-mon.studio.test")
				p80, _ := os.ReadFile(filepath.Join(out, "page80.bin"))
				if !strings.Contains(strings.Join(v.Lines, "\n"), "the system rpi4-dhcp-mon (") || !strings.HasPrefix(string(p80), "HTTP/1.1 301 ") ||
					!strings.HasSuffix(string(p80), "\r\n\r\nk15 "+strings.Repeat("0", 128)+"\n") {
					t.Errorf("monitoring: port 80 says %q", p80)
				}
			}
			if f.Target == "rpi4" { // (the card's config.txt: the clock stays up, and 1.8 GHz where asked for)
				card, _ := os.ReadFile(filepath.Join(data, "builds", "rpi4-"+f.Name, "sdcard.img"))
				want := "enable_uart=1\nforce_turbo=1\n" + map[bool]string{true: "arm_boost=1\n"}[f.Boost] + "\x00"
				if !bytes.Contains(card, []byte(want)) || bytes.Contains(card, []byte("arm_boost")) != f.Boost {
					t.Errorf("the card's config.txt is not %q", want)
				}
			}
			files := 0
			for _, r := range v.Results {
				if r.Kind != "file" {
					continue
				}
				files++
				fi, err := os.Stat(r.path)
				if err != nil || fi.Size() == 0 || r.Size != fi.Size() {
					t.Errorf("%s: %v", r.Label, err)
				} else if fi.Mode().Perm()&0o077 != 0 {
					t.Errorf("%s is %v", r.path, fi.Mode().Perm())
				}
			}
			if files < 2 {
				t.Errorf("%d files to save", files)
			}
			if f.CertMode == "own" {
				checkUntouched(t, f.CertDir, v.Lines)
			}
			// all it made, and the certificate: for its owner's eyes only
			for _, d := range []string{filepath.Join(data, "builds"), filepath.Join(data, "certs")} {
				filepath.Walk(d, func(p string, fi os.FileInfo, err error) error {
					if err == nil && fi.Mode()&os.ModeSymlink == 0 && fi.Mode().Perm()&0o077 != 0 {
						t.Errorf("%s is %v", p, fi.Mode().Perm())
					}
					return nil
				})
			}
		})
	}
}

// ownCert: a folder of the user's with a key and a certificate for name, as people keep
// them: the folder open to all, the key readable by all (what k15-studio is to leave so)
func ownCert(t *testing.T, name string) string {
	dir := filepath.Join(t.TempDir(), "my cert")
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name}, DNSNames: []string{name},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().AddDate(0, 3, 0)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	kder, _ := x509.MarshalPKCS8PrivateKey(key)
	os.WriteFile(filepath.Join(dir, "server.key"), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kder}), 0o644)
	os.WriteFile(filepath.Join(dir, "server.pem"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644)
	for _, p := range []string{dir, filepath.Join(dir, "server.key"), filepath.Join(dir, "server.pem")} {
		os.Chmod(p, map[bool]os.FileMode{true: 0o755, false: 0o644}[p == dir]) // (whatever the umask)
	}
	return dir
}

// checkUntouched: the folder of the user's is as ownCert made it, and the job said that
// its key is readable by others
func checkUntouched(t *testing.T, dir string, lines []string) {
	t.Helper()
	entries, _ := os.ReadDir(dir)
	if len(entries) != 2 {
		t.Errorf("the folder of yours now holds %d files", len(entries))
	}
	for p, want := range map[string]os.FileMode{dir: 0o755, filepath.Join(dir, "server.key"): 0o644, filepath.Join(dir, "server.pem"): 0o644} {
		if fi, err := os.Stat(p); err != nil || fi.Mode().Perm() != want {
			t.Errorf("%s is now %v", p, fi.Mode().Perm())
		}
	}
	if !strings.Contains(strings.Join(lines, "\n"), "is readable by others than you") {
		t.Error("the job did not say that the key is readable by others")
	}
}
