package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// The studio's jobs as they run from the page, on the real checkouts (K15 and K15_ARM, or
// beside this one): each ends well, and what it leaves is for its owner's eyes only. With a
// PATH that has no python3 and no make in it, this shows that they are not needed:
//
//	go test -c -o /tmp/s && PATH=<nasm, git, aarch64 binutils only> /tmp/s -test.run Real
func TestJobsForReal(t *testing.T) {
	k15dir, arm := os.Getenv("K15"), os.Getenv("K15_ARM")
	if k15dir == "" {
		k15dir, _ = filepath.Abs("../k15")
	}
	if arm == "" {
		arm, _ = filepath.Abs("../k15-arm")
	}
	if !isK15(k15dir) || !isK15Arm(arm) {
		t.Skip("no k15 and k15-arm checkouts beside this one (K15=, K15_ARM=)")
	}
	if _, err := exec.LookPath("nasm"); err != nil {
		t.Skip("no nasm")
	}
	for _, p := range []string{"python3", "make"} {
		if _, err := exec.LookPath(p); err == nil {
			t.Logf("(%s is on the PATH: run with a PATH without it to see that the jobs do not use it)", p)
		}
	}
	data, err := dataDir(filepath.Join(t.TempDir(), "data"))
	if err != nil {
		t.Fatal(err)
	}
	st := newStudio(data)
	st.settings = Settings{K15: k15dir, K15Arm: arm}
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
				if strings.HasPrefix(l, "image:") || strings.Contains(l, "bytes, of which the site") || strings.Contains(l, "without its key") {
					t.Log(l)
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
