package k15

import (
	"bytes"
	"context"
	"crypto/tls"
	"math/rand/v2"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func armCheckout(t testing.TB) string {
	d := os.Getenv("K15ARM")
	if d == "" {
		d, _ = filepath.Abs("../../../k15-arm")
	}
	if _, err := os.Stat(filepath.Join(d, "tools", "inc.py")); err != nil {
		t.Skip("no k15-arm checkout to compare with (K15ARM=)")
	}
	return d
}

func TestIncAgainstPython(t *testing.T) {
	k15 := k15Checkout(t)
	arm := armCheckout(t)
	dir := t.TempDir()
	// what gen.py and pack.py write, and lines of every form inc.py knows
	cert := filepath.Join(dir, "cert")
	os.MkdirAll(filepath.Join(dir, "gen"), 0o700)
	if _, err := Gen(filepath.Join(dir, "gen"), GenOptions{Cert: cert, Name: "a.test"}); err != nil {
		t.Fatal(err)
	}
	site := filepath.Join(dir, "site")
	write(t, filepath.Join(site, "index.html"), []byte("<p>hi</p>"))
	if _, err := Pack(context.Background(), site, filepath.Join(dir, "gen"), PackOptions{P80: "page", Cache: "600", Compress: true}); err != nil {
		t.Fatal(err)
	}
	inputs := map[string]string{}
	for _, f := range []string{"conf.inc", "gen.inc", "site.inc", "regs.inc"} {
		b, _ := os.ReadFile(filepath.Join(dir, "gen", f))
		inputs[f] = string(b)
	}
	inputs["forms.inc"] = "; a comment\n\n   ;\nglobal A, B ,C\n%assign X 5 ; five\nY equ $ - X\nZ EQU ($+$$)*2\n" +
		"align 8\nalign 16 ; x\nL:\nM: db 1,2,\"ab\",3\nN db 'c;d', 4\ndw 1, 2\nDD 0x10\ndq 5,6 ; q\nS: db \"\\\\ and \\\"\"\n" +
		"T: db 1,\"x\"\nlbl.x: db $5\n\tglobal\tTAB\r\nQ: dw a$b, $c, c$, .$\n"
	bad := []string{"mov eax, 1\n", "X: db 1,,2\n", "db ,1\n", "X: db $\n", "%assign X \"s\"\n", "jmp $\n", "dw \"ab\"\n"}
	for i, b := range bad {
		inputs["bad"+string(rune('a'+i))+".inc"] = b
	}
	for name, text := range inputs {
		src := filepath.Join(dir, "in", name)
		write(t, src, []byte(text))
		py, gout := filepath.Join(dir, "py", name), filepath.Join(dir, "go", name)
		os.MkdirAll(filepath.Dir(py), 0o700)
		os.MkdirAll(filepath.Dir(gout), 0o700)
		pyOut, pyErr := exec.Command("python3", "-B", filepath.Join(arm, "tools", "inc.py"), src, py).CombinedOutput()
		goErr := Inc(src, gout)
		if (pyErr == nil) != (goErr == nil) {
			t.Errorf("%s: inc.py: %v %s; Inc: %v", name, pyErr, pyOut, goErr)
			continue
		}
		if pyErr == nil {
			sameFiles(t, filepath.Dir(py), filepath.Dir(gout), name)
		} else if want := strings.TrimSpace(string(pyOut)); want != goErr.Error() {
			t.Errorf("%s: inc.py says %q, Inc %q", name, want, goErr)
		}
	}
	_ = k15
}

func TestEFIDiskAgainstPython(t *testing.T) {
	arm := armCheckout(t)
	k15Checkout(t)
	dir := t.TempDir()
	r := rand.New(rand.NewPCG(3, 4))
	for _, n := range []int{0, 1, 511, 512, 100000, (4085 - 17 - 2) * 512, (4085-17-2)*512 + 1, 5 << 20, (65525-17-2)*512 + 1, 40 << 20} {
		img := make([]byte, n)
		for i := range img {
			img[i] = byte(r.Uint32())
		}
		src := filepath.Join(dir, "img")
		write(t, src, img)
		py, gout := filepath.Join(dir, "py.img"), filepath.Join(dir, "go.img")
		if out, err := exec.Command("python3", "-B", filepath.Join(arm, "tools", "efidisk.py"), src, py).CombinedOutput(); err != nil {
			t.Fatalf("efidisk.py: %v %s", err, out)
		}
		if _, err := EFIDisk(src, gout); err != nil {
			t.Fatal(err)
		}
		a, _ := os.ReadFile(py)
		b, _ := os.ReadFile(gout)
		if !bytes.Equal(a, b) {
			at := 0
			for at < len(a) && at < len(b) && a[at] == b[at] {
				at++
			}
			t.Errorf("an image of %d bytes: the disks differ at byte %d (%d, %d bytes)", n, at, len(a), len(b))
		}
	}
}

func TestECGenAgainstPython(t *testing.T) {
	k15 := k15Checkout(t)
	arm := armCheckout(t)
	dir := t.TempDir()
	gen := filepath.Join(dir, "gen")
	os.MkdirAll(gen, 0o700)
	if _, err := Gen(gen, GenOptions{Cert: filepath.Join(dir, "cert"), Name: "a.test"}); err != nil {
		t.Fatal(err)
	}
	py, gout := filepath.Join(dir, "py"), filepath.Join(dir, "go")
	if out, err := exec.Command("python3", "-B", filepath.Join(arm, "tools", "ecgen.py"), k15, py, filepath.Join(gen, "regs.inc")).CombinedOutput(); err != nil {
		t.Fatalf("ecgen.py: %v %s", err, out)
	}
	if err := ECGen(gout, filepath.Join(gen, "regs.inc")); err != nil {
		t.Fatal(err)
	}
	sameFiles(t, py, gout, "regs.inc", "ec.inc")
}

// The same kernel8.img as k15-arm's make, for the ARM server and for the Pi
func TestArmAgainstMake(t *testing.T) {
	k15 := k15Checkout(t)
	arm := armCheckout(t)
	need(t, "make")
	b := &Build{Arm: arm}
	if x, _ := b.armPrefix(); !strings.Contains(x, "/toolchain/") {
		need(t, x+"as")
	}
	for _, c := range []struct {
		plat, name, ip, ip6 string
		opt                 PackOptions
	}{
		{"hz", "arm.test", "192.0.2.60", "2001:db8::60", PackOptions{P80: "redirect", Cache: "600", Compress: true}},
		{"rpi4", "pi.test", "", "", PackOptions{P80: "page", Cache: "600", HSTS: "300", Headers: "X-A: 1\nX-B: 2", Compress: true}},
	} {
		t.Run(c.plat, func(t *testing.T) {
			dir := t.TempDir()
			site, cert := filepath.Join(dir, "site"), filepath.Join(dir, "cert")
			testSite(t, site)
			if err := makeIdentity(cert, []string{c.name}); err != nil {
				t.Fatal(err)
			}
			mk, gout := filepath.Join(dir, "mk"), filepath.Join(dir, "go")
			cmd := exec.Command("make", "-s", "-C", arm, "PLAT="+c.plat, "B="+mk, "CERT="+cert, "K15="+k15, "NAME="+c.name,
				"IP="+c.ip, "IP6="+c.ip6, "SITE="+site)
			compress := "1"
			if !c.opt.Compress {
				compress = "0"
			}
			cmd.Env = append(os.Environ(), "SAN=", "P80="+c.opt.P80, "HSTS="+c.opt.HSTS, "CACHE="+c.opt.Cache, "HEADERS="+c.opt.Headers, "COMPRESS="+compress)
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("make: %v\n%s", err, out)
			}
			bb := &Build{K15: k15, Arm: arm, Out: gout, Cert: cert, Site: site, Name: c.name, IP: c.ip, IP6: c.ip6, Pack: c.opt}
			if err := bb.ARM(testEnv{t}, c.plat, c.plat == "hz"); err != nil {
				t.Fatal(err)
			}
			sameFiles(t, mk, gout, "kernel8.img", "conf.inc", "gen.inc", "site.inc", "ec.inc", "regs.inc", "site.bin", "site.json",
				"page80.bin", "ca.pem", "name")
			sameFiles(t, filepath.Join(mk, "k15"), filepath.Join(gout, "k15"), genFiles...)
			if c.plat == "hz" {
				if out, err := exec.Command("python3", "-B", filepath.Join(arm, "tools", "efidisk.py"), filepath.Join(mk, "kernel8.img"), filepath.Join(mk, "disk.img")).CombinedOutput(); err != nil {
					t.Fatalf("efidisk.py: %v %s", err, out)
				}
				sameFiles(t, mk, gout, "disk.img")
			}
			for _, f := range []string{"kernel8.img", "regs.inc", "os.o", "os.elf", "k15/regs.inc"} {
				if fi, err := os.Stat(filepath.Join(gout, f)); err != nil || fi.Mode().Perm()&0o077 != 0 {
					t.Errorf("%s is not for its owner's eyes only", f)
				}
			}
		})
	}
}

// hz.sh deploy, with ssh a script that runs the commands here: the image goes to the
// server for root's eyes only, and kexec loads it and starts it
func TestHZDeploy(t *testing.T) {
	k15 := k15Checkout(t)
	arm := armCheckout(t)
	dir := t.TempDir()
	root, bin := filepath.Join(dir, "root"), filepath.Join(dir, "bin")
	os.MkdirAll(root, 0o755)
	write(t, filepath.Join(bin, "kexec"), []byte("#!/bin/sh\necho \"kexec $*\" >> "+dir+"/kexec.log\n"))
	write(t, filepath.Join(dir, "ssh"), []byte("#!/bin/bash\nwhile [[ $1 == -* ]]; do shift 2; done\necho \"$1\" > "+dir+"/who\nshift\n"+
		"PATH="+bin+":$PATH exec bash -c \"${*//\\/root\\//"+root+"/}\"\n"))
	os.Chmod(filepath.Join(bin, "kexec"), 0o755)
	os.Chmod(filepath.Join(dir, "ssh"), 0o755)
	site, cert := filepath.Join(dir, "site"), filepath.Join(dir, "cert")
	write(t, filepath.Join(site, "index.html"), []byte("<p>arm</p>"))
	if err := makeIdentity(cert, []string{"hz.test"}); err != nil {
		t.Fatal(err)
	}
	h := &HZ{Build: Build{K15: k15, Arm: arm, Out: filepath.Join(dir, "out"), Cert: cert, Site: site, Name: "hz.test", IP: "127.0.0.1",
		Pack: PackOptions{P80: "redirect", Cache: "600", Compress: true}}, Host: "127.0.0.1", SSH: filepath.Join(dir, "ssh"), Wait: time.Second}
	h.port = freePort(t)
	err := h.Run(testEnv{t})
	if err == nil || !strings.Contains(err.Error(), "does not answer with the image's certificate") {
		// (nothing listens there: what is checked is everything before)
		t.Fatal(err)
	}
	img, _ := os.ReadFile(filepath.Join(h.Out, "kernel8.img"))
	got, rerr := os.ReadFile(filepath.Join(root, "k15.img"))
	if rerr != nil || !bytes.Equal(img, got) || len(img) == 0 {
		t.Fatalf("the image on the server is not the image (%v)", rerr)
	}
	if fi, _ := os.Stat(filepath.Join(root, "k15.img")); fi.Mode().Perm() != 0o600 {
		t.Errorf("the image on the server is %v", fi.Mode().Perm())
	}
	if who, _ := os.ReadFile(filepath.Join(dir, "who")); string(who) != "root@127.0.0.1\n" {
		t.Errorf("ssh to %q", who)
	}
	time.Sleep(1500 * time.Millisecond) // (kexec -e comes a second later)
	log, _ := os.ReadFile(filepath.Join(dir, "kexec.log"))
	if string(log) != "kexec -i -l "+root+"/k15.img\nkexec -e\n" {
		t.Errorf("kexec: %q", log)
	}
}

// freePort: a port nothing listens on (just now)
func freePort(t testing.TB) string {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	_, port, _ := net.SplitHostPort(l.Addr().String())
	l.Close()
	return port
}

// serveTLS: a TLS server on 127.0.0.1:port with the identity in dir, from after a while on
func serveTLS(t testing.TB, dir, port string, after time.Duration) {
	pair, err := tls.LoadX509KeyPair(filepath.Join(dir, "server.pem"), filepath.Join(dir, "server.key"))
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		time.Sleep(after)
		l, err := tls.Listen("tcp", "127.0.0.1:"+port, &tls.Config{Certificates: []tls.Certificate{pair}})
		if err != nil {
			t.Error(err)
			return
		}
		t.Cleanup(func() { l.Close() })
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() { c.(*tls.Conn).Handshake(); c.Close() }()
		}
	}()
}

// The deploy is done when the image answers with its own certificate: not when anything
// answers on the port (the old system, until kexec)
func TestWaitServes(t *testing.T) {
	dir := t.TempDir()
	ours, theirs := filepath.Join(dir, "ours"), filepath.Join(dir, "theirs")
	for _, d := range []string{ours, theirs} {
		if err := makeIdentity(d, []string{"hz.test"}); err != nil {
			t.Fatal(err)
		}
	}
	leaf, err := firstCert(filepath.Join(ours, "server.pem"))
	if err != nil {
		t.Fatal(err)
	}
	port := freePort(t)
	serveTLS(t, theirs, port, 0)
	start := time.Now()
	if err := waitServes(testEnv{t}, "127.0.0.1", port, "hz.test", leaf, 5*time.Second); err == nil {
		t.Fatal("another certificate was taken for the image's")
	}
	if time.Since(start) < 4*time.Second {
		t.Errorf("gave up after %v", time.Since(start))
	}
	port = freePort(t)
	serveTLS(t, ours, port, 3*time.Second)
	if err := waitServes(testEnv{t}, "127.0.0.1", port, "hz.test", leaf, 10*time.Second); err != nil {
		t.Fatal(err)
	}
}
