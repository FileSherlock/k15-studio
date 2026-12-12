package k15

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

type testEnv struct{ t testing.TB }

func (e testEnv) Log(s string) { e.t.Log(s) }

func (e testEnv) Context() context.Context { return context.Background() }

func (e testEnv) Exec(cmd *exec.Cmd) error { return cmd.Run() }

func need(t testing.TB, progs ...string) {
	for _, p := range progs {
		if _, err := exec.LookPath(p); err != nil {
			t.Skip("no " + p)
		}
	}
}

// sameMade: made, but for the line that says what packed the site; and the commit and the
// assembler only where the checkout is K15Source and its nasm the one that made the systems
func sameMade(t testing.TB, k15, a, b string) {
	t.Helper()
	head, _ := exec.Command("git", "-C", k15, "rev-parse", "HEAD").Output()
	dirty, _ := exec.Command("git", "-C", k15, "status", "--porcelain", "--untracked-files=no").Output()
	nasm, _ := exec.Command("nasm", "-v").Output()
	pinned := strings.TrimSpace(string(head)) == K15Source && len(dirty) == 0
	read := func(d string) string {
		data, err := os.ReadFile(filepath.Join(d, "made"))
		if err != nil {
			t.Fatal(err)
		}
		var keep []string
		for _, l := range strings.Split(string(data), "\n") {
			if !strings.HasPrefix(l, "packed with: ") && (pinned || !strings.HasPrefix(l, "commit: ")) &&
				(strings.TrimSpace(string(nasm)) == SystemsAssembler || !strings.HasPrefix(l, "assembler: ")) {
				keep = append(keep, l)
			}
		}
		return strings.Join(keep, "\n")
	}
	if x, y := read(a), read(b); x != y {
		t.Errorf("made differs:\n%s\n--- go:\n%s", x, y)
	}
	if !pinned {
		t.Logf("(the checkout is not %s, as it was committed: made's commit line is not compared)", K15Source)
	}
}

type buildCase struct {
	name, ip, ip6 string
	sans          []string
	opt           PackOptions
	headers       []string
}

var x86Cases = []buildCase{
	{"studio.test", "192.0.2.50", "2001:db8::50", []string{"www.studio.test", "192.0.2.50"},
		PackOptions{P80: "redirect", Cache: "600", HSTS: "63072000", Compress: true}, []string{"X-Frame-Options: DENY", "X-Note: a b"}},
	{"dhcp.test", "", "", nil, PackOptions{P80: "page", Cache: "0", Compress: false}, nil},
}

// The same image as k15's make: the site, the certificate and the options the same, every
// file it makes the same bytes; the system make assembles is the one built in (and Go runs
// no program for it).
func TestX86AgainstMake(t *testing.T) {
	t.Parallel()
	k15 := k15Checkout(t)
	need(t, "make", "nasm")
	for _, c := range x86Cases {
		t.Run(c.name, func(t *testing.T) {
			dir := t.TempDir()
			site, cert := filepath.Join(dir, "site"), filepath.Join(dir, "cert")
			testSite(t, site)
			if err := makeIdentity(cert, append([]string{c.name}, c.sans...)); err != nil {
				t.Fatal(err)
			}
			opt := c.opt
			opt.Headers = Headers(c.headers)
			mk, gout := filepath.Join(dir, "mk"), filepath.Join(dir, "go")
			compress := "1"
			if !opt.Compress {
				compress = "0"
			}
			cmd := exec.Command("make", "-s", "-C", k15, "B="+mk, "SITE="+site, "CERT="+cert, "NAME="+c.name,
				"SAN="+strings.Join(c.sans, " "), "IP="+c.ip, "IP6="+c.ip6)
			cmd.Env = append(os.Environ(), "P80="+opt.P80, "HSTS="+opt.HSTS, "CACHE="+opt.Cache, "HEADERS="+opt.Headers, "COMPRESS="+compress)
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("make: %v\n%s", err, out)
			} else {
				t.Logf("make: %s", bytes.TrimSpace(out))
			}
			b := &Build{Out: gout, Cert: cert, Site: site, Name: c.name, SANs: c.sans, IP: c.ip, IP6: c.ip6, Pack: opt}
			if err := b.X86(testEnv{t}); err != nil {
				t.Fatal(err)
			}
			sameFiles(t, mk, gout, "os.bin", "disk.img", "boot.bin", "efi.bin", "sys/system.bin", "site.bin", "site.inc", "site.json",
				"page80.bin", "gen.inc", "conf.inc", "regs.inc", "ca.pem", "name")
			sameMade(t, k15, mk, gout)
			for _, f := range []string{"os.bin", "disk.img", "regs.inc"} {
				if fi, err := os.Stat(filepath.Join(gout, f)); err != nil || fi.Mode().Perm()&0o077 != 0 {
					t.Errorf("%s is not for its owner's eyes only", f)
				}
			}
		})
	}
}

// The checkout's tools are the ones this port follows (k15's main: when it has moved on, what
// changed is to be ported), and a file that differs is named
func TestCheckTools(t *testing.T) {
	k15 := k15Checkout(t)
	if err := checkTools(k15); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	for f := range knownTools {
		b, _ := os.ReadFile(filepath.Join(k15, f))
		if f == "tools/pack.py" {
			b = append(b, '\n')
		}
		write(t, filepath.Join(dir, f), b)
	}
	err := checkTools(dir)
	if err == nil || !strings.Contains(err.Error(), "tools/pack.py in") || strings.Contains(err.Error(), "gen.py") {
		t.Fatalf("a changed pack.py: %v", err)
	}
}

func TestShellQuote(t *testing.T) {
	for in, want := range map[string]string{"": "''", "abc": "abc", "/a b/c": "'/a b/c'", "it's": `'it'\''s'`, "a\nb": "'a\nb'"} {
		if got := ShellQuote(in); got != want {
			t.Errorf("ShellQuote(%q) = %q", in, got)
		}
	}
	if _, err := exec.LookPath("bash"); err == nil {
		for _, s := range []string{"", "plain", "with blank", "it's", "$(touch x)", "a\nb", "é;;\\"} {
			out, err := exec.Command("bash", "-c", "v="+ShellQuote(s)+"; printf %s \"$v\"").Output()
			if err != nil || string(out) != s {
				t.Errorf("bash reads %q back as %q (%v)", s, out, err)
			}
		}
	}
}

// Prepare takes away what an image assembled here before left (its listing holds the key)
func TestPrepareRemovesOld(t *testing.T) {
	out := filepath.Join(t.TempDir(), "build")
	for _, f := range []string{"os.lst", "os.sizing", "delta", "ec.inc", "step.inc"} {
		write(t, filepath.Join(out, f), []byte("old"))
	}
	write(t, filepath.Join(out, "made"), []byte("kept"))
	b := &Build{Out: out, Cert: filepath.Join(t.TempDir(), "cert")}
	if err := b.Prepare(); err != nil {
		t.Fatal(err)
	}
	left, _ := os.ReadDir(out)
	if len(left) != 1 || left[0].Name() != "made" {
		t.Errorf("left: %v", left)
	}
}
