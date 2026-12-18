package k15

import (
	"bytes"
	"context"
	"fmt"
	"math/rand/v2"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// k15Checkout: k15 beside k15-studio (or $K15), for the tests that compare with its tools
func k15Checkout(t testing.TB) string {
	d := os.Getenv("K15")
	if d == "" {
		d, _ = filepath.Abs("../../../k15")
	}
	if _, err := os.Stat(filepath.Join(d, "tools", "pack.py")); err != nil {
		t.Skip("no k15 checkout to compare with (K15=)")
	}
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("no python3 to run k15's tools with")
	}
	// (the same bytes come out where k15's tools compress as this does: with zlib 1.3.1, and
	// with brotli 1.2.0 from wherever pack.py takes it)
	v, err := exec.Command("python3", "-I", "-c", pyCompressors).Output()
	if err != nil {
		t.Fatalf("python3: %v", err)
	}
	if s := strings.TrimSpace(string(v)); s != "zlib 1.3.1, brotli 1.2.0" {
		t.Skipf("Python here has %s: k15's tools make other bytes with them than with zlib 1.3.1 and brotli 1.2.0", s)
	}
	return d
}

// pyCompressors: the zlib and brotli pack.py compresses with (brotli_encoder's order)
const pyCompressors = `import zlib, ctypes, ctypes.util
try:
    import brotli
    b = brotli.__version__
except ImportError:
    enc = ctypes.util.find_library("brotlienc")
    if enc:
        v = ctypes.CDLL(enc).BrotliEncoderVersion()
        b = "%d.%d.%d" % (v >> 24, (v >> 12) & 0xfff, v & 0xfff)
    else:
        b = "none"
print("zlib %s, brotli %s" % (zlib.ZLIB_RUNTIME_VERSION, b))
`

func write(t testing.TB, path string, data []byte) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
}

// testSite: files of every kind the packer tells apart, and names that are hard to quote
func testSite(t testing.TB, dir string) {
	r := rand.New(rand.NewPCG(1, 5))
	text := func(n int) []byte {
		words := strings.Fields("k15 serves a site <p> the image of </p> é 日本 and TLS")
		var b bytes.Buffer
		for b.Len() < n {
			b.WriteString(words[r.IntN(len(words))] + " ")
		}
		return b.Bytes()[:n]
	}
	noise := func(n int) []byte {
		b := make([]byte, n)
		for i := range b {
			b[i] = byte(r.Uint32())
		}
		return b
	}
	page := append([]byte("<!doctype html><title>k15</title>"), text(9000)...)
	files := map[string][]byte{
		"index.html": page, "404.html": []byte("<h1>not here</h1>"), "style.css": text(3000), "app.js": text(200),
		"a/index.html": text(5000), "a/b/index.html": []byte("small"), "a/b/c/d.txt": text(1500),
		"same.html": page, "same-too.htm": page, "copy.txt": text(1400),
		"big.txt": text(300000), "noise.bin": noise(20000), "photo.png": noise(5000), "photo.JPG": noise(3000),
		"x.svg.br": text(2000), "x.tar.gz": noise(100), "x.tgz": noise(100), "x.svgz": noise(100),
		"README": text(2000), "empty.txt": nil, "Up.TXT": text(3000), "pkg.deb": noise(2000), "v.mkv": noise(100),
		"name with blanks.html": text(100), "100% sure.txt": []byte("yes"), "a+b&c=d;e@f:g.txt": []byte("q"),
		"q?x#y.txt": []byte("odd"), "über/naïve.txt": text(2000), "日本/語.html": text(2000),
		"ab:cd.txt": []byte("scheme"), "http:x;y.txt": []byte("params"), "data:text,plain.svg": []byte("data"),
		"C:drive.txt": []byte("one letter"), ".hidden": []byte("no"), ".git/config": []byte("no"),
		".well-known/security.txt": []byte("Contact: mailto:x@example.org\n"), "dir.with.dots/f": text(10),
		"a/bb": []byte("beside a folder"), "~tilde.txt": []byte("~"),
		"apostrophe's.txt": []byte("'"), "brackets[1].txt": []byte("[]"), "dot.": []byte("."), "..dots": []byte(".."),
		"wasm.wasm": text(4000), "manifest.webmanifest": text(1600), "font.woff2": text(4000),
		"exact.txt": text(1418 - 150), "tab\tname.txt": []byte("tab"),
	}
	for name, data := range files {
		write(t, filepath.Join(dir, filepath.FromSlash(name)), data)
	}
	if err := os.Symlink("style.css", filepath.Join(dir, "linked.css")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("a", filepath.Join(dir, "linkdir")); err != nil {
		t.Fatal(err)
	}
}

type packCase struct {
	name string
	opt  PackOptions
	host string // OUT/name
	site func(t testing.TB, dir string)
}

var packCases = []packCase{
	{"everything", PackOptions{P80: "redirect", Cache: "600", Compress: true}, "example.org", testSite},
	{"page80", PackOptions{P80: "page", Cache: "", HSTS: "63072000", Headers: "X-Frame-Options: DENY;;Content-Security-Policy: default-src 'self'\n  Referrer-Policy: no-referrer  ", Compress: true}, "2001:db8::15", testSite},
	{"plain", PackOptions{P80: "page", Cache: "31536000", Compress: false}, "", testSite},
	{"utf8 header", PackOptions{P80: "redirect", Cache: "0", Headers: "X-Note: é ü\u00a0", Compress: true}, "192.0.2.1", func(t testing.TB, dir string) {
		write(t, filepath.Join(dir, "only.txt"), []byte("one file, no index"))
	}},
	{"empty", PackOptions{P80: "page", Cache: "600", Compress: true}, "x.example", func(t testing.TB, dir string) {}},
	{"mon", PackOptions{P80: "redirect", Cache: "600", Compress: true, Mon: true}, "pi.example", testSite},
}

// runPackPy: k15's tools/pack.py, as make runs it
func runPackPy(t testing.TB, k15, site, out string, opt PackOptions) {
	cmd := exec.Command("python3", "-B", filepath.Join(k15, "tools", "pack.py"), site, out)
	compress := "0"
	if opt.Compress {
		compress = "1"
	}
	cmd.Env = append(os.Environ(), "P80="+opt.P80, "CACHE="+opt.Cache, "HSTS="+opt.HSTS, "HEADERS="+opt.Headers, "COMPRESS="+compress,
		"MON="+map[bool]string{true: "1"}[opt.Mon])
	if b, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("pack.py: %v\n%s", err, b)
	} else {
		t.Logf("pack.py: %s", bytes.TrimSpace(b))
	}
}

func sameFiles(t testing.TB, a, b string, names ...string) {
	t.Helper()
	for _, n := range names {
		x, err1 := os.ReadFile(filepath.Join(a, n))
		y, err2 := os.ReadFile(filepath.Join(b, n))
		if err1 != nil || err2 != nil {
			t.Errorf("%s: %v %v", n, err1, err2)
			continue
		}
		if !bytes.Equal(x, y) {
			at := 0
			for at < len(x) && at < len(y) && x[at] == y[at] {
				at++
			}
			lo := max(0, at-80)
			t.Errorf("%s differs at byte %d of %d/%d:\n python: %q\n     go: %q", n, at, len(x), len(y), x[lo:min(len(x), at+80)], y[lo:min(len(y), at+80)])
		}
	}
}

func TestPackAgainstPython(t *testing.T) {
	t.Parallel()
	k15 := k15Checkout(t)
	for _, c := range packCases {
		t.Run(c.name, func(t *testing.T) {
			dir := t.TempDir()
			site, py, gout := filepath.Join(dir, "site"), filepath.Join(dir, "py"), filepath.Join(dir, "go")
			for _, d := range []string{site, py, gout} {
				os.MkdirAll(d, 0o700)
			}
			c.site(t, site)
			if c.host != "" {
				write(t, filepath.Join(py, "name"), []byte(c.host))
				write(t, filepath.Join(gout, "name"), []byte(c.host))
			}
			runPackPy(t, k15, site, py, c.opt)
			said, err := Pack(context.Background(), site, gout, c.opt)
			if err != nil {
				t.Fatal(err)
			}
			t.Logf("go: %s", said)
			sameFiles(t, py, gout, "site.bin", "site.inc", "page80.bin", "site.json")
		})
	}
}

// MON=1 without P80=redirect: both refuse it, in the same words; and with it port 80's answer
// ends with the line of zeros
func TestPackMon(t *testing.T) {
	dir := t.TempDir()
	site, out := filepath.Join(dir, "site"), filepath.Join(dir, "out")
	testSite(t, site)
	os.MkdirAll(out, 0o700)
	_, err := Pack(context.Background(), site, out, PackOptions{P80: "page", Cache: "600", Compress: true, Mon: true})
	if err == nil || !strings.Contains(err.Error(), "MON=1 goes with P80=redirect") {
		t.Fatalf("MON with a page: %v", err)
	}
	if _, err := Pack(context.Background(), site, out, PackOptions{P80: "redirect", Cache: "600", Mon: true}); err != nil {
		t.Fatal(err)
	}
	if p80, _ := os.ReadFile(filepath.Join(out, "page80.bin")); !bytes.HasSuffix(p80, []byte("Content-Length: 133\r\n\r\nk15 "+strings.Repeat("0", 128)+"\n")) {
		t.Errorf("port 80 says %q", p80)
	}
	if len(monLine) != 133 {
		t.Errorf("monLine is %d bytes", len(monLine))
	}
	k15 := k15Checkout(t)
	cmd := exec.Command("python3", "-B", filepath.Join(k15, "tools", "pack.py"), site, t.TempDir())
	cmd.Env = append(os.Environ(), "P80=page", "MON=1")
	msg, perr := cmd.CombinedOutput()
	if want := "pack.py: " + strings.TrimPrefix(err.Error(), "pack: "); perr == nil || strings.TrimSpace(string(msg)) != want {
		t.Errorf("pack.py: %v %q, ours %q", perr, msg, want)
	}
}

func TestBrotliAgainstPython(t *testing.T) {
	k15Checkout(t)
	dir := t.TempDir()
	in := filepath.Join(dir, "in")
	write(t, in, bytes.Repeat([]byte("k15 brotli quality 11, a window of 2^22 "), 5000))
	out, err := exec.Command("python3", "-c", "import brotli,sys; sys.stdout.buffer.write(brotli.compress(open(sys.argv[1],'rb').read(), quality=11))", in).Output()
	if err != nil {
		t.Skip("no brotli module in python3")
	}
	data, _ := os.ReadFile(in)
	if !bytes.Equal(Brotli(data), out) {
		t.Fatal("Brotli differs from Python's brotli.compress(quality=11)")
	}
}

func TestMimeTypes(t *testing.T) {
	db := loadMime()
	for in, want := range map[string]string{
		// (Python's table, whatever this machine's /etc/mime.types says)
		"a.deb": "application/x-debian-package", "a.opus": "audio/opus",
		"a.txt": "text/plain", "x.svg.br": "image/svg+xml", "x.tar.gz": "application/x-tar", "x.tgz": "application/x-tar",
		"README": "", "ab:cd.txt": "text/plain", "data:image/png,x": "image/png", "data:x,y": "text/plain",
		"C:x.html": "text/html", "http:x.txt;y": "text/plain", "a.TXT": "text/plain", "f.": "",
	} {
		if got, err := db.guessType(in); got != want || err != nil {
			t.Errorf("guessType(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
}

func TestQuote(t *testing.T) {
	for in, want := range map[string]string{
		"a b/é#?%.txt": "a%20b/%C3%A9%23%3F%25.txt", "~!$&'()*+,;=:@-._": "~!$&'()*+,;=:@-._", "": "",
	} {
		if got := pyQuote(in, urlSafe); got != want {
			t.Errorf("pyQuote(%q) = %q, want %q", in, got, want)
		}
	}
	_ = fmt.Sprint
}
