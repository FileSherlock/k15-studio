package zlib9

import (
	"bytes"
	"compress/gzip"
	"encoding/hex"
	"io"
	"math/rand/v2"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// inputs: what a site has (text, markup, pictures that do not compress) and what is hard
// for an encoder: runs, a window's length and a block's, matches far away
func inputs() map[string][]byte {
	r := rand.New(rand.NewPCG(15, 15))
	in := map[string][]byte{"empty": nil, "one": {'a'}, "two": []byte("ab"), "three": []byte("abc")}
	words := strings.Fields("the image server k15 a of to and tls record <div class=\"x\"> </div> { } ; 0 1 2 é ü")
	for _, n := range []int{100, 5000, 32768, 32768 + 262, 65536, 70000, 200000, 1 << 20} {
		var b bytes.Buffer
		for b.Len() < n {
			b.WriteString(words[r.IntN(len(words))])
			b.WriteByte(" \n"[r.IntN(2)])
		}
		in["words"+itoa(n)] = b.Bytes()[:n]
		noise := make([]byte, n)
		for i := range noise {
			noise[i] = byte(r.Uint32())
		}
		in["random"+itoa(n)] = noise
		low := make([]byte, n) // (few symbols: short codes, long runs of lengths)
		for i := range low {
			low[i] = "aab"[r.IntN(3)]
		}
		in["low"+itoa(n)] = low
		in["zeros"+itoa(n)] = make([]byte, n)
	}
	// much the same, far apart: the chains, TOO_FAR, the window's slide
	var far bytes.Buffer
	block := make([]byte, 3000)
	for i := range block {
		block[i] = byte(r.Uint32())
	}
	for far.Len() < 400000 {
		far.Write(block[:r.IntN(len(block))])
		far.WriteString(words[r.IntN(len(words))])
		far.Write(make([]byte, r.IntN(300)))
	}
	in["far"] = far.Bytes()
	// a length tree that overflows 15 bits (frequencies of Fibonacci)
	var fib bytes.Buffer
	a, b := 1, 1
	for c := 0; c < 25; c++ {
		fib.Write(bytes.Repeat([]byte{byte('A' + c)}, a))
		a, b = b, a+b
		if fib.Len() > 300000 {
			break
		}
	}
	in["fib"] = fib.Bytes()
	if src, err := os.ReadFile("deflate.go"); err == nil {
		in["source"] = src
	}
	return in
}

func itoa(n int) string { return strconv.Itoa(n) }

// What a gzip reader makes of it: the same bytes as went in.
func TestRoundTrip(t *testing.T) {
	for name, data := range inputs() {
		r, err := gzip.NewReader(bytes.NewReader(Gzip(data)))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		back, err := io.ReadAll(r)
		if err != nil || !bytes.Equal(back, data) {
			t.Fatalf("%s: does not decompress to what went in (%v)", name, err)
		}
	}
}

// The same bytes as Python's gzip.compress(data, 9, mtime=0), where Python is here to ask
// and has zlib 1.3.1 (another zlib, zlib-ng, say, makes other bytes: TestKnown is what holds
// there)
func TestAgainstPython(t *testing.T) {
	py, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("no python3 here to compare with")
	}
	if v, err := exec.Command(py, "-I", "-c", "import zlib; print(zlib.ZLIB_RUNTIME_VERSION)").Output(); err != nil {
		t.Fatalf("python3: %v", err)
	} else if s := string(bytes.TrimSpace(v)); s != "1.3.1" {
		t.Skipf("Python's zlib is %s, not the 1.3.1 this is a port of", s)
	}
	dir := t.TempDir()
	in := inputs()
	for name, data := range in {
		if err := os.WriteFile(filepath.Join(dir, name), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	script := `import gzip, os, sys, zlib
d = sys.argv[1]
print(zlib.ZLIB_RUNTIME_VERSION)
for n in sorted(os.listdir(d)):
    if not n.endswith(".gz"):
        open(os.path.join(d, n + ".gz"), "wb").write(gzip.compress(open(os.path.join(d, n), "rb").read(), 9, mtime=0))
`
	out, err := exec.Command(py, "-I", "-c", script, dir).CombinedOutput()
	if err != nil {
		t.Fatalf("python3: %v: %s", err, out)
	}
	t.Logf("Python's zlib: %s", bytes.TrimSpace(out))
	for name, data := range in {
		want, err := os.ReadFile(filepath.Join(dir, name+".gz"))
		if err != nil {
			t.Fatal(err)
		}
		got := Gzip(data)
		if !bytes.Equal(got, want) {
			at := 0
			for at < len(got) && at < len(want) && got[at] == want[at] {
				at++
			}
			t.Errorf("%s (%d bytes): %d bytes, Python's %d; they differ from byte %d", name, len(data), len(got), len(want), at)
		}
	}
}

// What it makes of a few inputs, as zlib 1.3.1 made it: so that a change shows where Python is not.
func TestKnown(t *testing.T) {
	in := inputs()
	for name, want := range map[string]string{
		"empty": "1f8b08000000000002ff03000000000000000000",
		"three": "1f8b08000000000002ff4b4c4a0600c241243503000000",
	} {
		if got := hex.EncodeToString(Gzip(in[name])); got != want {
			t.Errorf("%s: %s, not %s", name, got, want)
		}
	}
}
