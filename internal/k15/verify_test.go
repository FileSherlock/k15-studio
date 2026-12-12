package k15

import (
	"bytes"
	"encoding/binary"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// tamper: the images k15's tools/verifytest.py makes of a good one, whose
// descriptor is at at and whose SITE_OFF counts from base: in each, one number the system
// reads through leads where it must not, or the chain or key is not what gen.py makes. None
// may pass (it returns their names), but "no key" (KEYLESS=1: an image to compare with).
func tamper(t *testing.T, cases map[string][]byte, img []byte, at, base int) (refused []string) {
	t.Helper()
	d, err := readDescriptor(img[at:])
	if err != nil {
		t.Fatal(err)
	}
	le := binary.LittleEndian
	site, n := base+int(d.SiteOff), d.SiteLen
	nresp := int(max(d.A404, d.A405, d.A400)) + 1
	respAt := func(i int) int { return site + int(d.ATOff) + 16*i }
	set := func(what string, change func(b []byte)) {
		b := append([]byte(nil), img...)
		change(b)
		if bytes.Equal(b, img) {
			t.Fatalf("%s: nothing is changed", what)
		}
		cases[what] = b
		if what != "no key" {
			refused = append(refused, what)
		}
	}
	put := func(b []byte, off int, v ...uint32) {
		for i, x := range v {
			le.PutUint32(b[off+4*i:], x)
		}
	}
	// a path with a 304 behind each of its forms
	slot, rec, r := -1, 0, 0
	for s := 0; s <= int(d.PTMask) && slot < 0; s++ {
		if o := int(le.Uint32(img[site+8*s+4:])); o != 0 {
			if i := int(le.Uint16(img[site+o:])); img[respAt(i)+12]&8 != 0 {
				slot, rec, r = s, o, i
			}
		}
	}
	if slot < 0 {
		t.Fatal("the site has no file with a 304")
	}
	// (from the site's start, round 2^32, to the key: what port 80 of an x86 system sent)
	for what, off := range map[string]uint32{"the key": uint32(at + dKey - site), "behind the site": n + 0x200000} {
		set("port 80's answer: "+what, func(b []byte) { put(b, at+48, off, 32, obMax/32, 4096-32) })
		set("the 404: "+what, func(b []byte) { put(b, respAt(int(d.A404)), off, 32, 32) })
		set("a 304: "+what, func(b []byte) { put(b, respAt(r+1), off, 51, 51) })
		set("a path's record: "+what, func(b []byte) { put(b, site+8*slot+4, off) })
	}
	set("port 80's answer one byte beyond the site", func(b []byte) { put(b, at+48, n-d.P80Len+1) })
	set("a response one byte beyond the site", func(b []byte) {
		put(b, respAt(nresp-1)+4, n-le.Uint32(b[respAt(nresp-1):])+1)
	})
	set("a head longer than its response", func(b []byte) {
		o := respAt(int(d.A404))
		put(b, o+8, le.Uint32(b[o+4:])+1)
	})
	set("a 304 too short for its ETag", func(b []byte) { put(b, respAt(r+1)+4, 20, 20) })
	set("a path's response not in the table", func(b []byte) { le.PutUint16(b[site+rec:], uint16(nresp)) })
	set("a path's forms not in the table", func(b []byte) {
		le.PutUint16(b[site+rec:], uint16(nresp-1))
		b[respAt(nresp-1)+12] |= 6
	})
	set("a path table without an empty place", func(b []byte) {
		for s := 0; s <= int(d.PTMask); s++ {
			if le.Uint32(b[site+8*s+4:]) == 0 {
				put(b, site+8*s+4, uint32(rec))
			}
		}
	})
	set("a certificate that is none", func(b []byte) { b[at+dEECERT+20] ^= 1 })
	set("a certificate's extensions", func(b []byte) { b[at+dEECERT+int(d.EECERTLen)-1] = 1 })
	set("the list's length", func(b []byte) { b[at+dEECERT+13] ^= 1 })
	set("another key", func(b []byte) {
		copy(b[at+dKey:], le32(mod(mul(big.NewInt(0x1234567890abcdef), bigR), n256)))
	})
	set("a key of n or more", func(b []byte) { copy(b[at+dKey:], bytes.Repeat([]byte{0xff}, 32)) })
	set("a key of n", func(b []byte) { copy(b[at+dKey:], le32(n256)) })
	set("no key", func(b []byte) { clear(b[at+dKey : at+dEECERT]) })
	return refused
}

func le32(v *big.Int) []byte { return le(v, 32) }

// The sums are found in what git for Windows may make of SHA256SUMS too (CRLF), and a system
// that is not what they say is not used
func TestSummed(t *testing.T) {
	for _, dir := range []string{"systems", "systems/x86"} {
		sums, err := systems.ReadFile(dir + "/SHA256SUMS")
		if err != nil {
			t.Fatal(err)
		}
		files, _ := systems.ReadDir(dir)
		lf := bytes.ReplaceAll(sums, []byte("\r\n"), []byte("\n"))
		n := 0
		for _, f := range files {
			if !strings.HasSuffix(f.Name(), ".bin") {
				continue
			}
			b, _ := systems.ReadFile(dir + "/" + f.Name())
			n++
			for what, s := range map[string][]byte{"LF": lf, "CRLF": bytes.ReplaceAll(lf, []byte("\n"), []byte("\r\n"))} {
				if !summed(s, b, f.Name()) {
					t.Errorf("%s/%s is not in SHA256SUMS with %s", dir, f.Name(), what)
				}
				if summed(s, append(b[:len(b):len(b)], 0), f.Name()) || summed(s, b, "x"+f.Name()) || summed(s, b, f.Name()[:5]) {
					t.Errorf("%s/%s: other bytes or another name pass with %s", dir, f.Name(), what)
				}
			}
		}
		if n == 0 {
			t.Errorf("no systems in %s", dir)
		}
	}
}

// docs/port.md (which release.sh writes them into) names the commits this program follows
func TestReadmeCommits(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("..", "..", "docs", "port.md"))
	if err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]string{"K15Commit": K15Commit, "ArmCommit": ArmCommit} {
		if !bytes.Contains(b, []byte("`"+name+"` (`"+c+"`)")) {
			t.Errorf("docs/port.md does not say %s is %s", name, c)
		}
	}
	if !strings.HasPrefix(K15Source, K15Commit) || !strings.HasPrefix(ArmSource, ArmCommit) {
		t.Errorf("K15Source %s, ArmSource %s: not the commits %s, %s", K15Source, ArmSource, K15Commit, ArmCommit)
	}
}
