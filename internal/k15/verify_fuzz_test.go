package k15

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// The verifiers against mkimage.py's, far from the cases anybody thought of: good images
// of systems built in (ARM, the Pi's with MON among them, and x86), each changed at random
// in up to three places, where a change does the most: a number of the descriptor's, of
// the path table's or the table of responses', a record of a path, the frame of the
// certificate chain, the key, the line a MON system writes its numbers over, the system's
// own bytes and what it says of itself (SYSID), the image's length. The values are the ones
// that lie at an edge: 0, the site's length and one to each side, the key's place as the
// site counts it, the largest numbers, the number that was there and a little.
//
// What must hold for every one of them: VerifyImage (VerifyImageX86) does not panic, and
// says what mkimage.py verify says, word for word: takes what it takes, refuses what it
// refuses. So an image this program would save or write to a card is one k15's own tool
// passes: none of its numbers leads the system to send, compare or read anything but the
// site (the key, say). Two kinds are refused by both in other words, and counted: a system
// that says it is the other architecture's, and an hz system whose PE header leads beyond
// it, where mkimage.py (c7f7787) ends in a traceback.
//
// K15_FUZZ=n: so many changed images of each system (default 150; 20,000 takes some
// minutes); K15_FUZZ_SEED: another seed (default 1).

// fuzzCase: an image made of a good one: cut or grown (with zeros) to Len bytes, then the
// patches (those beyond its end are left out); Sys: the same for the system
type fuzzCase struct {
	Len int         `json:"len"`
	Img [][2]string `json:"img"` // offset (decimal), bytes (hex)
	Sys [][2]string `json:"sys"`
}

func (c *fuzzCase) apply(system, base []byte) (sys, img []byte) {
	patch := func(b []byte, ps [][2]string) {
		for _, p := range ps {
			off, _ := strconv.Atoi(p[0])
			v, _ := hex.DecodeString(p[1])
			if off < len(b) {
				copy(b[off:], v)
			}
		}
	}
	img = make([]byte, c.Len)
	copy(img, base)
	sys = append([]byte(nil), system...)
	patch(img, c.Img)
	patch(sys, c.Sys)
	return sys, img
}

const pyVerifyMany = `import json, sys
sys.path.insert(0, sys.argv[1])
import mkimage as m
system, base = (open(p, "rb").read() for p in sys.argv[2:4])
def patch(b, ps):
    for off, h in ps:
        off, v = int(off), bytes.fromhex(h)
        if off < len(b):
            v = v[:len(b) - off]
            b[off:off + len(v)] = v
for line in open(sys.argv[4]):
    c = json.loads(line)
    img = bytearray(base[:c["len"]]) + bytes(max(0, c["len"] - len(base)))
    s = bytearray(system)
    patch(img, c["img"])
    patch(s, c["sys"])
    try:
        m.verify(bytes(s), bytes(img))
        print(json.dumps(""))
    except SystemExit as e:
        print(json.dumps(str(e.code)))
    except Exception as e:
        print(json.dumps("EXCEPTION " + repr(e)))
`

func TestVerifyFuzzAgainstPython(t *testing.T) {
	t.Parallel()
	k15 := k15Checkout(t)
	n, seed := 150, uint64(1)
	if s := os.Getenv("K15_FUZZ"); s != "" {
		n, _ = strconv.Atoi(s)
	}
	if s := os.Getenv("K15_FUZZ_SEED"); s != "" {
		seed, _ = strconv.ParseUint(s, 10, 64)
	}
	site := filepath.Join(t.TempDir(), "site")
	testSite(t, site)
	page := armGen(t, []string{"f.test"}, site, PackOptions{P80: "page", Cache: "600", Compress: true})
	mon := armGen(t, []string{"f.test", "192.0.2.9"}, site, PackOptions{P80: "redirect", Cache: "600", Compress: true, Mon: true})

	type target struct {
		name     string
		sys, img []byte
		x86      bool
	}
	var targets []target
	for _, v := range []armVariant{{"hz", false, false, false}, {"hz", true, true, false}, {"rpi4", true, false, false},
		{"rpi4", false, true, true}, {"rpi4", true, false, true}} {
		name, sys, _ := ArmSystem(v.plat, v.fixed, v.v6, v.mon)
		gen := page
		if v.mon {
			gen = mon
		}
		img, err := MkImage(sys, gen, map[bool]string{true: "192.0.2.7"}[v.fixed], map[bool]string{true: "2001:db8::7"}[v.v6])
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		targets = append(targets, target{name, sys, img, false})
	}
	for _, v := range [][2]bool{{false, false}, {true, true}} {
		name, sys, _ := X86System(v[0], v[1])
		img, err := MkImageX86(sys, page, map[bool]string{true: "192.0.2.7"}[v[0]], map[bool]string{true: "2001:db8::7"}[v[1]])
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		targets = append(targets, target{name, sys, img, true})
	}
	// (k15's own MON=1: make systems makes no such system, so none is built in; make assembles one)
	if sys := x86MonSystem(t, k15); sys != nil {
		img, err := MkImageX86(sys, mon, "", "")
		if err != nil {
			t.Fatalf("x86-dhcp-mon: %v", err)
		}
		targets = append(targets, target{"x86-dhcp-mon", sys, img, true})
	}

	for ti, c := range targets {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			r := rand.New(rand.NewPCG(seed, uint64(ti)))
			cases := make([]fuzzCase, n)
			for i := range cases {
				cases[i] = fuzzImage(r, c.sys, c.img)
			}
			dir := t.TempDir()
			sysF, imgF, casesF := filepath.Join(dir, "system"), filepath.Join(dir, "image"), filepath.Join(dir, "cases")
			write(t, sysF, c.sys)
			write(t, imgF, c.img)
			var lines bytes.Buffer
			for _, fc := range cases {
				b, _ := json.Marshal(fc)
				lines.Write(append(b, '\n'))
			}
			write(t, casesF, lines.Bytes())
			out, err := exec.Command("python3", "-B", "-c", pyVerifyMany, filepath.Join(k15, "tools"), sysF, imgF, casesF).Output()
			if err != nil {
				t.Fatalf("python: %v", err)
			}
			sc := bufio.NewScanner(bytes.NewReader(out))
			sc.Buffer(nil, 1<<20)
			taken, refused, differ, other, traceback := 0, map[string]int{}, 0, 0, 0
			for i, fc := range cases {
				if !sc.Scan() {
					t.Fatalf("python said nothing of case %d", i)
				}
				var py string
				json.Unmarshal(sc.Bytes(), &py)
				py = strings.TrimPrefix(py, "mkimage.py: ")
				sys, img := fc.apply(c.sys, c.img)
				ours := func() (msg string) {
					defer func() {
						if p := recover(); p != nil {
							msg = fmt.Sprint("PANIC ", p)
						}
					}()
					var err error
					if c.x86 {
						_, _, err = VerifyImageX86(sys, img)
					} else {
						_, _, err = VerifyImage(sys, img)
					}
					if err != nil {
						return err.Error()
					}
					return ""
				}()
				if ours == "" {
					taken++
				} else {
					what, _, _ := strings.Cut(strings.TrimPrefix(ours, "the image is the system, but behind it: "), ":")
					refused[what]++
				}
				switch at := len(sys) - sysIDLen; {
				case ours == py:
					continue
				case ours != "" && py != "" && string(sys[at:at+4]) == map[bool]string{true: sysMagic, false: x86Magic}[c.x86]:
					// (the other architecture's magic: mkimage.py, which is one tool for both, then
					// says why it is no system of that one; ours, that it is none of this one)
					other++
				case ours == "the system's PE header is not the one hzstart.s makes" && strings.HasPrefix(py, "EXCEPTION error('unpack_from requires a buffer"):
					// (mkimage.py at c7f7787, Arm.raw: a PE header whose numbers lead beyond the
					// system ends it in a traceback, not in these words. It is refused all the same)
					traceback++
				default:
					if differ++; differ <= 8 {
						b, _ := json.Marshal(fc)
						t.Errorf("case %d %s\n VerifyImage: %s\n      python: %s", i, b, ours, py)
					}
				}
			}
			if other+traceback > 0 {
				t.Logf("refused by both, in other words: %d with the other architecture's magic, %d where mkimage.py ends in a traceback (a PE header that leads beyond the system)", other, traceback)
			}
			if differ > 0 {
				t.Errorf("%d of %d images: not what mkimage.py says", differ, n)
			}
			if taken == 0 || taken > n*3/4 || len(refused) < 8 {
				t.Errorf("%d of %d taken, refused for %d reasons: not much of a test", taken, n, len(refused))
			}
			t.Logf("%d images: %d taken, %d refused, for %d reasons", n, taken, n-taken, len(refused))
		})
	}
}

// fuzzImage: a good image (of system), changed in one to three places
func fuzzImage(r *rand.Rand, system, img []byte) fuzzCase {
	le := binary.LittleEndian
	at := len(system)
	c := fuzzCase{Len: len(img), Img: [][2]string{}, Sys: [][2]string{}}
	u32 := func(off int) uint32 { return le.Uint32(img[off:]) }
	chain, siteLen := int(u32(at+12)), int(u32(at+36))
	site := len(img) - siteLen
	atOff := int(u32(at + 44))
	nresp := int(max(le.Uint16(img[at+64:]), le.Uint16(img[at+66:]), le.Uint16(img[at+68:]))) + 1
	p80 := site + int(u32(at+48)) + int(u32(at+52)) // where port 80's answer ends
	put := func(off int, b []byte) { c.Img = append(c.Img, [2]string{strconv.Itoa(off), hex.EncodeToString(b)}) }
	// a number at an edge, for one that was v
	edge := func(v uint32) uint32 {
		n := uint32(siteLen)
		key := uint32(at + dKey - site) // (the key's place, as the site counts it: round 2^32)
		return [...]uint32{0, 1, 7, 8, n - 1, n, n + 1, n - v, key, key - 16, 0xffffffff, 0x80000000, 0x7fffffff, 0xffff, 0x10000,
			v + 1, v - 1, v + 4, v - 4, v + 8, v + 16, v ^ 1<<r.UintN(32), v * 2, v / 2, v + uint32(r.IntN(4096)), v - uint32(r.IntN(4096)),
			r.Uint32(), uint32(r.IntN(2 * siteLen)), obMax, obMax - 1, uint32(atOff), uint32(nresp)}[r.IntN(32)]
	}
	p32 := func(off int) {
		if off+4 <= len(img) {
			put(off, le.AppendUint32(nil, edge(u32(off))))
		}
	}
	p16 := func(off int) {
		if off+2 <= len(img) {
			put(off, le.AppendUint16(nil, uint16(edge(uint32(le.Uint16(img[off:]))))))
		}
	}
	slot := func() int { // a place of the path table that has a path, its record's offset (0: none found)
		places := atOff / 8
		for range 40 {
			if s := r.IntN(max(places, 1)); u32(site+8*s+4) != 0 {
				return int(u32(site + 8*s + 4))
			}
		}
		return 0
	}
	for range 1 + r.IntN(3) {
		switch k := r.IntN(100); {
		case k < 22: // a number of the descriptor's
			p32(at + 4*r.IntN(dKey/4))
		case k < 28: // its small numbers (A_40x, IP6S, HS_SHIFT), the zeros behind them, an address
			if off := at + 64 + r.IntN(16); r.IntN(2) == 0 {
				p16(off)
			} else {
				put(at+8+r.IntN(24), []byte{byte(r.UintN(256))})
			}
		case k < 46: // a number of the table of responses'
			p32(site + atOff + 4*r.IntN(4*nresp))
		case k < 56: // a place of the path table
			p32(site + 4*r.IntN(max(atOff/4, 1)))
		case k < 64: // a path's record: its response, its length
			if rec := slot(); rec != 0 {
				p16(site + rec + 2*r.IntN(2))
			}
		case k < 70: // the chain's frame: EncryptedExtensions, the message's and the list's lengths, an entry's
			if off := at + dEECERT + r.IntN(17); r.IntN(3) > 0 {
				put(off, []byte{byte(r.UintN(256))})
			} else {
				put(at+dEECERT+chain-1-r.IntN(2), []byte{byte(1 + r.UintN(255))}) // (the last entry's extensions)
			}
		case k < 75: // the key
			switch r.IntN(4) {
			case 0:
				put(at+dKey, make([]byte, 32))
			case 1:
				put(at+dKey, bytes.Repeat([]byte{0xff}, 32))
			case 2:
				put(at+dKey, le32(n256))
			default:
				put(at+dKey+r.IntN(32), []byte{byte(r.UintN(256))})
			}
		case k < 82: // what port 80 says: its end (the line a MON system writes over), its start
			if off := p80 - 1 - r.IntN(140); r.IntN(4) > 0 {
				put(off, []byte{byte(r.UintN(256))})
			} else {
				put(site+int(u32(at+48))+r.IntN(20), []byte{byte(r.UintN(256))})
			}
		case k < 88: // the length: cut, or grown
			switch r.IntN(6) {
			case 0:
				c.Len = len(img) - 1 - r.IntN(16)
			case 1:
				c.Len = len(img) + 1 + r.IntN(16)
			case 2:
				c.Len = at + r.IntN(dEECERT+chain+64)
			case 3:
				c.Len = r.IntN(len(img))
			case 4:
				c.Len = len(img) + r.IntN(3)*block + r.IntN(2)
			default:
				c.Len = site + r.IntN(atOff+16*nresp+8)
			}
		case k < 93: // the system: a byte of it (the PE header's among them), in the image alone or in both
			off := r.IntN(at)
			if r.IntN(2) == 0 {
				off = r.IntN(0x200)
			}
			b := []byte{img[off] ^ byte(1+r.UintN(255))}
			put(off, b)
			if r.IntN(2) == 0 {
				c.Sys = append(c.Sys, [2]string{strconv.Itoa(off), hex.EncodeToString(b)})
			}
		case k < 97: // what the system says of itself, in the system and in the image
			off := at - sysIDLen + r.IntN(sysIDLen)
			b := []byte{byte(r.UintN(256))}
			if r.IntN(3) == 0 {
				b = []byte{img[off] ^ 1<<r.UintN(8)}
			}
			put(off, b)
			c.Sys = append(c.Sys, [2]string{strconv.Itoa(off), hex.EncodeToString(b)})
		default: // a byte anywhere behind the system's descriptor and chain: the site
			put(site+r.IntN(siteLen), []byte{byte(r.UintN(256))})
		}
	}
	return c
}

// FuzzVerifyImage: the same question, asked by Go's fuzzer, which goes where the code
// branches (go test -run XXX -fuzz FuzzVerifyImage -fuzztime 5m ./internal/k15; needs no
// checkout): a good image of a system built in, cut or grown, with bytes of the fuzzer's
// put where it says (five bytes a change: a place in the descriptor, the site's tables, the
// chain's frame and the key, or anywhere; and the byte). The verifier must not panic. And
// what it takes is looked at once more, by other code than its own (inSite): everything a
// number of the image's leads the system to lies inside the site, which begins behind the
// key and the chain; a MON system's port 80 answer ends with the line it writes over.
func FuzzVerifyImage(f *testing.F) {
	site := filepath.Join(f.TempDir(), "site")
	testSite(f, site)
	page := armGen(f, []string{"f.test"}, site, PackOptions{P80: "page", Cache: "600", Compress: true})
	mon := armGen(f, []string{"f.test"}, site, PackOptions{P80: "redirect", Cache: "600", Compress: true, Mon: true})
	type target struct {
		sys, img []byte
		x86      bool
	}
	var targets []target
	for _, v := range []armVariant{{"rpi4", false, false, true}, {"hz", true, true, false}, {"rpi4", true, false, false}} {
		_, sys, _ := ArmSystem(v.plat, v.fixed, v.v6, v.mon)
		gen := page
		if v.mon {
			gen = mon
		}
		img, err := MkImage(sys, gen, map[bool]string{true: "192.0.2.7"}[v.fixed], map[bool]string{true: "2001:db8::7"}[v.v6])
		if err != nil {
			f.Fatal(err)
		}
		targets = append(targets, target{sys, img, false})
	}
	_, sys, _ := X86System(true, true)
	img, err := MkImageX86(sys, page, "192.0.2.7", "2001:db8::7")
	if err != nil {
		f.Fatal(err)
	}
	targets = append(targets, target{sys, img, true})
	for i := range targets {
		f.Add(uint8(i), int32(0), []byte{})
		f.Add(uint8(i), int32(-1), []byte{0, 48, 0, 0, 1})
		f.Add(uint8(i), int32(0), []byte{1, 4, 0, 0, 0xff, 1, 5, 0, 0, 0xff, 1, 6, 0, 0, 0xff, 1, 7, 0, 0, 0xff})
		f.Add(uint8(i), int32(5), []byte{2, 7, 0, 0, 9, 3, 0, 1, 0, 0})
	}
	f.Fuzz(func(t *testing.T, which uint8, grow int32, changes []byte) {
		c := targets[int(which)%len(targets)]
		at := len(c.sys)
		good, _ := readDescriptor(c.img[at:])
		siteAt := len(c.img) - int(good.SiteLen)
		tables := int(good.ATOff) + 16*(int(max(good.A404, good.A405, good.A400))+1)
		n := len(c.img) + int(grow%4096)
		if grow < -4096 {
			n = int(uint32(grow)) % len(c.img)
		}
		img := make([]byte, n)
		copy(img, c.img)
		for ; len(changes) >= 5; changes = changes[5:] {
			off := int(binary.LittleEndian.Uint32(changes) >> 8 & 0xffffff)
			switch changes[0] & 3 {
			case 0:
				off = at + off%dKey
			case 1:
				off = siteAt + off%tables
			case 2:
				off = at + dKey + off%(dEECERT-dKey+20)
			default:
				off = at + off%(len(c.img)-at+16)
			}
			if off < len(img) {
				img[off] = changes[4]
			}
		}
		var d Descriptor
		var mon bool
		var etag int
		if c.x86 {
			sid, xd, err := VerifyImageX86(c.sys, img)
			if err != nil {
				return
			}
			d, mon, etag = xd.Descriptor, sid.Mon, x86ETagAt+x86ETagN
		} else {
			sid, ad, err := VerifyImage(c.sys, img)
			if err != nil {
				return
			}
			d, mon, etag = ad, sid.Mon, int(sid.ETagAt)+int(sid.ETagLen)
		}
		if why := inSite(img, at, d, mon, etag); why != "" {
			t.Fatalf("taken, and yet: %s", why)
		}
	})
}

// inSite: of an image a verifier took: "" if all that the system reads through one of its
// numbers lies in the site, and the site behind the key and the chain; else what does not.
// (What checkSite asks, asked again without it: plain bounds, in int64.)
func inSite(img []byte, at int, d Descriptor, mon bool, etag int) string {
	total, n := int64(len(img)), int64(d.SiteLen)
	site := total - n
	if chainEnd := int64(at) + dEECERT + int64(d.EECERTLen); n < 0 || site < chainEnd || site > chainEnd+7 {
		return fmt.Sprintf("the site begins at %d, the chain ends at %d", site, chainEnd)
	}
	s := img[site:]
	in := func(off, length int64) bool { return off >= 0 && length >= 0 && off+length <= n }
	u32 := func(off int64) int64 { return int64(binary.LittleEndian.Uint32(s[off:])) }
	u16 := func(off int64) int64 { return int64(binary.LittleEndian.Uint16(s[off:])) }
	if !in(int64(d.P80Off), int64(d.P80Len)) || d.P80Len == 0 || d.P80Len >= obMax {
		return "port 80's answer is not in the site"
	}
	if mon && !bytes.HasSuffix(s[d.P80Off:d.P80Off+d.P80Len], []byte(monLine)) {
		return "port 80's answer does not end with the line a MON system writes over"
	}
	nresp, atOff, places := int64(max(d.A404, d.A405, d.A400))+1, int64(d.ATOff), int64(d.PTMask)+1
	if !in(0, 8*places) || !in(atOff, 16*nresp) {
		return "the tables are not in the site"
	}
	for i := range nresp {
		if off, length, head := u32(atOff+16*i), u32(atOff+16*i+4), u32(atOff+16*i+8); !in(off, length) || head > length {
			return fmt.Sprintf("response %d is not in the site", i)
		}
	}
	empty := false
	for p := range places {
		rec := u32(8*p + 4)
		if rec == 0 {
			empty = true
			continue
		}
		if !in(rec, 4) || !in(rec+4, u16(rec+2)) {
			return fmt.Sprintf("the record of place %d is not in the site", p)
		}
		r := u16(rec)
		if r >= nresp {
			return fmt.Sprintf("place %d: response %d is not in the table", p, r)
		}
		fl := u32(atOff + 16*r + 12)
		last := r // the last response a request for this path can get: its forms, and their 304s
		if fl&6 != 0 {
			last = r + 2
		}
		if fl&4 != 0 {
			last = r + 4
		}
		if fl&8 != 0 {
			last++
		}
		if last >= nresp {
			return fmt.Sprintf("place %d: a form of response %d is not in the table", p, r)
		}
		if fl&8 != 0 {
			for _, form := range []int64{r, r + 2, r + 4} {
				if (form == r || form == r+2 && fl&6 != 0 || form == r+4 && fl&4 != 0) && u32(atOff+16*(form+1)+4) < int64(etag) {
					return fmt.Sprintf("place %d: a 304 too short for its ETag", p)
				}
			}
		}
	}
	if !empty {
		return "the path table has no empty place"
	}
	return ""
}
