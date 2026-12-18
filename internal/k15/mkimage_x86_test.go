package k15

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// The x86 systems built in: all four, each what SHA256SUMS says and what its name says it
// is, and boot.bin and efi.bin
func TestX86SystemsBuiltIn(t *testing.T) {
	n, err := X86Systems()
	if err != nil || n != 4 {
		t.Fatalf("%d systems: %v", n, err)
	}
	for _, fixed := range []bool{false, true} {
		for _, v6 := range []bool{false, true} {
			name, sys, err := X86System(fixed, v6)
			if err != nil {
				t.Fatal(err)
			}
			sid, err := x86SysID(sys)
			if err != nil {
				t.Fatalf("%s: %v", name, err)
			}
			if v := X86Variant(sid.Flags); v != name {
				t.Errorf("%s is the system %s", name, v)
			}
		}
	}
	boot, efi, err := X86Disk()
	if err != nil || len(boot) != 512 || len(efi) != 2048 {
		t.Fatalf("boot.bin %d bytes, efi.bin %d: %v", len(boot), len(efi), err)
	}
	if _, err := builtIn("systems/x86", "SHA256SUMS"); err == nil {
		t.Error("a file SHA256SUMS does not name")
	}
}

// The systems built in are k15's (make systems there, then copy systems/ here: what the
// checkout has, if it has made them, must be these)
func TestX86SystemsAgainstCheckout(t *testing.T) {
	k15 := k15Checkout(t)
	theirs, err := os.ReadFile(filepath.Join(k15, "systems", "SHA256SUMS"))
	if err != nil {
		t.Skip("the k15 checkout has made no systems (make systems)")
	}
	ours, _ := systems.ReadFile("systems/x86/SHA256SUMS")
	if !bytes.Equal(ours, theirs) {
		t.Errorf("the systems built in are not the checkout's systems/: copy them here (cp %s/systems/* internal/k15/systems/x86/)\nours:\n%s\ntheirs:\n%s",
			k15, ours, theirs)
	}
}

// The descriptor's layout and the numbers the system counts on are mkimage.py's
func TestX86DescriptorLayout(t *testing.T) {
	k15 := k15Checkout(t)
	cmd := exec.Command("python3", "-B", "-c", "import json, sys; sys.path.insert(0, 'tools'); import mkimage as m; "+
		"print(json.dumps([[n for n, _ in m.FIELDS], m.DESC.size, m.D_KEY, m.D_EECERT, m.SYSID.size, m.X86.MAGIC.decode(), m.DVER, "+
		"m.CHMAX, m.TRANSCRIPT, m.CHAINMAX, m.OBMAX, m.X86.LOWMAX, *m.X86.ETAG, m.MB2, [m.F_OURIP, m.F_OURIP6, m.F_TSO, m.F_TEST, m.F_DEBUG], "+
		"''.join(f[-1] for _, f in m.FIELDS)]))")
	cmd.Dir = k15
	out, err := cmd.Output()
	if err != nil {
		t.Fatal(err)
	}
	var py []any
	if err := json.Unmarshal(out, &py); err != nil {
		t.Fatal(err)
	}
	// ours: each field marked where it is, read back from the 80 bytes in mkimage.py's order
	d := X86Descriptor{Descriptor{ROLAST: 1, BSSOFF: 2, OURIP: 3, EECERTLen: 4, IP6: [16]byte{5}, SiteOff: 6, SiteLen: 7, PTMask: 8,
		ATOff: 9, P80Off: 10, P80Len: 11, OBMaxDivP80: 12, P80Room: 13, A404: 14, A405: 15, A400: 16, IP6S: 17, HSShift: 18}, 19}
	b := d.bytes()
	size := map[byte]int{'I': 4, 'H': 2, 'B': 1, 's': 16, 'x': 3}
	at, mark := 0, byte(1)
	for _, c := range []byte(py[len(py)-1].(string)) {
		if c == 'x' {
			if !bytes.Equal(b[at:at+3], make([]byte, 3)) {
				t.Errorf("not zeros at %d", at)
			}
		} else {
			if b[at] != mark {
				t.Errorf("field %d is not at %d", mark, at)
			}
			mark++
		}
		at += size[c]
	}
	got, _ := json.Marshal(py[1 : len(py)-1])
	want := fmt.Sprintf(`[%d,%d,%d,%d,"%s",%d,%d,%d,%d,%d,%d,%d,%d,%d,[%d,%d,%d,%d,%d]]`, len(b), dKey, dEECERT, sysIDLen, x86Magic, x86DVer,
		chMax, transcript, chainMax, obMax, x86LowMax, x86ETagAt, x86ETagN, mb2, fOurIP, fOurIP6, fTSO, fTest, fDebug)
	if at != dKey || string(got) != want {
		t.Errorf("mkimage.py's layout %s (%d bytes), ours %s", got, at, want)
	}
}

// MkImageX86 makes what mkimage.py makes, of every system built in, for chains and sites of
// several sizes; each takes the other's image; mkdisk.py takes it; and both refuse the same,
// in the same words
func TestMkImageX86AgainstPython(t *testing.T) {
	t.Parallel()
	k15 := k15Checkout(t)
	small, big := filepath.Join(t.TempDir(), "small"), filepath.Join(t.TempDir(), "big")
	testSite(t, small)
	testSite(t, big)
	r := rand.New(rand.NewPCG(5, 6))
	blob := make([]byte, 2<<20) // (the image ends beyond 2 MiB: LOW 2 MiB)
	for i := range blob {
		blob[i] = byte(r.Uint32())
	}
	write(t, filepath.Join(big, "big.bin"), blob)
	many := []string{"many.test"}
	for i := range 220 { // (a chain of over 3,568 bytes: handshake buffers of 8 KiB)
		many = append(many, fmt.Sprintf("host-%03d.many.test", i))
	}
	gens := []struct {
		name string
		gen  string
	}{
		{"small", armGen(t, []string{"a.test"}, small, PackOptions{P80: "page", Cache: "600", Compress: true})},
		{"redirect, many names", armGen(t, many, small, PackOptions{P80: "redirect", Cache: "60", HSTS: "300", Headers: "X-A: 1;;", Compress: true})},
		{"2 MiB", armGen(t, []string{"192.0.2.9"}, big, PackOptions{P80: "page", Cache: "600"})},
	}
	lows := map[uint32]bool{}
	for _, fixed := range []bool{false, true} {
		for _, v6 := range []bool{false, true} {
			name, sys, _ := X86System(fixed, v6)
			ip, ip6 := map[bool]string{true: "192.0.2.7"}[fixed], map[bool]string{true: "2001:db8::7"}[v6]
			for _, g := range gens {
				got, err := MkImageX86(sys, g.gen, ip, ip6)
				want, msg := pyMkImage(t, k15, sys, g.gen, ip, ip6)
				if err != nil || msg != "" {
					t.Fatalf("%s, %s: MkImageX86: %v; mkimage.py: %s", name, g.name, err, msg)
				}
				if !bytes.Equal(got, want) {
					at := 0
					for at < len(got) && at < len(want) && got[at] == want[at] {
						at++
					}
					t.Errorf("%s, %s: the images differ at byte %d (%d, %d bytes)", name, g.name, at, len(got), len(want))
					continue
				}
				_, d, err := VerifyImageX86(sys, want)
				if err != nil {
					t.Errorf("%s, %s: VerifyImageX86 of mkimage.py's: %v", name, g.name, err)
				}
				lows[d.LOW] = true
				if m := pyVerify(t, k15, sys, got); m != "" {
					t.Errorf("%s, %s: mkimage.py verify of ours: %s", name, g.name, m)
				}
				if at := LocateX86(got); at != len(sys) {
					t.Errorf("%s, %s: LocateX86 %d, the system is %d bytes", name, g.name, at, len(sys))
				}
			}
		}
	}
	if !lows[0] || !lows[mb2] {
		t.Errorf("the images' LOW: %v (0 and 2 MiB wanted)", lows)
	}

	// (what mkimage.py takes as what it is, this does not: a k15-arm system)
	if _, arm, _ := ArmSystem("hz", false, false, false); true {
		if _, err := MkImageX86(arm, gens[0].gen, "", ""); err == nil {
			t.Error("MkImageX86 takes a k15-arm system")
		}
	}

	// what both refuse
	_, dhcp, _ := X86System(false, false)
	_, fixed, _ := X86System(true, false)
	_, v6, _ := X86System(false, true)
	g := gens[0].gen
	edited := func(file, from, to string) string {
		d := t.TempDir()
		for _, f := range []string{"gen.inc", "regs.inc", "site.inc", "site.bin"} {
			b, _ := os.ReadFile(filepath.Join(g, f))
			if f == file {
				if !bytes.Contains(b, []byte(from)) {
					t.Fatalf("%s has no %q", file, from)
				}
				b = bytes.Replace(b, []byte(from), []byte(to), 1)
			}
			write(t, filepath.Join(d, f), b)
		}
		return d
	}
	longChain := func() string {
		d := edited("site.inc", "", "")
		write(t, filepath.Join(d, "gen.inc"), longEECERT())
		return d
	}
	sysEdit := func(sys []byte, off int, v byte) []byte {
		b := append([]byte(nil), sys...)
		b[len(b)-sysIDLen+off] = v
		return b
	}
	site, _ := os.ReadFile(filepath.Join(g, "site.inc"))
	num := func(name string) string {
		return strings.Fields(string(site[bytes.Index(site, []byte(name+" equ")):]))[2]
	}
	for _, c := range []struct {
		name         string
		sys          []byte
		gen, ip, ip6 string
	}{
		{"an address for DHCP", dhcp, g, "192.0.2.1", ""},
		{"no address", fixed, g, "", ""},
		{"IPv6 for none", dhcp, g, "", "2001:db8::1"},
		{"no IPv6", v6, g, "", ""},
		{"not IPv4", fixed, g, "192.0.2.256", ""},
		{"IPv4 with a leading zero", fixed, g, "192.0.2.01", ""},
		{"IPv6 for -4", fixed, g, "2001:db8::1", ""},
		{"not IPv6", v6, g, "", "2001:db8::g"},
		{"IPv4 for -6", v6, g, "", "192.0.2.1"},
		{"IPv4-mapped", v6, g, "", "::ffff:192.0.2.1"},
		{"a zone", v6, g, "", "fe80::1%eth0"},
		{"port 80 at OBMAX", dhcp, edited("site.inc", "P80_LEN equ "+num("P80_LEN"), "P80_LEN equ 262144"), "", ""},
		{"port 80 says nothing", dhcp, edited("site.inc", "P80_LEN equ "+num("P80_LEN"), "P80_LEN equ 0"), "", ""},
		{"another ETag", dhcp, edited("site.inc", "ETAG_LEN equ 18", "ETAG_LEN equ 20"), "", ""},
		{"not pack.py's path table", dhcp, edited("site.inc", "AT_OFF equ "+num("AT_OFF"), "AT_OFF equ 8"), "", ""},
		{"no A_405", dhcp, edited("site.inc", "A_405 equ", "A_406 equ"), "", ""},
		{"site.bin not site.inc's", dhcp, edited("site.inc", "%assign SITE_LEN ", "%assign SITE_LEN 1"), "", ""},
		{"no EECERT", dhcp, edited("gen.inc", "EECERT: db", "EECERX: db"), "", ""},
		{"a chain too long", dhcp, longChain(), "", ""},
		{"no EDC", dhcp, edited("regs.inc", "EDC: db", "EDX: db"), "", ""},
		{"EDC of 129 bytes", dhcp, edited("regs.inc", "EDC: db ", "EDC: db 1,"), "", ""},
		{"not a system", dhcp[:len(dhcp)-8], g, "", ""},
		{"too short for a system", dhcp[:0x800], g, "", ""},
		{"another version", sysEdit(dhcp, 4, 2), g, "", ""},
		{"another ETag place", sysEdit(dhcp, 6, 34), g, "", ""},
		{"loaded elsewhere", sysEdit(dhcp, 9, 0x20), g, "", ""},
	} {
		_, err := MkImageX86(c.sys, c.gen, c.ip, c.ip6)
		_, msg := pyMkImage(t, k15, c.sys, c.gen, c.ip, c.ip6)
		switch {
		case err == nil || msg == "":
			t.Errorf("%s: MkImageX86 %v; mkimage.py %q", c.name, err, msg)
		case err.Error() != msg:
			t.Errorf("%s:\n MkImageX86: %v\n     python: %s", c.name, err, msg)
		}
	}
}

// VerifyImageX86 takes what mkimage.py verify takes, and says of the rest what it says; and
// LocateX86 finds a system in what mkdisk.py finds one in (and makes the same disk)
func TestVerifyX86AgainstPython(t *testing.T) {
	t.Parallel()
	k15 := k15Checkout(t)
	site := filepath.Join(t.TempDir(), "site")
	testSite(t, site)
	gen := armGen(t, []string{"v.test"}, site, PackOptions{P80: "page", Cache: "600", Compress: true})
	field := map[string]int{"ROLAST": 0, "BSSOFF": 4, "OURIP": 8, "EECERT_LEN": 12, "IP6": 16, "SITE_OFF": 32, "SITE_LEN": 36,
		"PT_MASK": 40, "AT_OFF": 44, "P80_OFF": 48, "P80_LEN": 52, "OBMAX_DIV_P80": 56, "P80_ROOM": 60, "A_400": 68, "IP6S": 70,
		"HS_SHIFT": 72, "LOW": 76}
	boot, efi, _ := X86Disk()
	for _, c := range []struct {
		fixed, v6 bool
		ip, ip6   string
	}{{false, false, "", ""}, {true, true, "192.0.2.3", "2001:db8::3"}, {true, false, "192.0.2.4", ""}, {false, true, "", "2001:db8::4"}} {
		name, sys, _ := X86System(c.fixed, c.v6)
		t.Run(name, func(t *testing.T) {
			t.Parallel() // (Python, a hundred times)
			dir := t.TempDir()
			bootF, efiF := filepath.Join(dir, "boot.bin"), filepath.Join(dir, "efi.bin")
			write(t, bootF, boot)
			write(t, efiF, efi)
			img, err := MkImageX86(sys, gen, c.ip, c.ip6)
			if err != nil {
				t.Fatal(err)
			}
			at := len(sys)
			cases := map[string][]byte{"good": img, "the system itself": sys, "the system and 100 bytes": img[:at+100],
				"the first 100 bytes": img[:100], "one byte short": img[:len(img)-1], "one byte more": append(append([]byte(nil), img...), 0)}
			poke := func(n string, off int, v uint32, size int) {
				b := append([]byte(nil), img...)
				switch size {
				case 1:
					b[off] = byte(v)
				case 2:
					binary.LittleEndian.PutUint16(b[off:], uint16(v))
				default:
					binary.LittleEndian.PutUint32(b[off:], v)
				}
				cases[n] = b
			}
			u32 := func(n string) uint32 { return binary.LittleEndian.Uint32(img[at+field[n]:]) }
			for _, n := range []string{"ROLAST", "BSSOFF", "OURIP", "EECERT_LEN", "SITE_OFF", "SITE_LEN", "PT_MASK", "AT_OFF", "P80_OFF", "P80_LEN", "OBMAX_DIV_P80", "P80_ROOM", "LOW"} {
				poke(n+" + 8", at+field[n], u32(n)+8, 4)
				poke(n+" = 0", at+field[n], 0, 4)
			}
			poke("LOW + 2 MiB", at+field["LOW"], u32("LOW")+mb2, 4)
			poke("EECERT_LEN huge", at+field["EECERT_LEN"], 0xfffffff0, 4)
			poke("PT_MASK all ones", at+field["PT_MASK"], 0xffffffff, 4)
			poke("P80_LEN = OBMAX", at+field["P80_LEN"], obMax, 4)
			poke("A_400 = 0x7fff", at+field["A_400"], 0x7fff, 2)
			poke("IP6S + 1", at+field["IP6S"], uint32(binary.LittleEndian.Uint16(img[at+field["IP6S"]:]))+1, 2)
			poke("HS_SHIFT + 1", at+field["HS_SHIFT"], uint32(img[at+field["HS_SHIFT"]])+1, 1)
			poke("IP6 set", at+field["IP6"], 0x0db80120, 4)
			poke("OURIP set", at+field["OURIP"], 0x0100000a, 4)
			poke("a zero not 0", at+descLen+1, 1, 1)
			poke("the key", at+dKey, uint32(img[at+dKey])^1, 1)
			refused := tamper(t, cases, img, at, at)
			poke("EECERT", at+dEECERT, 9, 1)
			poke("a code byte", 0x200, uint32(img[0x200])^1, 1)
			poke("the SYSID", at-3, uint32(img[at-3])^1, 1)
			for what, b := range cases {
				_, _, err := VerifyImageX86(sys, b)
				msg := pyVerify(t, k15, sys, b)
				if (err == nil) != (msg == "") || err != nil && err.Error() != msg {
					t.Errorf("%s, %s:\n VerifyImageX86: %v\n         python: %s", name, what, err, msg)
				}
				// (mkdisk.py: a disk of a whole image alone, and the same bytes as MkDisk's)
				osF, py, gd := filepath.Join(dir, "os.bin"), filepath.Join(dir, "py.img"), filepath.Join(dir, "go.img")
				write(t, osF, b)
				os.Remove(py)
				out, perr := exec.Command("python3", "-B", filepath.Join(k15, "tools", "mkdisk.py"), bootF, efiF, osF, py).CombinedOutput()
				gerr := MkDisk(bootF, efiF, osF, gd)
				if (perr == nil) != (gerr == nil) {
					t.Errorf("%s, %s: mkdisk.py %v %s; MkDisk %v", name, what, perr, bytes.TrimSpace(out), gerr)
				} else if perr == nil {
					p, _ := os.ReadFile(py)
					q, _ := os.ReadFile(gd)
					if !bytes.Equal(p, q) {
						t.Errorf("%s, %s: the disks differ", name, what)
					}
				}
			}
			for _, what := range refused {
				if _, _, err := VerifyImageX86(sys, cases[what]); err == nil {
					t.Errorf("%s, %s: VerifyImageX86 takes it", name, what)
				}
			}
			for _, what := range []string{"good", "no key"} {
				if _, _, err := VerifyImageX86(sys, cases[what]); err != nil {
					t.Errorf("%s, %s: VerifyImageX86 %v", name, what, err)
				}
			}
			if LocateX86(cases["ROLAST + 8"]) != -1 || LocateX86(sys) != -1 || LocateX86(img[:100]) != -1 {
				t.Errorf("%s: a system located in what is no whole image", name)
			}
		})
	}
}
