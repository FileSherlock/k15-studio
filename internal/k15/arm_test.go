package k15

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// armCheckout: k15-arm, whose make and tools/efidisk.py the Go here is compared with (K15ARM,
// or beside this one)
func armCheckout(t testing.TB) string {
	d := os.Getenv("K15ARM")
	if d == "" {
		d, _ = filepath.Abs("../../../k15-arm")
	}
	if _, err := os.Stat(filepath.Join(d, "tools", "efidisk.py")); err != nil {
		t.Skip("no k15-arm checkout to compare with (K15ARM=)")
	}
	need(t, "python3")
	return d
}

// armVariants: every system built in: the platform, an address of its own, IPv6, MON
type armVariant struct {
	plat           string
	fixed, v6, mon bool
}

func armVariants() (all []armVariant) {
	for _, plat := range []string{"hz", "rpi4"} {
		for _, fixed := range []bool{false, true} {
			for _, v6 := range []bool{false, true} {
				for _, mon := range armMon(plat) {
					all = append(all, armVariant{plat, fixed, v6, mon})
				}
			}
		}
	}
	return all
}

// The systems built in: all twelve (the Pi's also with MON), each what SHA256SUMS says and
// what its name says it is
func TestArmSystemsBuiltIn(t *testing.T) {
	n, err := ArmSystems()
	if err != nil || n != 12 || len(armVariants()) != 12 {
		t.Fatalf("%d systems: %v", n, err)
	}
	for _, v := range armVariants() {
		name, sys, err := ArmSystem(v.plat, v.fixed, v.v6, v.mon)
		if err != nil {
			t.Fatal(err)
		}
		sid, err := sysID(sys)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if v := sid.Variant(); v != name && !strings.HasPrefix(v, name+" ") || sid.Flags&fTest != 0 || sid.Flags&fDebug != 0 {
			t.Errorf("%s is the system %s", name, v)
		}
		if sid.Mon != v.mon || strings.HasSuffix(name, "-mon") != v.mon {
			t.Errorf("%s: MON %v", name, sid.Mon)
		}
	}
	if _, _, err := ArmSystem("virt", false, false, false); err == nil {
		t.Error("a virt system")
	}
	if _, _, err := ArmSystem("hz", false, false, true); err == nil {
		t.Error("an hz system with MON")
	}
	// (a plain system that said it were the MON one is not the one of its name, and the other way round)
	_, pi, _ := ArmSystem("rpi4", false, false, false)
	b := append([]byte(nil), pi...)
	b[len(b)-sysIDLen+10] ^= 1
	if err := shippedArm("rpi4-dhcp", b); err == nil || !strings.Contains(err.Error(), "rpi4-dhcp-mon, not rpi4-dhcp: not one to ship") {
		t.Errorf("MON in a plain system's place: %v", err)
	}
	// a system for tests (or with DEBUG, or without CRYPTO on hz) is none to ship, whatever its name
	_, hz, _ := ArmSystem("hz", false, false, false)
	for flag, what := range map[byte]string{fTest: "test options", fDebug: "DEBUG", fCrypto: "no CRYPTO", fOurIP6: "another variant"} {
		b := append([]byte(nil), hz...)
		b[len(b)-sysIDLen+5] ^= flag
		if err := shippedArm("hz-dhcp", b); err == nil || !strings.Contains(err.Error(), "not one to ship") {
			t.Errorf("%s: %v", what, err)
		}
	}
	if err := shippedArm("hz-dhcp", hz); err != nil {
		t.Error(err)
	}
}

// sameArmMade: made as k15-arm's make writes it and as ArmMade does: the same, but who
// packed the site; and the commit and assembler, where the checkout is not at ArmSource or
// its assembler is not ArmAssembler (then make's say so, and ours what made the systems)
func sameArmMade(t testing.TB, arm, a, b string) {
	t.Helper()
	head, _ := exec.Command("git", "-C", arm, "rev-parse", "HEAD").Output()
	dirty, _ := exec.Command("git", "-C", arm, "status", "--porcelain", "--untracked-files=no").Output()
	pinned := strings.TrimSpace(string(head)) == ArmSource && len(dirty) == 0
	as := filepath.Join(arm, "toolchain", "usr", "bin", "aarch64-linux-gnu-as")
	if _, err := os.Stat(as); err != nil {
		as = "aarch64-linux-gnu-as"
	}
	cmd := exec.Command(as, "--version")
	cmd.Env = append(os.Environ(), "LD_LIBRARY_PATH="+filepath.Join(arm, "toolchain", "usr", "lib", "x86_64-linux-gnu"))
	v, _ := cmd.Output()
	sameAs := strings.SplitN(string(v), "\n", 2)[0] == ArmAssembler
	read := func(d string) string {
		data, err := os.ReadFile(filepath.Join(d, "made"))
		if err != nil {
			t.Fatal(err)
		}
		var keep []string
		for _, l := range strings.Split(string(data), "\n") {
			if !strings.HasPrefix(l, "packed with: ") && (pinned || !strings.HasPrefix(l, "commit: ")) &&
				(sameAs || !strings.HasPrefix(l, "assembler: ")) {
				keep = append(keep, l)
			}
		}
		return strings.Join(keep, "\n")
	}
	if x, y := read(a), read(b); x != y {
		t.Errorf("made differs:\n%s\n--- go:\n%s", x, y)
	}
	if !pinned {
		t.Logf("(the k15-arm checkout is not %s, as it was committed: made's commit line is not compared)", ArmSource)
	}
}

// The systems built in are k15-arm's (make systems there, then copy systems/ here: what the
// checkout has, if it has made them, must be these)
func TestArmSystemsAgainstCheckout(t *testing.T) {
	arm := armCheckout(t)
	theirs, err := os.ReadFile(filepath.Join(arm, "systems", "SHA256SUMS"))
	if err != nil {
		t.Skip("the k15-arm checkout has made no systems (make systems)")
	}
	ours, _ := systems.ReadFile("systems/SHA256SUMS")
	if !bytes.Equal(ours, theirs) {
		t.Errorf("the systems built in are not the checkout's systems/: copy them here (cp %s/systems/* internal/k15/systems/)\nours:\n%s\ntheirs:\n%s",
			arm, ours, theirs)
	}
}

// The descriptor's layout is mkimage.py's
func TestDescriptorLayout(t *testing.T) {
	k15 := k15Checkout(t)
	cmd := exec.Command("python3", "-B", "-c", "import json, sys; sys.path.insert(0, 'tools'); import mkimage as m; "+
		"print(json.dumps([m.DESC_AT, m.D_KEY, m.D_EECERT, m.DESC.size, m.OBMAX, m.CHMAX, m.CHAINMAX, m.Arm.BSS_TO_TABLES, m.Arm.MIN_TABLES, m.DVER]))")
	cmd.Dir = k15
	out, err := cmd.Output()
	if err != nil {
		t.Fatal(err)
	}
	var py []json.RawMessage
	if err := json.Unmarshal(out, &py); err != nil {
		t.Fatal(err)
	}
	var at map[string]int
	json.Unmarshal(py[0], &at)
	// ours: what binary.Write makes of the struct, each field marked where it is
	d := Descriptor{ROLAST: 1, BSSOFF: 2, OURIP: 3, EECERTLen: 4, IP6: [16]byte{5}, SiteOff: 6, SiteLen: 7, PTMask: 8, ATOff: 9,
		P80Off: 10, P80Len: 11, OBMaxDivP80: 12, P80Room: 13, A404: 14, A405: 15, A400: 16, IP6S: 17, HSShift: 18}
	b := d.bytes()
	for name, want := range map[string]int{"ROLAST": 1, "BSSOFF": 2, "OURIP": 3, "EECERT_LEN": 4, "IP6": 5, "SITE_OFF": 6, "SITE_LEN": 7,
		"PT_MASK": 8, "AT_OFF": 9, "P80_OFF": 10, "P80_LEN": 11, "OBMAX_DIV_P80": 12, "P80_ROOM": 13, "A_404": 14, "A_405": 15,
		"A_400": 16, "IP6S": 17, "HS_SHIFT": 18} {
		if o, ok := at[name]; !ok || int(b[o]) != want {
			t.Errorf("%s: at %d in mkimage.py, not there here", name, o)
		}
	}
	if len(at) != 19 { // (and LOW: an x86 image's alone)
		t.Errorf("mkimage.py's descriptor has %d fields", len(at))
	}
	want := fmt.Sprintf("[%d,%d,%d,%d,%d,%d,%d,%d,%d]", dKey, dEECERT, dKey, obMax, chMax, chainMax, bssToTables, minTables, dVer)
	var rest []any
	for _, r := range py[1:] {
		var v any
		json.Unmarshal(r, &v)
		rest = append(rest, v)
	}
	got, _ := json.Marshal(rest)
	if string(got) != want || len(b) != dKey {
		t.Errorf("mkimage.py's constants %s, ours %s (%d bytes)", got, want, len(b))
	}
}

// pyMkImage: mkimage.py SYSTEM GEN OUT [-4] [-6]: the image, or what it says is wrong
func pyMkImage(t testing.TB, k15 string, system []byte, gen, ip, ip6 string) ([]byte, string) {
	dir := t.TempDir()
	sys, out := filepath.Join(dir, "system.bin"), filepath.Join(dir, "img")
	write(t, sys, system)
	args := []string{"-B", filepath.Join(k15, "tools", "mkimage.py"), sys, gen, out}
	if ip != "" {
		args = append(args, "-4", ip)
	}
	if ip6 != "" {
		args = append(args, "-6", ip6)
	}
	msg, err := exec.Command("python3", args...).CombinedOutput()
	if err != nil {
		return nil, pyMessage(t, msg)
	}
	img, rerr := os.ReadFile(out)
	if rerr != nil {
		t.Fatal(rerr)
	}
	if fi, _ := os.Stat(out); fi.Mode().Perm() != 0o600 {
		t.Errorf("mkimage.py's image is %v", fi.Mode().Perm())
	}
	return img, ""
}

// pyMessage: what mkimage.py said is wrong (it exits with it); a traceback fails the test
func pyMessage(t testing.TB, out []byte) string {
	t.Helper()
	s := strings.TrimSpace(string(out))
	if strings.Contains(s, "Traceback") {
		t.Fatalf("mkimage.py: %s", s)
	}
	return strings.TrimPrefix(s, "mkimage.py: ")
}

// longEECERT: gen.inc with a chain gen.py would never make, of the right form: too long
func longEECERT() []byte {
	n := 61000
	b := append([]byte(eeHead+"\x0b"), byte((n-10)>>16), byte((n-10)>>8), byte(n-10))
	b = append(b, make([]byte, n-len(b))...)
	nums := make([]string, len(b))
	for i, c := range b {
		nums[i] = fmt.Sprint(c)
	}
	return []byte("; generated by tools/gen.py\nglobal EECERT\nEECERT: db " + strings.Join(nums, ",") + "\n")
}

func pyVerify(t testing.TB, k15 string, system, img []byte) string {
	dir := t.TempDir()
	write(t, filepath.Join(dir, "s"), system)
	write(t, filepath.Join(dir, "i"), img)
	out, err := exec.Command("python3", "-B", filepath.Join(k15, "tools", "mkimage.py"), "verify", filepath.Join(dir, "s"), filepath.Join(dir, "i")).CombinedOutput()
	if err != nil {
		return pyMessage(t, out)
	}
	return ""
}

// armGen: gen.py and pack.py into a folder, as an image takes them
func armGen(t testing.TB, names []string, site string, o PackOptions) string {
	dir := t.TempDir()
	gen := filepath.Join(dir, "gen")
	os.MkdirAll(gen, 0o700)
	if _, err := Gen(gen, GenOptions{Cert: filepath.Join(dir, "cert"), Name: names[0], SANs: names[1:]}); err != nil {
		t.Fatal(err)
	}
	if _, err := Pack(context.Background(), site, gen, o); err != nil {
		t.Fatal(err)
	}
	return gen
}

// MkImage makes what mkimage.py makes, of every system built in, for chains and sites of
// several sizes; each takes the other's image; and both refuse the same, in the same words
func TestMkImageAgainstPython(t *testing.T) {
	t.Parallel()
	k15 := k15Checkout(t)
	small, big := filepath.Join(t.TempDir(), "small"), filepath.Join(t.TempDir(), "big")
	testSite(t, small)
	testSite(t, big)
	r := rand.New(rand.NewPCG(7, 8))
	blob := make([]byte, 5<<20) // (the data in three 2 MiB blocks: BSSOFF 8 MiB)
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
		{"5 MiB", armGen(t, []string{"192.0.2.9"}, big, PackOptions{P80: "page", Cache: "600"})},
		{"mon", armGen(t, many, small, PackOptions{P80: "redirect", Cache: "60", HSTS: "300", Compress: true, Mon: true})},
	}
	for _, v := range armVariants() {
		name, sys, _ := ArmSystem(v.plat, v.fixed, v.v6, v.mon)
		ip, ip6 := map[bool]string{true: "192.0.2.7"}[v.fixed], map[bool]string{true: "2001:db8::7"}[v.v6]
		for _, g := range gens {
			got, err := MkImage(sys, g.gen, ip, ip6)
			want, msg := pyMkImage(t, k15, sys, g.gen, ip, ip6)
			if v.mon && g.name != "mon" { // (a MON system and a site without the line: both refuse, in the same words)
				if err == nil || err.Error() != msg || !strings.Contains(msg, "the line of zeros") {
					t.Errorf("%s, %s:\n MkImage: %v\n  python: %s", name, g.name, err, msg)
				}
				continue
			}
			if err != nil || msg != "" {
				t.Fatalf("%s, %s: MkImage: %v; mkimage.py: %s", name, g.name, err, msg)
			}
			if !bytes.Equal(got, want) {
				at := 0
				for at < len(got) && at < len(want) && got[at] == want[at] {
					at++
				}
				t.Errorf("%s, %s: the images differ at byte %d (%d, %d bytes)", name, g.name, at, len(got), len(want))
				continue
			}
			if _, _, err := VerifyImage(sys, want); err != nil {
				t.Errorf("%s, %s: VerifyImage of mkimage.py's: %v", name, g.name, err)
			}
			if m := pyVerify(t, k15, sys, got); m != "" {
				t.Errorf("%s, %s: mkimage.py verify of ours: %s", name, g.name, m)
			}
		}
	}

	// what both refuse
	_, dhcp, _ := ArmSystem("hz", false, false, false)
	_, fixed, _ := ArmSystem("hz", true, false, false)
	_, v6, _ := ArmSystem("rpi4", false, true, false)
	more := append([]byte(nil), dhcp...) // (the upper half of SYSID's first word: a bit this tool does not know)
	more[len(more)-sysIDLen+10] |= 2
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
	site, _ := os.ReadFile(filepath.Join(g, "site.inc"))
	p80 := strings.Fields(string(site[bytes.Index(site, []byte("P80_LEN equ")):]))[2]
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
		{"IPv6 for -4", fixed, g, "2001:db8::1", ""},
		{"not IPv6", v6, g, "", "2001:db8::g"},
		{"IPv4 for -6", v6, g, "", "192.0.2.1"},
		{"IPv4-mapped", v6, g, "", "::ffff:192.0.2.1"},
		{"a zone", v6, g, "", "fe80::1%eth0"},
		{"port 80 at OBMAX", dhcp, edited("site.inc", "P80_LEN equ "+p80, "P80_LEN equ 262144"), "", ""},
		{"another ETag", dhcp, edited("site.inc", "ETAG_LEN equ 18", "ETAG_LEN equ 20"), "", ""},
		{"site.bin not site.inc's", dhcp, edited("site.inc", "%assign SITE_LEN ", "%assign SITE_LEN 1"), "", ""},
		{"no EECERT", dhcp, edited("gen.inc", "EECERT: db", "EECERX: db"), "", ""},
		{"not EncryptedExtensions", dhcp, edited("gen.inc", "EECERT: db 8,", "EECERT: db 9,"), "", ""},
		{"a chain too long", dhcp, longChain(), "", ""},
		{"no EDC", dhcp, edited("regs.inc", "EDC: db", "EDX: db"), "", ""},
		{"not a system", dhcp[:len(dhcp)-8], g, "", ""},
		{"a system that says more of itself", more, g, "", ""},
	} {
		_, err := MkImage(c.sys, c.gen, c.ip, c.ip6)
		_, msg := pyMkImage(t, k15, c.sys, c.gen, c.ip, c.ip6)
		switch {
		case err == nil || msg == "":
			t.Errorf("%s: MkImage %v; mkimage.py %q", c.name, err, msg)
		case err.Error() != msg:
			t.Errorf("%s:\n MkImage: %v\n  python: %s", c.name, err, msg)
		}
	}
}

// VerifyImage takes what mkimage.py verify takes, and says of the rest what it says
func TestVerifyAgainstPython(t *testing.T) {
	t.Parallel()
	k15 := k15Checkout(t)
	site := filepath.Join(t.TempDir(), "site")
	testSite(t, site)
	gen := armGen(t, []string{"v.test"}, site, PackOptions{P80: "page", Cache: "600", Compress: true})
	genMon := armGen(t, []string{"v.test"}, site, PackOptions{P80: "redirect", Cache: "600", Compress: true, Mon: true})
	field := map[string]int{"ROLAST": 0, "BSSOFF": 4, "OURIP": 8, "EECERT_LEN": 12, "IP6": 16, "SITE_OFF": 32, "SITE_LEN": 36,
		"PT_MASK": 40, "AT_OFF": 44, "P80_OFF": 48, "P80_LEN": 52, "OBMAX_DIV_P80": 56, "P80_ROOM": 60, "A_400": 68, "IP6S": 70, "HS_SHIFT": 72}
	for _, c := range []struct {
		plat           string
		fixed, v6, mon bool
		ip, ip6        string
	}{{"hz", false, false, false, "", ""}, {"hz", true, true, false, "192.0.2.3", "2001:db8::3"}, {"rpi4", true, false, false, "192.0.2.4", ""},
		{"rpi4", false, true, false, "", "2001:db8::4"}, {"rpi4", false, false, true, "", ""}, {"rpi4", true, true, true, "192.0.2.5", "2001:db8::5"}} {
		name, sys, _ := ArmSystem(c.plat, c.fixed, c.v6, c.mon)
		t.Run(name, func(t *testing.T) {
			t.Parallel() // (Python, a hundred times)
			gen := gen
			if c.mon {
				gen = genMon
			}
			img, err := MkImage(sys, gen, c.ip, c.ip6)
			if err != nil {
				t.Fatal(err)
			}
			at := len(sys)
			sid, _ := sysID(sys)
			cases := map[string][]byte{"good": img, "the system itself": sys, "the system and 100 bytes": img[:at+100],
				"one byte short": img[:len(img)-1], "one byte more": append(append([]byte(nil), img...), 0)}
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
			for _, n := range []string{"ROLAST", "BSSOFF", "OURIP", "EECERT_LEN", "SITE_OFF", "SITE_LEN", "PT_MASK", "AT_OFF", "P80_OFF", "P80_LEN", "OBMAX_DIV_P80", "P80_ROOM"} {
				poke(n+" + 8", at+field[n], u32(n)+8, 4)
				poke(n+" = 0", at+field[n], 0, 4)
			}
			poke("SITE_OFF + 4", at+field["SITE_OFF"], u32("SITE_OFF")+4, 4)
			poke("P80_LEN = OBMAX", at+field["P80_LEN"], obMax, 4)
			poke("A_400 = 0x7fff", at+field["A_400"], 0x7fff, 2)
			poke("IP6S + 1", at+field["IP6S"], uint32(binary.LittleEndian.Uint16(img[at+field["IP6S"]:]))+1, 2)
			poke("HS_SHIFT + 1", at+field["HS_SHIFT"], uint32(img[at+field["HS_SHIFT"]])+1, 1)
			poke("IP6 set", at+field["IP6"], 0x0db80120, 4)
			poke("a zero not 0", at+dKey-1, 1, 1)
			poke("the key", at+dKey, uint32(img[at+dKey])^1, 1)
			refused := tamper(t, cases, img, at, sid.Robase)
			if c.mon { // (verifytest.py's two cases for a MON system)
				d, _ := readDescriptor(img[at:])
				end := sid.Robase + int(d.SiteOff+d.P80Off+d.P80Len)
				poke("port 80's answer without the line of zeros for the machine's numbers", end-2, 0x31, 1)
				b := append([]byte(nil), img...)
				for i, v := range []uint32{d.P80Off + d.P80Len - 8, 8, obMax / 8, 4096 - 8} {
					binary.LittleEndian.PutUint32(b[at+field["P80_OFF"]+4*i:], v)
				}
				cases["port 80's answer shorter than that line"] = b
				refused = append(refused, "port 80's answer without the line of zeros for the machine's numbers", "port 80's answer shorter than that line")
			}
			poke("EECERT", at+dEECERT, 9, 1)
			poke("a code byte", 0x200, uint32(img[0x200])^1, 1)
			poke("the PE header", 0x40, uint32(img[0x40])^1, 1)
			for what, b := range cases {
				_, _, err := VerifyImage(sys, b)
				msg := pyVerify(t, k15, sys, b)
				if (err == nil) != (msg == "") || err != nil && err.Error() != msg {
					t.Errorf("%s, %s:\n VerifyImage: %v\n      python: %s", name, what, err, msg)
				}
			}
			for _, what := range refused {
				if _, _, err := VerifyImage(sys, cases[what]); err == nil {
					t.Errorf("%s, %s: VerifyImage takes it", name, what)
				}
			}
			for _, what := range []string{"good", "no key"} {
				if _, _, err := VerifyImage(sys, cases[what]); err != nil {
					t.Errorf("%s, %s: VerifyImage %v", name, what, err)
				}
			}
		})
	}
}

// The same kernel8.img as k15-arm's make, for the ARM server and for the Pi: make assembles
// the system there, which must be the one built in here
func TestArmAgainstMake(t *testing.T) {
	t.Parallel()
	k15 := k15Checkout(t)
	arm := armCheckout(t)
	need(t, "make")
	if _, err := os.Stat(filepath.Join(arm, "toolchain", "usr", "bin")); err != nil {
		need(t, "aarch64-linux-gnu-as")
	}
	for _, c := range []struct {
		plat, name, ip, ip6 string
		opt                 PackOptions
	}{
		{"hz", "arm.test", "192.0.2.60", "2001:db8::60", PackOptions{P80: "redirect", Cache: "600", Compress: true}},
		{"rpi4", "pi.test", "", "", PackOptions{P80: "page", Cache: "600", HSTS: "300", Headers: "X-A: 1\nX-B: 2", Compress: true}},
		{"rpi4", "mon.test", "", "", PackOptions{P80: "redirect", Cache: "600", Compress: true, Mon: true}},
		{"rpi4", "192.0.2.61", "192.0.2.61", "2001:db8::61", PackOptions{P80: "redirect", Cache: "600", HSTS: "300", Compress: true, Mon: true}},
	} {
		t.Run(c.plat+" "+c.name, func(t *testing.T) {
			dir := t.TempDir()
			site, cert := filepath.Join(dir, "site"), filepath.Join(dir, "cert")
			testSite(t, site)
			if err := makeIdentity(cert, []string{c.name}); err != nil {
				t.Fatal(err)
			}
			mk, gout := filepath.Join(dir, "mk"), filepath.Join(dir, "go")
			cmd := exec.Command("make", "-s", "-C", arm, "PLAT="+c.plat, "B="+mk, "CERT="+cert, "K15="+k15, "NAME="+c.name,
				"IP="+c.ip, "IP6="+c.ip6, "SITE="+site, "MON="+map[bool]string{true: "1", false: "0"}[c.opt.Mon])
			compress := "1"
			if !c.opt.Compress {
				compress = "0"
			}
			cmd.Env = append(os.Environ(), "SAN=", "P80="+c.opt.P80, "HSTS="+c.opt.HSTS, "CACHE="+c.opt.Cache, "HEADERS="+c.opt.Headers, "COMPRESS="+compress)
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("make: %v\n%s", err, out)
			}
			bb := &Build{Out: gout, Cert: cert, Site: site, Name: c.name, IP: c.ip, IP6: c.ip6, Pack: c.opt}
			if err := bb.ARM(testEnv{t}, c.plat, c.plat == "hz"); err != nil {
				t.Fatal(err)
			}
			sameFiles(t, mk, gout, "system.bin", "kernel8.img", "site.bin", "site.json", "page80.bin", "ca.pem", "name")
			sameFiles(t, filepath.Join(mk, "k15"), filepath.Join(gout, "k15"), genFiles...)
			sameArmMade(t, arm, mk, gout)
			if c.plat == "hz" {
				if out, err := exec.Command("python3", "-B", filepath.Join(arm, "tools", "efidisk.py"), filepath.Join(mk, "kernel8.img"), filepath.Join(mk, "disk.img")).CombinedOutput(); err != nil {
					t.Fatalf("efidisk.py: %v %s", err, out)
				}
				sameFiles(t, mk, gout, "disk.img")
			}
			for _, f := range []string{"kernel8.img", "k15/regs.inc"} {
				if fi, err := os.Stat(filepath.Join(gout, f)); err != nil || fi.Mode().Perm()&0o077 != 0 {
					t.Errorf("%s is not for its owner's eyes only", f)
				}
			}
			sys, _ := os.ReadFile(filepath.Join(mk, "system.bin"))
			h := sha256.Sum256(sys)
			if sums, _ := systems.ReadFile("systems/SHA256SUMS"); !bytes.Contains(sums, fmt.Appendf(nil, "%x  ", h)) {
				t.Errorf("make's system is none of those built in")
			}
		})
	}
}

func TestEFIDiskAgainstPython(t *testing.T) {
	arm := armCheckout(t)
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

// hz.sh deploy, with ssh a script that runs the commands here: the image goes to the
// server for root's eyes only, and kexec loads it and starts it (no checkout needed)
func TestHZDeploy(t *testing.T) {
	t.Parallel()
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
	h := &HZ{Build: Build{Out: filepath.Join(dir, "out"), Cert: cert, Site: site, Name: "hz.test", IP: "127.0.0.1",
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
	_, sys, _ := ArmSystem("hz", true, false, false)
	if _, _, err := VerifyImage(sys, img); err != nil {
		t.Errorf("the image is not one of the hz-fixed system: %v", err)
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
	t.Parallel()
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
