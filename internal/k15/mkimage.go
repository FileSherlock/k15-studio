package k15

import (
	"bytes"
	"crypto/sha256"
	"embed"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
)

// ---- k15-arm's tools/mkimage.py SYSTEM GEN IMAGE [-4 IPV4] [-6 IPV6]: an image of a system
// and a site, the same bytes; and mkimage.py verify SYSTEM IMAGE.
//
// A system (k15-arm's make systems) is the code and its constants, the same for every site,
// certificate, key and address: one for each variant (the platform, an IPv4 address of its
// own or DHCP, IPv6 or none). They are built into this program (systems/, with the sums k15-arm
// gave them), so nothing is assembled here. The image is the system, and behind its last
// byte (DESC) the descriptor, the key, the certificate chain and the site: all of it
// read-only data that the system's boot code moves into a block that is never executed.

//go:embed systems
var systems embed.FS

func sha256hex(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

// ArmSystem: the system for plat ("hz", "rpi4"), with an IPv4 address of its own or not
// (DHCP), with IPv6 or not; its name (as k15-arm's make systems calls it) and bytes, which
// must be what SHA256SUMS says, and say they are that variant made with the defaults alone
// (k15-arm's mkimage.py shipped: no option of a test, no DEBUG, CRYPTO and TSO as the
// platform has them)
func ArmSystem(plat string, fixed, v6 bool) (string, []byte, error) {
	if plat != "hz" && plat != "rpi4" {
		return "", nil, fmt.Errorf("PLAT=%s?", plat)
	}
	name := plat + map[bool]string{true: "-fixed", false: "-dhcp"}[fixed] + map[bool]string{true: "-v6", false: ""}[v6]
	b, err := builtIn("systems", name+".bin")
	if err != nil {
		return name, nil, err
	}
	if err := shippedArm(name, b); err != nil {
		return name, nil, err
	}
	return name, b, nil
}

// shippedArm: that system is the one k15-arm's make systems ships as name (mkimage.py shipped)
func shippedArm(name string, system []byte) error {
	sid, err := sysID(system)
	if err != nil {
		return fmt.Errorf("the system %s built in: %v", name, err)
	}
	plat, _, _ := strings.Cut(name, "-")
	if want := name + armShipped[plat]; Variant(sid.Flags) != want {
		return fmt.Errorf("the system %s built in is the system %s, not %s: not one to ship", name, Variant(sid.Flags), want)
	}
	return nil
}

// armShipped: what a shipped system says it is behind its name (k15-arm's mkimage.py SHIPPED)
var armShipped = map[string]string{"hz": " CRYPTO TSO", "rpi4": ""}

// ArmSystems: how many systems are built in, every one of them what SHA256SUMS says
func ArmSystems() (int, error) {
	n := 0
	for _, plat := range []string{"hz", "rpi4"} {
		for _, fixed := range []bool{false, true} {
			for _, v6 := range []bool{false, true} {
				if _, _, err := ArmSystem(plat, fixed, v6); err != nil {
					return n, err
				}
				n++
			}
		}
	}
	return n, nil
}

const (
	sysMagic = "k15a"
	dVer     = 1
	sysIDLen = 16
	dKey     = 80  // the key behind the descriptor's 80 bytes,
	dEECERT  = 112 // and EECERT behind the key

	fOurIP, fOurIP6, fHZ, fVirt, fCrypto, fTSO, fTest, fDebug = 1, 2, 4, 8, 16, 32, 64, 128

	// (obMax: pack.go's. What port 80 says may be obMax - 1 bytes at most in an image: the
	// system finds how much of an answer is built in the low 18 bits of its end)
	chMax       = 4080                       // a ClientHello's bytes at most
	transcript  = 0x10000                    // the handshake's transcript
	block       = 0x200000                   // start.s: the code's block, the data's blocks,
	bssToTables = 6 * block                  // four BSS, the card's and the page tables' (x28 to x20: 12 MiB),
	minTables   = block                      // then the table space: 2 MiB of it at least
	eeHead      = "\x08\x00\x00\x02\x00\x00" // EncryptedExtensions, empty: what EECERT begins with
)

// Descriptor: the image's numbers (src/os.s: D_...; version dVer), at DESC
type Descriptor struct {
	ROLAST, BSSOFF, OURIP, EECERTLen        uint32
	IP6                                     [16]byte
	SiteOff, SiteLen, PTMask, ATOff, P80Off uint32
	P80Len, OBMaxDivP80, P80Room            uint32
	A404, A405, A400, IP6S                  uint16
	HSShift                                 uint8
}

// (the layout, in its fields' order: what binary.Read and Write make of it, and 7 zeros
// up to the key)
const descLen = 73

func (d *Descriptor) bytes() []byte {
	var b bytes.Buffer
	binary.Write(&b, binary.LittleEndian, d)
	return append(b.Bytes(), make([]byte, dKey-descLen)...)
}

func readDescriptor(b []byte) (Descriptor, error) {
	var d Descriptor
	if len(b) < descLen {
		return d, fmt.Errorf("the image ends before its descriptor does")
	}
	err := binary.Read(bytes.NewReader(b[:descLen]), binary.LittleEndian, &d)
	return d, err
}

// SysID: what a system's last 16 bytes say
type SysID struct {
	Flags, ETagAt, ETagLen byte
	Robase                 int // where robase is in the file
	RAMSZ                  uint32
}

func sysID(system []byte) (SysID, error) {
	n := len(system)
	if n < 0x1000 || n%8 != 0 {
		return SysID{}, fmt.Errorf("that is no k15-arm system (its length)")
	}
	t := system[n-sysIDLen:]
	if string(t[:4]) != sysMagic {
		return SysID{}, fmt.Errorf("that is no k15-arm system (no SYSID at its end)")
	}
	if t[4] != dVer {
		return SysID{}, fmt.Errorf("the system's descriptor is version %d, this tool's %d: a mkimage.py of the same commit", t[4], dVer)
	}
	return SysID{Flags: t[5], ETagAt: t[6], ETagLen: t[7], Robase: n - int(binary.LittleEndian.Uint32(t[8:])),
		RAMSZ: binary.LittleEndian.Uint32(t[12:])}, nil
}

// Variant: a system's name as make systems gives it (and what else it was made with)
func Variant(flags byte) string {
	plat := "rpi4"
	if flags&fHZ != 0 {
		plat = "hz"
	} else if flags&fVirt != 0 {
		plat = "virt"
	}
	s := plat + map[bool]string{true: "-fixed", false: "-dhcp"}[flags&fOurIP != 0] + map[bool]string{true: "-v6", false: ""}[flags&fOurIP6 != 0]
	for _, m := range []struct {
		n string
		f byte
	}{{"CRYPTO", fCrypto}, {"TSO", fTSO}, {"test options", fTest}, {"DEBUG", fDebug}} {
		if flags&m.f != 0 {
			s += " " + m.n
		}
	}
	return s
}

func nasmDB(text, name string) ([]byte, error) {
	m := regexp.MustCompile(`(?m)^` + name + `: db ([\d,]+)$`).FindStringSubmatch(text)
	if m == nil {
		return nil, fmt.Errorf("no %s in what gen.py wrote", name)
	}
	var b []byte
	for _, n := range strings.Split(m[1], ",") {
		v, err := strconv.Atoi(n)
		if err != nil || v > 255 {
			return nil, fmt.Errorf("%s in what gen.py wrote is not bytes", name)
		}
		b = append(b, byte(v))
	}
	return b, nil
}

var siteIncRe = regexp.MustCompile(`(?m)^(?:%assign (\w+) (\d+)|(\w+) equ (\d+))$`)

func siteInc(text string) (map[string]int, error) {
	v := map[string]int{}
	for _, m := range siteIncRe.FindAllStringSubmatch(text, -1) {
		name, num := m[1]+m[3], m[2]+m[4]
		n, err := strconv.Atoi(num)
		if err != nil {
			return nil, fmt.Errorf("%s in pack.py's site.inc is not a number", name)
		}
		v[name] = n
	}
	for _, n := range []string{"SITE_LEN", "PT_MASK", "AT_OFF", "A_404", "A_405", "A_400", "P80_OFF", "P80_LEN", "ETAG_AT", "ETAG_LEN"} {
		if _, ok := v[n]; !ok {
			return nil, fmt.Errorf("no %s in pack.py's site.inc", n)
		}
	}
	return v, nil
}

// ip6sum: 16 bits that are to TCP's sum over IPv6 what the address and 26 << 8 are (seg.s)
func ip6sum(b [16]byte) uint16 {
	s := uint32(26 << 8)
	for i := 0; i < 16; i += 2 {
		s += uint32(binary.LittleEndian.Uint16(b[i:]))
	}
	s = s&0xffff + s>>16
	return uint16(s&0xffff + s>>16)
}

// rolastBssoff: start.s's two numbers for rolen bytes of read-only data from robase: its
// last qword, and the first BSS's offset from BASE
func rolastBssoff(rolen int) (uint32, uint32) {
	return uint32((rolen - 1) &^ 7), uint32(block + (rolen+block-1)/block*block)
}

// hsShift: a handshake buffer: the power of two from 4 KiB up that holds the chain and 512
// bytes more behind its 16 of header
func hsShift(chain int) uint8 {
	s := uint8(12)
	for chain+512 > 1<<s-16 {
		s++
	}
	return s
}

// peRaw: where an EFI application's one section says how long it is in the file: the offset
// of its SizeOfRawData, and its PointerToRawData (ok false: no PE header)
func peRaw(img []byte) (int, int, bool, error) {
	if len(img) < 0x40 || string(img[:2]) != "MZ" {
		return 0, 0, false, nil
	}
	bad := fmt.Errorf("the system's PE header is not the one hzstart.s makes")
	pe := int(binary.LittleEndian.Uint32(img[0x3c:]))
	if pe+24 > len(img) || string(img[pe:pe+4]) != "PE\x00\x00" || binary.LittleEndian.Uint16(img[pe+6:]) != 1 {
		return 0, 0, false, bad
	}
	sec := pe + 24 + int(binary.LittleEndian.Uint16(img[pe+20:]))
	if sec+24 > len(img) {
		return 0, 0, false, bad
	}
	return sec + 16, int(binary.LittleEndian.Uint32(img[sec+20:])), true, nil
}

func chainMax() int { return min(transcript-5120, transcript-chMax-0x200) }

// MkImage: mkimage.py SYSTEM GEN [-4 ip] [-6 ip6]: the image's bytes (GEN: where gen.py and
// pack.py wrote). An error if they do not fit the system, or the system does not take the
// addresses given; its words are mkimage.py's.
func MkImage(system []byte, gen, ip, ip6 string) ([]byte, error) {
	sid, err := sysID(system)
	if err != nil {
		return nil, err
	}
	fail := func(f string, a ...any) ([]byte, error) { return nil, fmt.Errorf(f, a...) }
	if (sid.Flags&fOurIP != 0) != (ip != "") {
		if sid.Flags&fOurIP != 0 {
			return fail("this system (%s) has an IPv4 address of its own: give one (-4)", Variant(sid.Flags))
		}
		return fail("this system (%s) asks a DHCP server for its address: no -4 (or the -fixed system)", Variant(sid.Flags))
	}
	if (sid.Flags&fOurIP6 != 0) != (ip6 != "") {
		if sid.Flags&fOurIP6 != 0 {
			return fail("this system (%s) answers on IPv6: give its address (-6)", Variant(sid.Flags))
		}
		return fail("this system (%s) has no IPv6: no -6 (or the -v6 system)", Variant(sid.Flags))
	}
	var d Descriptor
	if ip != "" {
		a, err := netip.ParseAddr(ip)
		if err != nil || !a.Is4() {
			return fail("%s is not an IPv4 address", ip)
		}
		b := a.As4()
		d.OURIP = binary.LittleEndian.Uint32(b[:])
	}
	if ip6 != "" {
		a, err := netip.ParseAddr(ip6)
		if err != nil || !a.Is6() {
			return fail("%s is not an IPv6 address", ip6)
		}
		if a.Zone() != "" || a.Is4In6() {
			return fail("%s: an IPv6 address of its own, without a zone", ip6)
		}
		d.IP6 = a.As16()
		d.IP6S = ip6sum(d.IP6)
	}

	read := func(n string) (string, error) {
		b, err := os.ReadFile(filepath.Join(gen, n))
		return string(b), err
	}
	text, err := read("gen.inc")
	if err != nil {
		return nil, err
	}
	eecert, err := nasmDB(text, "EECERT")
	if err != nil {
		return nil, err
	}
	if len(eecert) < 10 || string(eecert[:6]) != eeHead || eecert[6] != 11 || int(eecert[7])<<16|int(eecert[8])<<8|int(eecert[9]) != len(eecert)-10 {
		return fail("gen.py's EECERT is not EncryptedExtensions and a Certificate message")
	}
	if text, err = read("regs.inc"); err != nil {
		return nil, err
	}
	edc, err := nasmDB(text, "EDC")
	if err != nil {
		return nil, err
	}
	if len(edc) != 128 {
		return fail("gen.py's EDC is not what this tool knows (128 bytes: the base point, our key, 2 d)")
	}
	key := edc[64:96]
	if text, err = read("site.inc"); err != nil {
		return nil, err
	}
	s, err := siteInc(text)
	if err != nil {
		return nil, err
	}
	site, err := os.ReadFile(filepath.Join(gen, "site.bin"))
	if err != nil {
		return nil, err
	}
	if s["SITE_LEN"] != len(site) {
		return fail("site.bin is not what site.inc says (pack.py, run again)")
	}
	if s["ETAG_AT"] != int(sid.ETagAt) || s["ETAG_LEN"] != int(sid.ETagLen) {
		return fail("pack.py puts the ETag at %d, %d bytes; the system looks for it at %d, %d bytes: another k15",
			s["ETAG_AT"], s["ETAG_LEN"], sid.ETagAt, sid.ETagLen)
	}
	if s["AT_OFF"] != (s["PT_MASK"]+1)*8 || s["PT_MASK"]&(s["PT_MASK"]+1) != 0 {
		return fail("site.inc's path table is not pack.py's")
	}
	if p80 := s["P80_LEN"]; p80 < 1 || p80 >= obMax {
		return fail("what port 80 says is %d bytes: 1 up to %d (P80=redirect, or a smaller page)", p80, obMax-1)
	}
	chain := len(eecert)
	if chain+5120 > transcript || chMax+chain+0x200 > transcript {
		return fail("the certificate chain is %d bytes: no more than %d", chain, chainMax())
	}

	at := len(system) // DESC
	siteAt := at + dEECERT + chain
	siteAt += (8 - siteAt%8) % 8
	end := siteAt + len(site)
	d.ROLAST, d.BSSOFF = rolastBssoff(end - sid.Robase)
	if uint64(d.BSSOFF)+bssToTables+minTables > uint64(sid.RAMSZ) {
		return fail("the image is %d MiB: too large for the system's memory (%d MiB)", end>>20, sid.RAMSZ>>20)
	}
	p80 := s["P80_LEN"]
	d.EECERTLen, d.SiteOff, d.SiteLen = uint32(chain), uint32(siteAt-sid.Robase), uint32(len(site))
	d.PTMask, d.ATOff, d.P80Off, d.P80Len = uint32(s["PT_MASK"]), uint32(s["AT_OFF"]), uint32(s["P80_OFF"]), uint32(p80)
	d.OBMaxDivP80, d.P80Room = uint32(obMax/p80), uint32(max(0, 4096-p80))
	d.A404, d.A405, d.A400, d.HSShift = uint16(s["A_404"]), uint16(s["A_405"]), uint16(s["A_400"]), hsShift(chain)

	img := make([]byte, 0, end)
	img = append(img, system...)
	img = append(img, d.bytes()...)
	img = append(append(img, key...), eecert...)
	img = append(append(img, make([]byte, siteAt-len(img))...), site...)
	if off, ptr, ok, err := peRaw(img); err != nil {
		return nil, err
	} else if ok {
		binary.LittleEndian.PutUint32(img[off:], uint32(len(img)-ptr))
	}
	if bad := checkImage(sid, at, img); len(bad) > 0 { // (what verify would say of it: nothing)
		return fail("the image would not pass `verify`: %s", strings.Join(bad, "; "))
	}
	return img, nil
}

// checkImage: what is wrong with the image's own part (img from at, DESC, on) for the system
// sid says; nothing if it is what MkImage makes of some chain, site and addresses
func checkImage(sid SysID, at int, img []byte) []string {
	if len(img) < at+dEECERT {
		return []string{"it ends before its descriptor and key do"}
	}
	d, _ := readDescriptor(img[at:])
	var bad []string
	add := func(f string, a ...any) { bad = append(bad, fmt.Sprintf(f, a...)) }
	robase := sid.Robase
	for _, c := range img[at+descLen : at+dKey] {
		if c != 0 {
			add("the descriptor's zeros are not zeros")
			break
		}
	}
	if l, b := rolastBssoff(len(img) - robase); d.ROLAST != l || d.BSSOFF != b {
		add("ROLAST, BSSOFF: not where the image ends")
	}
	if uint64(d.BSSOFF)+bssToTables+minTables > uint64(sid.RAMSZ) {
		add("too large for the system's memory (BSSOFF %#x, RAMSZ %#x)", d.BSSOFF, sid.RAMSZ)
	}
	// the addresses: those the variant has, and no others
	if (d.OURIP != 0) != (sid.Flags&fOurIP != 0) {
		if sid.Flags&fOurIP != 0 {
			add("OURIP: none, for a system that has one of its own")
		} else {
			add("OURIP: one, for a system that asks by DHCP")
		}
	}
	if (d.IP6 != [16]byte{}) != (sid.Flags&fOurIP6 != 0) {
		if sid.Flags&fOurIP6 != 0 {
			add("IP6: none, for a system with IPv6")
		} else {
			add("IP6: one, for a system without IPv6")
		}
	}
	want6 := uint16(0)
	if sid.Flags&fOurIP6 != 0 {
		want6 = ip6sum(d.IP6)
	}
	if d.IP6S != want6 {
		add("IP6S is not the sum of IP6")
	}
	// the chain: as gen.py makes it, long enough for nothing to run out, and its buffer
	chain, ee := int(d.EECERTLen), at+dEECERT
	switch {
	case chain+5120 > transcript || chMax+chain+0x200 > transcript || chain < 10:
		add("EECERT_LEN %d: 10 up to %d", chain, chainMax())
	case len(img) < ee+chain || string(img[ee:ee+6]) != eeHead || img[ee+6] != 11 ||
		int(img[ee+7])<<16|int(img[ee+8])<<8|int(img[ee+9]) != chain-10:
		add("EECERT is not EncryptedExtensions and a Certificate of EECERT_LEN bytes")
	case d.HSShift != hsShift(chain):
		add("HS_SHIFT %d, for a chain that takes %d", d.HSShift, hsShift(chain))
	}
	// the site: right behind the chain, to the image's end, and its tables inside it
	siteAt := ee + chain + (8-(ee+chain)%8)%8
	n := int(d.SiteLen)
	lo, hi := min(ee+chain, len(img)), min(siteAt, len(img)) // (as Python slices: clamped, empty if lo > hi)
	zeros := lo >= hi || !bytes.ContainsFunc(img[lo:hi], func(r rune) bool { return r != 0 })
	switch {
	case robase+int(d.SiteOff) != siteAt || (robase+int(d.SiteOff))%8 != 0 || !zeros:
		add("SITE_OFF: not the 8-aligned place behind the chain (zeros between)")
	case siteAt+n != len(img):
		add("SITE_LEN: the site does not end where the image does")
	default:
		mask, atOff, last := int(d.PTMask), int(d.ATOff), int(max(d.A404, d.A405, d.A400))
		if mask&(mask+1) != 0 || atOff != (mask+1)*8 || atOff+16*(last+1) > n {
			add("PT_MASK, AT_OFF, A_40x: not a path table and a response table inside the site")
		} else {
			for a := 0; a <= last; a++ {
				e := img[siteAt+atOff+16*a:]
				if int(binary.LittleEndian.Uint32(e))+int(binary.LittleEndian.Uint32(e[4:])) > n {
					add("response %d goes beyond the site", a)
					break
				}
			}
		}
		p80 := int(d.P80Len)
		if p80 < 1 || p80 >= obMax || int(d.P80Off)+p80 > n {
			add("P80_OFF, P80_LEN: 1 up to %d bytes inside the site", obMax-1)
		} else if int(d.OBMaxDivP80) != obMax/p80 || int(d.P80Room) != max(0, 4096-p80) {
			add("OBMAX_DIV_P80, P80_ROOM: not what P80_LEN makes")
		}
	}
	return bad
}

// VerifyImage: mkimage.py verify: that img is system, with nothing changed but what MkImage
// changes, and behind it what MkImage puts there; the system's SYSID and the descriptor
func VerifyImage(system, img []byte) (SysID, Descriptor, error) {
	sid, err := sysID(system)
	if err != nil {
		return sid, Descriptor{}, err
	}
	if len(img) < len(system)+dEECERT {
		return sid, Descriptor{}, fmt.Errorf("the image is %d bytes: not even the system (%d) and a descriptor and key", len(img), len(system))
	}
	head := append([]byte(nil), img[:len(system)]...)
	off, ptr, ok, err := peRaw(head)
	if err != nil {
		return sid, Descriptor{}, err
	}
	if ok {
		copy(head[off:off+4], system[off:off+4])
		if int(binary.LittleEndian.Uint32(img[off:])) != len(img)-ptr {
			return sid, Descriptor{}, fmt.Errorf("the PE header's SizeOfRawData is not the image's")
		}
	}
	if !bytes.Equal(head, system) {
		return sid, Descriptor{}, fmt.Errorf("the image's first %d bytes are not the system's", len(system))
	}
	if bad := checkImage(sid, len(system), img); len(bad) > 0 {
		return sid, Descriptor{}, fmt.Errorf("the image is the system, but behind it: %s", strings.Join(bad, "; "))
	}
	d, err := readDescriptor(img[len(system):])
	return sid, d, err
}
