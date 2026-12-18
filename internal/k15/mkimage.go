package k15

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/x509"
	"embed"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"math/big"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
)

// ---- k15's tools/mkimage.py (with a k15-arm system; mkimage_x86.go: with k15's) SYSTEM GEN IMAGE [-4 IPV4] [-6 IPV6]: an image of a system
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
// (DHCP), with IPv6 or not, and (rpi4) the one that writes the machine's numbers over the end
// of what port 80 says (mon: k15-arm's MON=1) or not; its name (as k15-arm's make systems calls it) and bytes, which
// must be what SHA256SUMS says, and say they are that variant made with the defaults alone
// (mkimage.py shipped: no option of a test, no DEBUG, CRYPTO and TSO as the
// platform has them)
func ArmSystem(plat string, fixed, v6, mon bool) (string, []byte, error) {
	if plat != "hz" && plat != "rpi4" {
		return "", nil, fmt.Errorf("PLAT=%s?", plat)
	}
	if mon && plat != "rpi4" {
		return "", nil, fmt.Errorf("PLAT=%s has no system that says what the machine is doing (MON=1: rpi4)", plat)
	}
	name := plat + map[bool]string{true: "-fixed", false: "-dhcp"}[fixed] + map[bool]string{true: "-v6", false: ""}[v6] +
		map[bool]string{true: "-mon", false: ""}[mon]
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
	if want := name + armShipped[plat]; sid.Variant() != want {
		return fmt.Errorf("the system %s built in is the system %s, not %s: not one to ship", name, sid.Variant(), want)
	}
	return nil
}

// armShipped: what a shipped system says it is behind its name (mkimage.py: Arm.PLAIN)
var armShipped = map[string]string{"hz": " CRYPTO TSO", "rpi4": ""}

// armMon: with or without MON: the platforms that have the -mon systems too do both
// (k15-arm's Makefile: SYSTEMS)
func armMon(plat string) []bool {
	if plat == "rpi4" {
		return []bool{false, true}
	}
	return []bool{false}
}

// ArmSystems: how many systems are built in, every one of them what SHA256SUMS says
func ArmSystems() (int, error) {
	n := 0
	for _, plat := range []string{"hz", "rpi4"} {
		for _, fixed := range []bool{false, true} {
			for _, v6 := range []bool{false, true} {
				for _, mon := range armMon(plat) {
					if _, _, err := ArmSystem(plat, fixed, v6, mon); err != nil {
						return n, err
					}
					n++
				}
			}
		}
	}
	return n, nil
}

const (
	sysMagic = "k15a"
	dVer     = 1
	maxResp  = 0x7fff // responses at most (the system keeps the number in 15 bits; pack.py's limit)
	sysIDLen = 16
	dKey     = 80  // the key behind the descriptor's 80 bytes,
	dEECERT  = 112 // and EECERT behind the key

	fOurIP, fOurIP6, fHZ, fVirt, fCrypto, fTSO, fTest, fDebug = 1, 2, 4, 8, 16, 32, 64, 128

	// (obMax: pack.go's. What port 80 says may be obMax - 1 bytes at most in an image: the
	// system finds how much of an answer is built in the low 18 bits of its end)
	chMax       = 4080                       // a ClientHello's bytes at most
	transcript  = 0x10000                    // the handshake's transcript: the chain, a ClientHello
	chainMax    = transcript - chMax - 1040  // and what else a handshake puts there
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
	Mon                    bool // os.s: VMORE's bit 0: it writes the machine's numbers over the end of port 80's answer
}

func sysID(system []byte) (SysID, error) {
	n := len(system)
	if n < 0x1000 {
		return SysID{}, fmt.Errorf("that is no k15 system (its length)")
	}
	t := system[n-sysIDLen:]
	if string(t[:4]) != sysMagic {
		return SysID{}, fmt.Errorf("that is no k15 system (no SYSID at its end)")
	}
	if t[4] != dVer {
		return SysID{}, fmt.Errorf("the system's descriptor is version %d, this tool's %d: a mkimage.py of the same commit", t[4], dVer)
	}
	// (the first word: its low half where robase is, its upper half os.s's VMORE; bit 0: MON)
	descRO, more := int(binary.LittleEndian.Uint16(t[8:])), binary.LittleEndian.Uint16(t[10:])
	if n%8 != 0 || more > 1 {
		return SysID{}, fmt.Errorf("that is no k15-arm system this tool knows (its length, or what else it says it is)")
	}
	return SysID{Flags: t[5], ETagAt: t[6], ETagLen: t[7], Robase: n - descRO,
		RAMSZ: binary.LittleEndian.Uint32(t[12:]), Mon: more&1 != 0}, nil
}

// Variant: a system's name as make systems gives it (and what else it was made with)
func (sid SysID) Variant() string {
	flags := sid.Flags
	plat := "rpi4"
	if flags&fHZ != 0 {
		plat = "hz"
	} else if flags&fVirt != 0 {
		plat = "virt"
	}
	s := plat + map[bool]string{true: "-fixed", false: "-dhcp"}[flags&fOurIP != 0] + map[bool]string{true: "-v6", false: ""}[flags&fOurIP6 != 0] +
		map[bool]string{true: "-mon", false: ""}[sid.Mon]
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

// eeForm: whether b is EncryptedExtensions and then a Certificate message of its length
func eeForm(b []byte) bool {
	return len(b) >= 10 && string(b[:6]) == eeHead && b[6] == 11 && int(b[7])<<16|int(b[8])<<8|int(b[9]) == len(b)-10
}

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
			return fail("this system (%s) has an IPv4 address of its own: give one (-4)", sid.Variant())
		}
		return fail("this system (%s) asks a DHCP server for its address: no -4 (or the -fixed system)", sid.Variant())
	}
	if (sid.Flags&fOurIP6 != 0) != (ip6 != "") {
		if sid.Flags&fOurIP6 != 0 {
			return fail("this system (%s) answers on IPv6: give its address (-6)", sid.Variant())
		}
		return fail("this system (%s) has no IPv6: no -6 (or the -v6 system)", sid.Variant())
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
	if !eeForm(eecert) {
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
	if o, n := s["P80_OFF"], s["P80_LEN"]; sid.Mon && (o > len(site) || !bytes.HasSuffix(site[o:min(o+n, len(site))], []byte(monLine))) {
		return fail("this system writes the machine's numbers over the end of what port 80 says, and that is not the line " +
			"of zeros for them (pack.py: MON=1 with P80=redirect)")
	}
	chain := len(eecert)
	if chain > chainMax {
		return fail("the certificate chain is %d bytes: no more than %d", chain, chainMax)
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
// sid says; nothing if it is what MkImage makes of some chain, key, site and addresses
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
	rolast, bssoff := rolastBssoff(len(img) - robase)
	if d.ROLAST != rolast || d.BSSOFF != bssoff {
		add("ROLAST, BSSOFF: not where the image ends")
	}
	if uint64(bssoff)+bssToTables+minTables > uint64(sid.RAMSZ) {
		add("the image is %d MiB: too large for the system's memory (%d MiB)", len(img)>>20, sid.RAMSZ>>20)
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
	// the chain: as gen.py makes it, for this key, short enough for the transcript, its buffer
	chain, ee := int64(d.EECERTLen), int64(at)+dEECERT
	if chain < 14 || chain > chainMax || ee+chain > int64(len(img)) {
		add("EECERT_LEN %d: 14 up to %d, inside the image", chain, chainMax)
		return bad
	}
	if err := chainKey(img[ee:ee+chain], img[at+dKey:at+dEECERT]); err != "" {
		add("%s", err)
	}
	if d.HSShift != hsShift(int(chain)) {
		add("HS_SHIFT %d, for a chain that takes %d", d.HSShift, hsShift(int(chain)))
	}
	// the site: 8-aligned behind the chain, to the image's end
	site := ee + chain + (8-(ee+chain)%8)%8
	behind := img[ee+chain : min(site, int64(len(img)))]
	if int64(robase)+int64(d.SiteOff) != site || bytes.ContainsFunc(behind, func(r rune) bool { return r != 0 }) {
		add("SITE_OFF: not the place right behind the chain")
		return bad
	}
	if site+int64(d.SiteLen) != int64(len(img)) {
		add("SITE_LEN: the site does not end where the image does")
		return bad
	}
	return append(bad, checkSite(img[site:], d, int64(sid.ETagAt)+int64(sid.ETagLen), sid.Mon)...)
}

// chainKey: what is wrong with EECERT (blob) for the key (32 bytes, d R mod n), "" if
// nothing: it must be what gen.py makes, EncryptedExtensions, then a Certificate message
// whose every entry is a certificate (DER) without extensions, the first of them for this
// key (a key of zeros, an image made KEYLESS=1 to compare with, cannot sign: it passes).
// (mkimage.py's chain_key.)
func chainKey(blob, key []byte) string {
	u24 := func(b []byte) int { return int(b[0])<<16 | int(b[1])<<8 | int(b[2]) }
	chain := len(blob)
	if chain < 14 || string(blob[:6]) != eeHead || blob[6] != 11 || u24(blob[7:]) != chain-10 || blob[10] != 0 || u24(blob[11:]) != chain-14 {
		return "EECERT is not EncryptedExtensions and a Certificate message of EECERT_LEN bytes"
	}
	var certs []*x509.Certificate
	for p := 14; p < chain; {
		if p+3 > chain || p+3+u24(blob[p:])+2 > chain {
			return "EECERT's certificate list is not entries of a certificate and no extensions"
		}
		n := u24(blob[p:])
		if blob[p+3+n] != 0 || blob[p+4+n] != 0 {
			return "EECERT's certificate list is not entries of a certificate and no extensions"
		}
		c, err := x509.ParseCertificate(blob[p+3 : p+3+n])
		if err != nil {
			return fmt.Sprintf("EECERT holds something that is no certificate (entry %d)", len(certs))
		}
		certs = append(certs, c)
		p += 5 + n
	}
	if len(certs) == 0 {
		return "EECERT has no certificate"
	}
	be := make([]byte, 32) // (the key is stored little-endian)
	for i, b := range key {
		be[31-i] = b
	}
	k := new(big.Int).SetBytes(be)
	if k.Sign() == 0 {
		return ""
	}
	if k.Cmp(n256) < 0 {
		d := mod(mul(k, inv(bigR, n256)), n256)
		if priv, err := ecdsa.ParseRawPrivateKey(elliptic.P256(), d.FillBytes(be)); err == nil && priv.PublicKey.Equal(certs[0].PublicKey) {
			return ""
		}
	}
	return "the key is not the one of EECERT's first certificate"
}

// checkSite: what is wrong with the site (its bytes, the image's last) for the descriptor:
// everything the system reads through a number of the descriptor's or the tables' must lie
// inside it, so that no number makes it send, compare or read anything else. etag: the bytes
// a 304 must have for its ETag to be in it; mon: the system writes its numbers over the end
// of port 80's answer, which must end with monLine. (mkimage.py's check.)
func checkSite(site []byte, d Descriptor, etag int64, mon bool) []string {
	var bad []string
	add := func(f string, a ...any) []string { bad = append(bad, fmt.Sprintf(f, a...)); return bad }
	n := int64(len(site))
	u32 := func(o int64) int64 { return int64(binary.LittleEndian.Uint32(site[o:])) }
	u16 := func(o int64) int64 { return int64(binary.LittleEndian.Uint16(site[o:])) }
	// port 80's answer: inside the site, and the numbers that go by its length
	p80 := int64(d.P80Len)
	if p80 < 1 || p80 >= obMax || int64(d.P80Off)+p80 > n {
		add("P80_OFF, P80_LEN: 1 up to %d bytes inside the site", obMax-1)
	} else if int64(d.OBMaxDivP80) != obMax/p80 || int64(d.P80Room) != max(0, 4096-p80) {
		add("OBMAX_DIV_P80, P80_ROOM: not what P80_LEN makes")
	} else if mon && !bytes.HasSuffix(site[d.P80Off:int64(d.P80Off)+p80], []byte(monLine)) {
		add("port 80's answer does not end with the line of zeros this system writes its numbers over")
	}
	// the tables (pack.py): the path table, then the responses, 16 bytes each, the last of
	// them the 400 (so many as A_40x say: 0 up to the largest); each response inside the site
	mask, atOff, nresp := int64(d.PTMask), int64(d.ATOff), int64(max(d.A404, d.A405, d.A400))+1
	if mask&(mask+1) != 0 || atOff != (mask+1)*8 || nresp > maxResp || atOff+16*nresp > n {
		return add("PT_MASK, AT_OFF, A_40x: not a path table and a table of up to %d responses inside the site", maxResp)
	}
	resp := func(i, field int64) int64 { return u32(atOff + 16*i + 4*field) } // (0 offset, 1 length, 2 its head's, 3 flags)
	for i := range nresp {
		if resp(i, 0)+resp(i, 1) > n || resp(i, 2) > resp(i, 1) {
			return add("response %d is not inside the site (its head inside it)", i)
		}
	}
	// the path table: the walk ends at an empty place; a path's record is inside the site, and
	// so is every response its request can get (the forms its flags name, two and four on, and
	// with flag 8 behind each the 304, whose ETag is read where pack.py puts it)
	empty := false
	for slot := range mask + 1 {
		off := u32(8*slot + 4)
		if off == 0 {
			empty = true
			continue
		}
		if off+4 > n || off+4+u16(off+2) > n {
			return add("path table place %d: its record is not inside the site", slot)
		}
		r, fl := u16(off), int64(0)
		if r < nresp {
			fl = resp(r, 3)
		}
		forms := []int64{r}
		if fl&6 != 0 {
			forms = append(forms, r+2)
		}
		if fl&4 != 0 {
			forms = append(forms, r+4)
		}
		for _, f := range forms {
			if f+(fl>>3&1) >= nresp {
				return add("path table place %d: response %d (or a form of it) is not in the table", slot, r)
			}
		}
		for _, f := range forms {
			if fl&8 != 0 && resp(f+1, 1) < etag {
				return add("path table place %d: a 304 of response %d is too short for its ETag", slot, r)
			}
		}
	}
	if !empty {
		add("the path table has no empty place: a path that is not there would be looked for for ever")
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
	off, ptr, ok, err := peRaw(system)
	if err != nil {
		return sid, Descriptor{}, err
	}
	if ok {
		copy(head[off:off+4], system[off:off+4])
	}
	if !bytes.Equal(head, system) {
		return sid, Descriptor{}, fmt.Errorf("the image's first %d bytes are not the system's", len(system))
	}
	if ok && int(binary.LittleEndian.Uint32(img[off:])) != len(img)-ptr {
		return sid, Descriptor{}, fmt.Errorf("the PE header's SizeOfRawData is not the image's")
	}
	if bad := checkImage(sid, len(system), img); len(bad) > 0 {
		return sid, Descriptor{}, fmt.Errorf("the image is the system, but behind it: %s", strings.Join(bad, "; "))
	}
	d, err := readDescriptor(img[len(system):])
	return sid, d, err
}
