package k15

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
)

// ---- k15's tools/mkimage.py SYSTEM GEN IMAGE [-4 IPV4] [-6 IPV6]: an x86 image of a system
// and a site, the same bytes; mkimage.py verify SYSTEM IMAGE; and its locate (mkdisk.py).
//
// The systems are k15's make systems (systems/x86: x86-{dhcp,fixed}[-v6].bin, with boot.bin
// and efi.bin, which make the disk around any of them, and their SHA256SUMS). An image is the
// system, and behind its last byte (DESC) the descriptor (80 bytes), the key, the chain
// (EECERT) and the site, at once: nothing of the system changes.

// X86System: the system with an IPv4 address of its own or not (DHCP), with IPv6 or not; its
// name (as k15's make systems calls it) and bytes, which must be what SHA256SUMS says
func X86System(fixed, v6 bool) (string, []byte, error) {
	name := "x86" + map[bool]string{true: "-fixed", false: "-dhcp"}[fixed] + map[bool]string{true: "-v6", false: ""}[v6]
	b, err := builtIn("systems/x86", name+".bin")
	return name, b, err
}

// X86Disk: boot.bin and efi.bin, the boot sector and the EFI application of every x86 disk
func X86Disk() (boot, efi []byte, err error) {
	if boot, err = builtIn("systems/x86", "boot.bin"); err != nil {
		return nil, nil, err
	}
	efi, err = builtIn("systems/x86", "efi.bin")
	return boot, efi, err
}

// X86Systems: how many x86 systems are built in, every one of them (and boot.bin and efi.bin)
// what SHA256SUMS says
func X86Systems() (int, error) {
	if _, _, err := X86Disk(); err != nil {
		return 0, err
	}
	n := 0
	for _, fixed := range []bool{false, true} {
		for _, v6 := range []bool{false, true} {
			if _, _, err := X86System(fixed, v6); err != nil {
				return n, err
			}
			n++
		}
	}
	return n, nil
}

// builtIn: a file of dir in systems/, which must be what dir's SHA256SUMS says
func builtIn(dir, file string) ([]byte, error) {
	b, err := systems.ReadFile(dir + "/" + file)
	if err != nil {
		return nil, err
	}
	sums, err := systems.ReadFile(dir + "/SHA256SUMS")
	if err != nil {
		return nil, err
	}
	if !bytes.Contains(sums, []byte(sha256hex(b)+"  "+file+"\n")) {
		return nil, fmt.Errorf("the system %s is not the one SHA256SUMS names", strings.TrimSuffix(file, ".bin"))
	}
	return b, nil
}

const (
	x86Magic  = "k15x"
	x86DVer   = 1
	x86Rest   = chMax + 1040 // what else a handshake puts in its transcript: the chain may have the rest
	x86LowMax = 768 << 20    // an image ends below 2 MiB + x86LowMax
	x86ETagAt = 33           // where pack.py puts a 304's ETag,
	x86ETagN  = 18           //   and its length
	mb2       = 0x200000
)

// X86SysID: what an x86 system's last 16 bytes say that an image depends on
type X86SysID struct {
	Flags byte
	Load  uint32 // where it is loaded: 1 MiB and DELTA
}

func x86SysID(system []byte) (X86SysID, error) {
	n := len(system)
	if n < 0x1000 || n > 0x10000 {
		return X86SysID{}, fmt.Errorf("that is no k15 system (its length)")
	}
	t := system[n-sysIDLen:]
	if string(t[:4]) != x86Magic {
		return X86SysID{}, fmt.Errorf("that is no k15 system (no SYSID at its end)")
	}
	if t[4] != x86DVer {
		return X86SysID{}, fmt.Errorf("the system's descriptor is version %d, this tool's %d: a mkimage.py of the same commit", t[4], x86DVer)
	}
	load, lowMax := binary.LittleEndian.Uint32(t[8:]), binary.LittleEndian.Uint32(t[12:])
	if t[6] != x86ETagAt || t[7] != x86ETagN || lowMax != x86LowMax || load < 0x100000 || load >= 0x101000 {
		return X86SysID{}, fmt.Errorf("the system is not one this tool knows (its ETag place, its room, or where it is loaded)")
	}
	return X86SysID{Flags: t[5], Load: load}, nil
}

// X86Variant: an x86 system's name as make systems gives it (and what else it was made with)
func X86Variant(flags byte) string {
	s := "x86" + map[bool]string{true: "-fixed", false: "-dhcp"}[flags&fOurIP != 0] + map[bool]string{true: "-v6", false: ""}[flags&fOurIP6 != 0]
	for _, m := range []struct {
		n   string
		yes bool
	}{{"NOTSO", flags&fTSO == 0}, {"test options", flags&fTest != 0}, {"DEBUG", flags&fDebug != 0}} {
		if m.yes {
			s += ", " + m.n
		}
	}
	return s
}

// X86Descriptor: an x86 image's descriptor: the fields k15-arm's has too, and LOW (in its
// spare bytes: what the image takes beyond 2 MiB, in whole pages of 2 MiB)
type X86Descriptor struct {
	Descriptor
	LOW uint32
}

func (d *X86Descriptor) bytes() []byte {
	b := d.Descriptor.bytes() // (descLen bytes, then zeros up to the key)
	binary.LittleEndian.PutUint32(b[76:], d.LOW)
	return b
}

// x86Memory: where an image of end bytes, loaded at load, puts what is ours: LOW, and BSSOFF,
// where that memory begins
func x86Memory(load uint32, end int64) (low, bssoff int64) {
	low = (int64(load)+end+mb2-1)/mb2*mb2 - mb2
	return low, mb2 + low
}

// MkImageX86: mkimage.py SYSTEM GEN [-4 ip] [-6 ip6]: the image's bytes (GEN: where gen.py
// and pack.py wrote). An error if they do not fit the system, or the system does not take
// the addresses given; its words are mkimage.py's. What is made is checked as verify checks.
func MkImageX86(system []byte, gen, ip, ip6 string) ([]byte, error) {
	sid, err := x86SysID(system)
	if err != nil {
		return nil, err
	}
	fail := func(f string, a ...any) ([]byte, error) { return nil, fmt.Errorf(f, a...) }
	if (sid.Flags&fOurIP != 0) != (ip != "") {
		if sid.Flags&fOurIP != 0 {
			return fail("this system (%s) has an IPv4 address of its own: give one (-4, make IP=)", X86Variant(sid.Flags))
		}
		return fail("this system (%s) asks a DHCP server for its address: no -4 (or the -fixed system)", X86Variant(sid.Flags))
	}
	if (sid.Flags&fOurIP6 != 0) != (ip6 != "") {
		if sid.Flags&fOurIP6 != 0 {
			return fail("this system (%s) answers on IPv6: give its address (-6, make IP6=)", X86Variant(sid.Flags))
		}
		return fail("this system (%s) has no IPv6: no -6 (or the -v6 system)", X86Variant(sid.Flags))
	}
	var d X86Descriptor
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
	if s["ETAG_AT"] != x86ETagAt || s["ETAG_LEN"] != x86ETagN {
		return fail("pack.py puts the ETag at %d, %d bytes; the system looks for it at %d, %d bytes: another k15",
			s["ETAG_AT"], s["ETAG_LEN"], x86ETagAt, x86ETagN)
	}
	if s["AT_OFF"] != (s["PT_MASK"]+1)*8 || s["PT_MASK"]&(s["PT_MASK"]+1) != 0 {
		return fail("site.inc's path table is not pack.py's")
	}
	p80 := s["P80_LEN"]
	if p80 < 1 || p80 >= obMax {
		return fail("what port 80 says is %d bytes: 1 up to %d (P80=redirect, or a smaller page)", p80, obMax-1)
	}
	chain := len(eecert)
	if chain+x86Rest > transcript {
		return fail("the certificate chain is %d bytes: no more than %d", chain, transcript-x86Rest)
	}
	// (16 bits each in the descriptor: mkimage.py's struct would not take more)
	if max(s["A_404"], s["A_405"], s["A_400"]) > 0xffff {
		return fail("the site has more responses than the descriptor can name")
	}

	at := len(system) // DESC
	end := at + dEECERT + chain + len(site)
	low, bssoff := x86Memory(sid.Load, int64(end))
	if low > x86LowMax {
		return fail("the image is %d MiB: no more than %d", end>>20, (x86LowMax+mb2-int(sid.Load))>>20)
	}
	d.ROLAST, d.BSSOFF, d.EECERTLen = uint32(end-1-at), uint32(bssoff), uint32(chain)
	d.SiteOff, d.SiteLen = uint32(dEECERT+chain), uint32(len(site))
	d.PTMask, d.ATOff, d.P80Off, d.P80Len = uint32(s["PT_MASK"]), uint32(s["AT_OFF"]), uint32(s["P80_OFF"]), uint32(p80)
	d.OBMaxDivP80, d.P80Room = uint32(obMax/p80), uint32(max(0, 4096-p80))
	d.A404, d.A405, d.A400, d.HSShift, d.LOW = uint16(s["A_404"]), uint16(s["A_405"]), uint16(s["A_400"]), hsShift(chain), uint32(low)

	img := make([]byte, 0, end)
	img = append(img, system...)
	img = append(img, d.bytes()...)
	img = append(append(append(img, key...), eecert...), site...)
	if _, _, err := VerifyImageX86(system, img); err != nil { // (what verify would say of it: nothing)
		return fail("the image would not pass `verify`: %v", err)
	}
	return img, nil
}

func readX86Descriptor(img []byte, at int) X86Descriptor {
	d, _ := readDescriptor(img[at:])
	return X86Descriptor{Descriptor: d, LOW: binary.LittleEndian.Uint32(img[at+76:])}
}

// x86Whole: that the image whose system ends at at ends where its descriptor says, and that
// what the descriptor says of memory is what an image of its length needs
func x86Whole(img []byte, at int, load uint32) bool {
	d := readX86Descriptor(img, at)
	low, bssoff := x86Memory(load, int64(len(img)))
	return int64(d.ROLAST) == int64(len(img)-1-at) && int64(d.SiteOff) == dEECERT+int64(d.EECERTLen) &&
		int64(at)+int64(d.SiteOff)+int64(d.SiteLen) == int64(len(img)) && int64(d.LOW) == low && int64(d.BSSOFF) == bssoff
}

// LocateX86: where the system of an image ends (DESC), found from the image alone: the SYSID
// in front of a descriptor that says where the image ends, and does (mkdisk.py); -1 if none
func LocateX86(img []byte) int {
	from := 0x1000 - sysIDLen
	for from <= len(img) {
		i := bytes.Index(img[from:], []byte(x86Magic))
		if i < 0 {
			break
		}
		p := from + i
		if p > 0x10000 {
			break
		}
		at := p + sysIDLen
		if at+dEECERT <= len(img) && img[p+4] == x86DVer && x86Whole(img, at, binary.LittleEndian.Uint32(img[p+8:])) {
			return at
		}
		from = p + 1
	}
	return -1
}

// VerifyImageX86: mkimage.py verify: that img is system, with nothing changed and nothing
// behind it but what MkImageX86 puts there; the system's SYSID and the descriptor. Its words
// are mkimage.py's.
func VerifyImageX86(system, img []byte) (X86SysID, X86Descriptor, error) {
	sid, err := x86SysID(system)
	if err != nil {
		return sid, X86Descriptor{}, err
	}
	at := len(system)
	if len(img) < at || !bytes.Equal(img[:at], system) {
		return sid, X86Descriptor{}, fmt.Errorf("the image's first %d bytes are not the system's", at)
	}
	if len(img) < at+dEECERT || !x86Whole(img, at, sid.Load) {
		return sid, X86Descriptor{}, fmt.Errorf("the descriptor does not say where the image ends, or what it needs of memory")
	}
	d := readX86Descriptor(img, at)
	has6 := d.IP6 != [16]byte{}
	want6 := uint16(0)
	if has6 {
		want6 = ip6sum(d.IP6)
	}
	if (d.OURIP != 0) != (sid.Flags&fOurIP != 0) || has6 != (sid.Flags&fOurIP6 != 0) || d.IP6S != want6 {
		return sid, d, fmt.Errorf("the descriptor's addresses are not the ones this system takes")
	}
	chain, p80, mask := int64(d.EECERTLen), int64(d.P80Len), int64(d.PTMask)
	if d.HSShift != hsShift(int(chain)) || chain+x86Rest > transcript || p80 < 1 || p80 >= obMax ||
		int64(d.OBMaxDivP80) != obMax/p80 || int64(d.P80Room) != max(0, 4096-p80) ||
		int64(d.ATOff) != (mask+1)*8 || mask&(mask+1) != 0 || !bytes.Equal(img[at+descLen:at+76], make([]byte, 3)) {
		return sid, d, fmt.Errorf("the descriptor is not what this tool makes of its chain and site")
	}
	return sid, d, nil
}
