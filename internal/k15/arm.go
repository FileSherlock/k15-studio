package k15

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"net/netip"
	"os"
	"path/filepath"
	"unicode/utf16"
)

// ---- k15-arm's tools/efidisk.py IMAGE DISK: a disk UEFI firmware starts IMAGE from: a
// protective MBR, a GPT (and its copy at the end), and from 1 MiB one EFI system partition,
// a FAT file system that holds IMAGE as EFI/BOOT/BOOTAA64.EFI. The same IMAGE, the same DISK.

const (
	sec      = 512
	espStart = 2048 // the partition's first sector: 1 MiB
)

// espGUID: C12A7328-F81F-11D2-BA4B-00A0C93EC93B, as GPT has it (bytes_le)
var espGUID = guidLE(mustHex("C12A7328F81F11D2BA4B00A0C93EC93B"))

func guidLE(b []byte) []byte {
	return append(append(append([]byte{b[3], b[2], b[1], b[0]}, b[5], b[4]), b[7], b[6]), b[8:16]...)
}

// uuid4: uuid.UUID(bytes=b, version=4).bytes_le
func uuid4(b []byte) []byte {
	u := append([]byte(nil), b...)
	u[6] = u[6]&0x0f | 0x40
	u[8] = u[8]&0x3f | 0x80
	return guidLE(u)
}

func efiFAT(data, ident []byte) []byte {
	ceil := func(a, b int) int { return (a + b - 1) / b }
	need := ceil(len(data), sec)
	n := need + 2 // clusters: the two directories, the file
	bits := 32
	switch {
	case n <= 4085-17:
		bits = 12
	case n <= 65525-17:
		bits = 16
	}
	floor := map[int]int{12: 0, 16: 4085 + 16, 32: 65525 + 16}[bits]
	if bits == 32 {
		n++
	}
	n = max(n, floor)
	reserved, rootsecs := 1, 1
	if bits == 32 {
		reserved, rootsecs = 32, 0
	}
	fatsecs := ceil(ceil((n+2)*bits, 8), sec)
	total := reserved + 2*fatsecs + rootsecs + n
	first := 2
	if bits == 32 {
		first = 3 // the first cluster behind the root directory
	}
	efi, boot, file := first, first+1, first+2

	entry := func(name string, attr byte, cluster, size int) []byte {
		e := make([]byte, 32)
		copy(e, name)
		e[11] = attr
		binary.LittleEndian.PutUint16(e[18:], 0x21)
		binary.LittleEndian.PutUint16(e[20:], uint16(cluster>>16))
		binary.LittleEndian.PutUint16(e[24:], 0x21)
		binary.LittleEndian.PutUint16(e[26:], uint16(cluster&0xffff))
		binary.LittleEndian.PutUint32(e[28:], uint32(size))
		return e
	}
	root := entry("EFI        ", 0x10, efi, 0)
	dirs := [][]byte{
		bytes.Join([][]byte{entry(".          ", 0x10, efi, 0), entry("..         ", 0x10, 0, 0), entry("BOOT       ", 0x10, boot, 0)}, nil),
		bytes.Join([][]byte{entry(".          ", 0x10, boot, 0), entry("..         ", 0x10, efi, 0), entry("BOOTAA64EFI", 0x20, file, len(data))}, nil),
	}
	end := 1<<min(bits, 28) - 1 // a chain's end
	chain := []int{end - 0xff + 0xf8, end}
	for range first - 2 {
		chain = append(chain, end)
	}
	chain = append(chain, end, end)
	for c := file + 1; c < file+need; c++ {
		chain = append(chain, c)
	}
	chain = append(chain, end)
	var table []byte
	switch bits {
	case 12:
		if len(chain)%2 == 1 {
			chain = append(chain, 0)
		}
		for i := 0; i < len(chain); i += 2 {
			v := uint32(chain[i] | chain[i+1]<<12)
			table = append(table, byte(v), byte(v>>8), byte(v>>16))
		}
	case 16:
		for _, c := range chain {
			table = binary.LittleEndian.AppendUint16(table, uint16(c))
		}
	default:
		for _, c := range chain {
			table = binary.LittleEndian.AppendUint32(table, uint32(c))
		}
	}
	table = ljust(table[:min(len(table), fatsecs*sec)], fatsecs*sec)

	small := total < 65536 && bits != 32
	bpb := make([]byte, 36)
	if bits != 32 {
		copy(bpb, "\xeb\x3c\x90")
	} else {
		copy(bpb, "\xeb\x58\x90")
	}
	copy(bpb[3:], "k15-arm ")
	binary.LittleEndian.PutUint16(bpb[11:], sec)
	bpb[13] = 1
	binary.LittleEndian.PutUint16(bpb[14:], uint16(reserved))
	bpb[16] = 2
	binary.LittleEndian.PutUint16(bpb[17:], uint16(16*rootsecs))
	if small {
		binary.LittleEndian.PutUint16(bpb[19:], uint16(total))
	}
	bpb[21] = 0xf8
	if bits != 32 {
		binary.LittleEndian.PutUint16(bpb[22:], uint16(fatsecs))
	}
	binary.LittleEndian.PutUint16(bpb[24:], 63)
	binary.LittleEndian.PutUint16(bpb[26:], 255)
	binary.LittleEndian.PutUint32(bpb[28:], espStart)
	if !small {
		binary.LittleEndian.PutUint32(bpb[32:], uint32(total))
	}
	if bits == 32 {
		ext := make([]byte, 28)
		binary.LittleEndian.PutUint32(ext, uint32(fatsecs))
		binary.LittleEndian.PutUint32(ext[8:], 2)
		binary.LittleEndian.PutUint16(ext[12:], 1)
		binary.LittleEndian.PutUint16(ext[14:], 6)
		bpb = append(bpb, ext...)
	}
	bpb = append(bpb, 0x80, 0, 0x29)
	bpb = append(bpb, ident...)
	bpb = append(bpb, fmt.Sprintf("NO NAME    FAT%d   ", bits)...)
	head := append(ljust(bpb, sec-2), 0x55, 0xaa)
	if bits == 32 {
		free := n + 2 - len(chain)
		info := make([]byte, 512)
		binary.LittleEndian.PutUint32(info, 0x41615252)
		binary.LittleEndian.PutUint32(info[484:], 0x61417272)
		binary.LittleEndian.PutUint32(info[488:], uint32(free))
		next := uint32(0xffffffff)
		if free != 0 {
			next = uint32(len(chain))
		}
		binary.LittleEndian.PutUint32(info[492:], next)
		binary.LittleEndian.PutUint32(info[508:], 0xaa550000)
		head = append(ljust(append(head, info...), 6*sec), append(append([]byte(nil), head...), info...)...)
	}
	head = ljust(head, reserved*sec)
	var body []byte
	if bits == 32 {
		body = append(body, ljust(root, sec)...)
	}
	for _, d := range dirs {
		body = append(body, ljust(d, sec)...)
	}
	body = append(body, data...)
	out := append(append(head, table...), table...)
	if bits != 32 {
		out = append(out, ljust(root, sec)...)
	}
	return ljust(append(out, body...), total*sec)
}

func ljust(b []byte, n int) []byte {
	if len(b) >= n {
		return b
	}
	return append(b, make([]byte, n-len(b))...)
}

func efiGPT(part, ident []byte) []byte {
	last := espStart + len(part)/sec + 33 - 1 // the disk's last sector
	e := make([]byte, 128)
	copy(e, espGUID)
	copy(e[16:], ident[16:32])
	binary.LittleEndian.PutUint64(e[32:], espStart)
	binary.LittleEndian.PutUint64(e[40:], uint64(espStart+len(part)/sec-1))
	for i, u := range utf16.Encode([]rune("EFI system partition")) {
		binary.LittleEndian.PutUint16(e[56+2*i:], u)
	}
	entries := ljust(e, 128*128)
	header := func(me, other, table int) []byte {
		h := make([]byte, 92)
		copy(h, "EFI PART")
		binary.LittleEndian.PutUint32(h[8:], 0x10000)
		binary.LittleEndian.PutUint32(h[12:], 92)
		binary.LittleEndian.PutUint64(h[24:], uint64(me))
		binary.LittleEndian.PutUint64(h[32:], uint64(other))
		binary.LittleEndian.PutUint64(h[40:], 34)
		binary.LittleEndian.PutUint64(h[48:], uint64(last-33))
		copy(h[56:], ident[:16])
		binary.LittleEndian.PutUint64(h[72:], uint64(table))
		binary.LittleEndian.PutUint32(h[80:], 128)
		binary.LittleEndian.PutUint32(h[84:], 128)
		binary.LittleEndian.PutUint32(h[88:], crc32.ChecksumIEEE(entries))
		binary.LittleEndian.PutUint32(h[16:], crc32.ChecksumIEEE(h))
		return ljust(h, sec)
	}
	mbr := make([]byte, 512)
	copy(mbr[446:], "\x00\x00\x02\x00\xee\xff\xff\xff")
	binary.LittleEndian.PutUint32(mbr[454:], 1)
	binary.LittleEndian.PutUint32(mbr[458:], uint32(min(last, 0xffffffff)))
	mbr[510], mbr[511] = 0x55, 0xaa
	front := ljust(bytes.Join([][]byte{mbr, header(1, last, 2), entries}, nil), espStart*sec)
	return bytes.Join([][]byte{front, part, entries, header(last, 1, last-32)}, nil)
}

// EFIDisk: efidisk.py IMAGE DISK; what it says
func EFIDisk(image, disk string) (string, error) {
	data, err := os.ReadFile(image)
	if err != nil {
		return "", err
	}
	h := sha256.Sum256(data)
	ident := append(uuid4(h[:16]), uuid4(h[16:])...)
	d := efiGPT(efiFAT(data, ident[28:32]), ident)
	if err := os.WriteFile(disk, d, 0o666); err != nil {
		return "", err
	}
	return fmt.Sprintf("%s: %d bytes, %s as EFI/BOOT/BOOTAA64.EFI", disk, len(d), image), nil
}

// ---- k15-arm's Makefile: the image for PLAT=hz or rpi4, of a system built into this program
// (systems/: k15-arm's make systems) and what gen.py and pack.py make of the site and the
// certificate; nothing is assembled here

// ArmGen: gen.py into OUT/k15
func (b *Build) ArmGen(e Env) error {
	n := filepath.Join(b.Out, "k15")
	if err := os.MkdirAll(n, 0o700); err != nil {
		return err
	}
	return b.Gen(e, n)
}

// ArmPack: pack.py into OUT/k15, and what make copies of it to OUT (and the tests read)
func (b *Build) ArmPack(e Env) error {
	n := filepath.Join(b.Out, "k15")
	if err := b.PackSite(e, n); err != nil {
		return err
	}
	for _, f := range []string{"site.bin", "site.json", "page80.bin", "ca.pem", "name"} {
		d, err := os.ReadFile(filepath.Join(n, f))
		if err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(b.Out, f), d, 0o600); err != nil {
			return err
		}
	}
	return nil
}

// ArmImage: OUT/kernel8.img, of the system for plat and this build's addresses (and the
// system itself as OUT/system.bin, as make leaves it: it holds no secret)
func (b *Build) ArmImage(e Env, plat string) error {
	name, system, err := ArmSystem(plat, b.IP != "", b.IP6 != "", b.Pack.Mon)
	if err != nil {
		return err
	}
	img, err := MkImage(system, filepath.Join(b.Out, "k15"), b.IP, b.IP6)
	if err != nil {
		return fmt.Errorf("mkimage: %v", err)
	}
	if err := os.WriteFile(filepath.Join(b.Out, "system.bin"), system, 0o600); err != nil {
		return err
	}
	out := filepath.Join(b.Out, "kernel8.img")
	if err := put(out, img, true); err != nil {
		return err
	}
	h := sha256.Sum256(system)
	si, _ := os.Stat(filepath.Join(b.Out, "site.bin"))
	e.Log(fmt.Sprintf("%s: %d bytes: the system %s (%d bytes, sha256 %x), and behind it the descriptor, the key, the chain and the site (%d bytes)",
		out, len(img), name, len(system), h, si.Size()))
	if _, err := ArmMade(b.Out, b.Pack, b.Pack.Headers); err != nil {
		return err
	}
	e.Log(filepath.Join(b.Out, "made") + " says how it was made, and what it is without its key")
	return nil
}

// ArmMade: k15's tools/made.py OUT AS ASFLAGS, as k15-arm's make runs it: OUT/made, how the ARM image was made and
// what it is without its key. The lines are made.py's, as make writes them at ArmSource with
// the system it ships: the commit and the assembler that made the systems built in, the
// defines the system was assembled with (its variant's: what SYSID says); the line that says
// what packed the site says this program did.
func ArmMade(out string, o PackOptions, headersEnv string) (string, error) {
	image, err := os.ReadFile(filepath.Join(out, "kernel8.img"))
	if err != nil {
		return "", err
	}
	system, err := os.ReadFile(filepath.Join(out, "system.bin"))
	if err != nil {
		return "", err
	}
	site, err := os.ReadFile(filepath.Join(out, "site.bin"))
	if err != nil {
		return "", err
	}
	sid, d, err := VerifyImage(system, image)
	if err != nil {
		return "", fmt.Errorf("made: %v", err)
	}
	at := len(system) + dKey // where the key is: behind the descriptor
	keyless := !bytes.ContainsFunc(image[at:at+32], func(r rune) bool { return r != 0 })
	image = append([]byte(nil), image...)
	clear(image[at : at+32])
	if len(site) > len(image) || !bytes.Equal(image[len(image)-len(site):], site) {
		return "", errors.New("made: the image does not end with the site")
	}
	// (the Makefile's ASFLAGS, as it says them: TEST, VIRT, HZ, then the options, CRYPTO and
	// the variant, MON last; a shipped system has no option)
	bit := func(f byte) int {
		if sid.Flags&f != 0 {
			return 1
		}
		return 0
	}
	defines := fmt.Sprintf("--defsym TEST=0 --defsym VIRT=%d --defsym HZ=%d", bit(fVirt|fHZ), bit(fHZ))
	for _, m := range []struct {
		f byte
		d string
	}{{fCrypto, "CRYPTO=1"}, {fOurIP, "OURIP=1"}, {fOurIP6, "OURIP6=1"}} {
		if sid.Flags&m.f != 0 {
			defines += " --defsym " + m.d
		}
	}
	if sid.Mon {
		defines += " --defsym MON=1"
	}
	ourip, ip6 := "none", "none"
	if d.OURIP != 0 {
		var b [4]byte
		binary.LittleEndian.PutUint32(b[:], d.OURIP)
		ourip = netip.AddrFrom4(b).String()
	}
	if d.IP6 != [16]byte{} {
		ip6 = netip.AddrFrom16(d.IP6).String()
	}
	desc := fmt.Sprintf("ROLAST=%d BSSOFF=%d OURIP=%s EECERT_LEN=%d IP6=%s SITE_OFF=%d SITE_LEN=%d PT_MASK=%d AT_OFF=%d "+
		"P80_OFF=%d P80_LEN=%d OBMAX_DIV_P80=%d P80_ROOM=%d A_404=%d A_405=%d A_400=%d IP6S=%d HS_SHIFT=%d",
		d.ROLAST, d.BSSOFF, ourip, d.EECERTLen, ip6, d.SiteOff, d.SiteLen, d.PTMask, d.ATOff, d.P80Off, d.P80Len,
		d.OBMaxDivP80, d.P80Room, d.A404, d.A405, d.A400, d.IP6S, d.HSShift)
	gen, err := os.ReadFile(filepath.Join(out, "k15", "gen.inc"))
	if err != nil {
		return "", err
	}
	name, err := os.ReadFile(filepath.Join(out, "name"))
	if err != nil {
		return "", err
	}
	compress := "1"
	if !o.Compress {
		compress = "0"
	}
	key := "its 32 bytes"
	if keyless {
		key = "none (an image for comparing: it cannot sign)"
	}
	text := fmt.Sprintf(`commit: %s
assembler: %s
system: %s, %d bytes, sha256 %s
defines: %s
descriptor: %s
chain: %s
site: NAME=%s P80=%s HSTS=%s CACHE=%s COMPRESS=%s HEADERS=%s%s
packed with: %s
key: %s at %d
without its key, sha256 of
  the system (%d bytes): %s
  the site (%d bytes): %s
  the image (%d bytes): %s
`, ArmSource, ArmAssembler, sid.Variant(), len(system), sha256hex(system), defines, desc,
		sha256hex(gen), pyStrip(string(name)), orDefault(o.P80, "page"), o.HSTS, o.Cache, compress, headersEnv, madeMon(o), PackedWith,
		key, at, len(system), sha256hex(system), len(site), sha256hex(site), len(image), sha256hex(image))
	return text, os.WriteFile(filepath.Join(out, "made"), []byte(text), 0o666)
}

// ArmDisk: the disk UEFI starts the hz image from
func (b *Build) ArmDisk(e Env) error {
	said, err := EFIDisk(filepath.Join(b.Out, "kernel8.img"), filepath.Join(b.Out, "disk.img"))
	if err == nil {
		e.Log(said)
		err = ownerOnly(filepath.Join(b.Out, "disk.img"))
	}
	return err
}

// ARM: the whole image (make PLAT=hz or rpi4), and with disk the disk UEFI starts it from
func (b *Build) ARM(e Env, plat string, disk bool) error {
	for _, step := range []func() error{
		b.Prepare,
		func() error { return b.ArmGen(e) },
		func() error { return b.ArmPack(e) },
		func() error { return b.ArmImage(e, plat) },
		func() error {
			if disk {
				return b.ArmDisk(e)
			}
			return nil
		},
		b.Seal,
	} {
		if err := step(); err != nil {
			return err
		}
	}
	return nil
}

// Seal: the build's folder and the certificate's, for their owner's eyes only (chmod -R go=)
func (b *Build) Seal() error {
	for _, d := range b.ours() {
		if d == "" {
			continue
		}
		if err := ownerOnlyTree(d); err != nil {
			return err
		}
	}
	return nil
}
