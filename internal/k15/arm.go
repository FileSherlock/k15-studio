package k15

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"math/big"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf16"
)

// ---- k15-arm's tools/inc.py IN OUT: a NASM include of data and numbers, as GNU as reads it

const (
	incName = `[A-Za-z_.][\w.]*`
	incStr  = `"[^"]*"|'[^']*'`
)

var (
	incLine  = regexp.MustCompile(`^((?:` + incStr + `|[^;"'])*)(?:;(.*))?$`)
	incStrRe = regexp.MustCompile(incStr)
	incOnly  = regexp.MustCompile(`^(?:` + incStr + `)$`)
	incParts = regexp.MustCompile(`(?:` + incStr + `|[^,"'])+|,`)
	incForms = []struct {
		re   *regexp.Regexp
		form func(m []string) (string, error)
	}{
		{regexp.MustCompile(`(?i)^global\s+(` + incName + `(?:\s*,\s*` + incName + `)*)$`), func(m []string) (string, error) { return ".globl " + m[1], nil }},
		{regexp.MustCompile(`(?i)^%assign\s+(` + incName + `)\s+(.+)$`), func(m []string) (string, error) {
			e, err := incExpr(m[2])
			return ".set " + m[1] + ", " + e, err
		}},
		{regexp.MustCompile(`(?i)^(` + incName + `)\s+equ\s+(.+)$`), func(m []string) (string, error) {
			e, err := incExpr(m[2])
			return ".equ " + m[1] + ", " + e, err
		}},
		{regexp.MustCompile(`(?i)^align\s+([^,]+)$`), func(m []string) (string, error) {
			e, err := incExpr(m[1])
			return ".balign " + e, err
		}},
		{regexp.MustCompile(`(?i)^(` + incName + `):$`), func(m []string) (string, error) { return m[1] + ":", nil }},
		{regexp.MustCompile(`(?i)^(?:(` + incName + `):?\s+)?(d[bwdq])\s+(.+)$`), func(m []string) (string, error) {
			d, err := incData(strings.ToLower(m[2]), m[3])
			if m[1] != "" {
				d = m[1] + ": " + d
			}
			return d, err
		}},
	}
	errInc = errors.New("neither data nor a number")
)

func isWord(c byte) bool {
	return c == '_' || '0' <= c && c <= '9' || isASCIILetter(c) || c >= 0x80
}

// incExpr: a number as NASM writes it: `$` (where we are) is `.`
func incExpr(e string) (string, error) {
	if incStrRe.MatchString(e) {
		return "", errInc
	}
	e = pyStrip(e)
	b := []byte(e)
	out := make([]byte, len(b))
	copy(out, b)
	for i, c := range b {
		if c != '$' {
			continue
		}
		before := i > 0 && (isWord(b[i-1]) || b[i-1] == '$' || b[i-1] == '.')
		after := i+1 < len(b) && (isWord(b[i+1]) || b[i+1] == '$')
		if !before && !after {
			out[i] = '.'
		}
	}
	return string(out), nil
}

var asData = map[string]string{"db": ".byte", "dw": ".hword", "dd": ".long", "dq": ".quad"}

func incData(d, operands string) (string, error) {
	parts := incParts.FindAllString(operands, -1)
	if len(parts)%2 == 0 {
		return "", errInc
	}
	for i := 0; i < len(parts); i += 2 {
		if parts[i] == "," {
			return "", errInc
		}
	}
	var out, run []string
	for i := 0; i < len(parts); i += 2 {
		op := pyStrip(parts[i])
		switch {
		case d == "db" && incOnly.MatchString(op):
			if len(run) > 0 {
				out = append(out, ".byte "+strings.Join(run, ","))
			}
			out = append(out, `.ascii "`+strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(op[1:len(op)-1])+`"`)
			run = nil
		case op == "" || strings.Contains(op, "$"):
			return "", errInc
		default:
			e, err := incExpr(op)
			if err != nil {
				return "", err
			}
			run = append(run, e)
		}
	}
	if len(run) > 0 {
		out = append(out, asData[d]+" "+strings.Join(run, ","))
	}
	return strings.Join(out, "; "), nil
}

func incConvert(line string) (string, error) {
	l := pyStrip(line)
	m := incLine.FindStringSubmatchIndex(l)
	if m == nil {
		return "", errInc
	}
	said, comment := pyStrip(l[m[2]:m[3]]), ""
	if m[4] >= 0 { // (a comment, if only a ;)
		comment = "//" + l[m[4]:m[5]]
	}
	if said != "" {
		found := false
		for _, f := range incForms {
			if g := f.re.FindStringSubmatch(said); g != nil {
				s, err := f.form(g)
				if err != nil {
					return "", err
				}
				said, found = s, true
				break
			}
		}
		if !found {
			return "", errInc
		}
	}
	return pyStrip(said + " " + comment), nil
}

// Inc: inc.py IN OUT (OUT for no more eyes than IN is)
func Inc(src, dst string) error {
	data, err := os.ReadFile(src)
	if err != nil {
		return err
	}
	text := strings.ReplaceAll(strings.ReplaceAll(latin1(data), "\r\n", "\n"), "\r", "\n")
	lines := strings.SplitAfter(text, "\n")
	if lines[len(lines)-1] == "" {
		lines = lines[:len(lines)-1]
	}
	out := []string{"// " + filepath.Base(src) + " as GNU as reads it (tools/inc.py)"}
	for n, line := range lines {
		s, err := incConvert(line)
		if err != nil {
			l := []rune(pyStrip(line))
			return fmt.Errorf("inc.py: %s:%d: neither data nor a number: %s", src, n+1, string(l[:min(60, len(l))]))
		}
		out = append(out, s)
	}
	fi, err := os.Stat(src)
	if err != nil {
		return err
	}
	enc := []rune(strings.Join(out, "\n") + "\n")
	b := make([]byte, len(enc))
	for i, r := range enc {
		if r > 0xff {
			return errors.New("inc.py: not latin-1")
		}
		b[i] = byte(r)
	}
	if err := os.WriteFile(dst, b, fi.Mode().Perm()); err != nil {
		return err
	}
	cur, err := os.Stat(dst)
	if err != nil {
		return err
	}
	return os.Chmod(dst, cur.Mode().Perm()&fi.Mode().Perm())
}

// ---- k15-arm's tools/ecgen.py K15 OUT REGS: the curve machine's programs (the same every
// time: data/arm-ec.inc) and what `ecinit` reads, the private key among it (regs.inc)

var armRegsRe = regexp.MustCompile(`(?m)^(\w+): db ([\d,]+)$`)

// armPrograms: the programs' bytes, in the image's order (what X_... of ec.inc say)
func armPrograms() []byte {
	var img []byte
	for _, line := range strings.Split(string(dataFile("arm-ec.inc")), "\n") {
		if !strings.HasPrefix(line, "X_") {
			continue
		}
		_, list, ok := strings.Cut(line, ": .byte ")
		if !ok {
			continue
		}
		for _, n := range strings.Split(list, ",") {
			v, _ := strconv.Atoi(n)
			img = append(img, byte(v))
		}
	}
	return img
}

func leNum(b []byte) *big.Int {
	r := make([]byte, len(b))
	for i := range b {
		r[len(b)-1-i] = b[i]
	}
	return new(big.Int).SetBytes(r)
}

// ECGen: ecgen.py K15 OUT REGS
func ECGen(out, regs string) error {
	text, err := os.ReadFile(regs)
	if err != nil {
		return err
	}
	db := map[string][]byte{}
	for _, m := range armRegsRe.FindAllStringSubmatch(string(text), -1) {
		var b []byte
		for _, n := range strings.Split(m[2], ",") {
			v, err := strconv.Atoi(n)
			if err != nil || v > 255 {
				return errors.New("ecgen: regs.inc")
			}
			b = append(b, byte(v))
		}
		db[m[1]] = b
	}
	if len(db["REGC"]) != 64 || len(db["NLOW"]) != 24 || len(db["EDC"]) != 128 {
		return errors.New("ecgen: regs.inc is not what gen.py writes")
	}
	img := armPrograms()
	z := leNum(img[:32])
	if mod(z, p256).Sign() == 0 {
		return errors.New("ecgen: the programs' first bytes")
	}
	z = mul(z, inv(bigR, p256)) // (in Montgomery's form, as all of P-256 is: z / R)
	gx, gy := leNum(db["REGC"][:32]), leNum(db["REGC"][32:])
	z2 := mul(z, z)
	regc := append(le(mod(mul(gx, z2), p256), 32), le(mod(mul(gy, mul(z2, z)), p256), 32)...)
	z = leNum(regc[:32])
	if mod(z, p25519).Sign() == 0 {
		return errors.New("ecgen: the X of G")
	}
	bx, by := leNum(db["EDC"][:32]), leNum(db["EDC"][32:64])
	edc := append(append(append([]byte(nil), db["EDC"][64:96]...), le(mod(mul(bx, z), p25519), 32)...), le(mod(mul(by, z), p25519), 32)...)

	var r strings.Builder
	r.WriteString("// generated by tools/ecgen.py (k15's tools/gen.py): SECRET (holds the private key)\n")
	for _, kv := range []struct {
		n string
		b []byte
	}{{"NLOW", db["NLOW"]}, {"EDC", edc}, {"REGC", regc}} {
		nums := make([]string, len(kv.b))
		for i, c := range kv.b {
			nums[i] = strconv.Itoa(int(c))
		}
		r.WriteString(kv.n + ": .byte " + strings.Join(nums, ",") + "\n")
	}
	if err := os.MkdirAll(out, 0o777); err != nil {
		return err
	}
	if err := put(filepath.Join(out, "regs.inc"), []byte(r.String()), true); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(out, "ec.inc"), dataFile("arm-ec.inc"), 0o666)
}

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

// ---- k15-arm's Makefile: the image for PLAT=hz or rpi4 (virt: tests)

// armPrefix: the toolchain's (toolchain/usr unpacked in the checkout, else the system's)
// (the libraries the toolchain's programs need are its own: LD_LIBRARY_PATH says so, for
// those programs alone)
func (b *Build) armPrefix() (string, []string) {
	if fi, err := os.Stat(filepath.Join(b.Arm, "toolchain/usr/bin")); err == nil && fi.IsDir() {
		return filepath.Join(b.Arm, "toolchain/usr/bin/aarch64-linux-gnu-"),
			[]string{"LD_LIBRARY_PATH=" + filepath.Join(b.Arm, "toolchain/usr/lib/x86_64-linux-gnu")}
	}
	return "aarch64-linux-gnu-", nil
}

// ArmGen: gen.py and pack.py into OUT/k15, and what the image includes of them, for GNU as
func (b *Build) ArmGen(e Env) error {
	n := filepath.Join(b.Out, "k15")
	if err := os.MkdirAll(n, 0o700); err != nil {
		return err
	}
	return b.Gen(e, n)
}

func (b *Build) ArmPack(e Env) error {
	n := filepath.Join(b.Out, "k15")
	if err := b.PackSite(e, n); err != nil {
		return err
	}
	for _, f := range []string{"conf.inc", "gen.inc", "site.inc"} {
		if err := Inc(filepath.Join(n, f), filepath.Join(b.Out, f)); err != nil {
			return err
		}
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
	return ECGen(b.Out, filepath.Join(n, "regs.inc"))
}

// ArmAssemble: as, ld, objcopy: OUT/kernel8.img
func (b *Build) ArmAssemble(e Env, plat string) error {
	if plat != "hz" && plat != "rpi4" {
		return fmt.Errorf("PLAT=%s?", plat)
	}
	x, env := b.armPrefix()
	virt, hz := "0", "0"
	if plat == "hz" {
		virt, hz = "1", "1"
	}
	args := []string{x + "as", "-march=armv8-a", "--fatal-warnings", "--defsym", "TEST=0", "--defsym", "VIRT=" + virt,
		"--defsym", "HZ=" + hz, "-I", "src", "-I", b.Out, "-I", "test"}
	if plat == "hz" { // (CRYPTO=1: a Neoverse-N1 has the instructions, a Pi 4's Cortex-A72 has not)
		args = append(args, "--defsym", "CRYPTO=1")
	}
	args = append(args, "--defsym", "GEN=1")
	if b.IP != "" {
		d, err := asdef(b.IP, "")
		if err != nil {
			return err
		}
		args = append(args, "--defsym", "OURIP="+strings.TrimPrefix(d[0], "-DOURIP="))
	}
	if b.IP6 != "" {
		hi, lo, err := ip6Halves(b.IP6)
		if err != nil {
			return err
		}
		args = append(args, "--defsym", "OURIP6=1", "--defsym", fmt.Sprintf("IP6A=0x%016x", hi), "--defsym", fmt.Sprintf("IP6B=0x%016x", lo))
	}
	o, lst, elf, img := filepath.Join(b.Out, "os.o"), filepath.Join(b.Out, "os.lst"), filepath.Join(b.Out, "os.elf"), filepath.Join(b.Out, "kernel8.img")
	if err := run(e, b.Arm, env, append(args, "-alms="+lst, "-o", o, "src/os.s")...); err != nil {
		return err
	}
	if err := ownerOnly(o, lst); err != nil {
		return err
	}
	if err := run(e, b.Arm, env, x+"ld", "-nostdlib", "--no-warn-rwx-segments", "-T", "link.ld", "-Map="+filepath.Join(b.Out, "os.map"), "-o", elf, o); err != nil {
		return err
	}
	if err := ownerOnly(elf); err != nil {
		return err
	}
	if err := run(e, b.Arm, env, x+"objcopy", "-O", "binary", elf, img); err != nil {
		return err
	}
	if err := ownerOnly(img); err != nil {
		return err
	}
	ii, _ := os.Stat(img)
	si, _ := os.Stat(filepath.Join(b.Out, "site.bin"))
	e.Log(fmt.Sprintf("%s: %d bytes, of which the site: %d", img, ii.Size(), si.Size()))
	return nil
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
		func() error { return b.Prepare(ToolsArmBuild) },
		func() error { return b.ArmGen(e) },
		func() error { return b.ArmPack(e) },
		func() error { return b.ArmAssemble(e, plat) },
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
