package main

import (
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"strings"
	"unicode/utf16"
)

// An SD card for the Raspberry Pi 4: an MBR with one FAT32 partition (type 0x0C) from 4 MiB
// on, and the files in its root directory. The Pi's boot loader reads FAT16 and FAT32; this
// is always FAT32, which needs at least 65,525 clusters, so the partition is 64 MiB at
// least. The same files give the same image, byte for byte: the disk's and the volume's
// numbers are made of their hash, and every date is 1980-01-01.

type sdFile struct {
	name string
	data []byte
}

const (
	sec        = 512
	partStart  = 8192 // sectors: 4 MiB
	reserved   = 32
	numFATs    = 2
	minCluster = 65525
	fatDate    = 0x0021 // 1980-01-01
)

// writeSDCard writes the image to path and says how large it is.
func writeSDCard(path string, files []sdFile) (int64, error) {
	img, err := sdImage(files)
	if err != nil {
		return 0, err
	}
	tmp := path + ".part"
	if err := img.write(tmp); err != nil {
		os.Remove(tmp)
		return 0, err
	}
	return img.size, os.Rename(tmp, path)
}

type sdImg struct {
	size   int64
	pieces map[int64][]byte // offset -> bytes; the rest is zero
}

func (m *sdImg) write(path string) error {
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if err := f.Truncate(m.size); err != nil {
		f.Close()
		return err
	}
	for off, b := range m.pieces {
		if _, err := f.WriteAt(b, off); err != nil {
			f.Close()
			return err
		}
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

// fatGeometry: the partition for content bytes of files: what they take, a quarter more,
// and 16 MiB; 64 MiB at least; in whole MiB. Clusters of a sector up to 512 MiB, of 4 KiB
// above (so that there are always about twice the clusters FAT32 needs at least: what
// counts clusters a little wrongly near that line takes it for FAT16)
func fatGeometry(content int64) (partBytes, spc, fatSz, clusters int64) {
	partBytes = max(64<<20, (content+content/4+16<<20+(1<<20)-1)&^(1<<20-1))
	spc = 1
	if partBytes > 512<<20 {
		spc = 8
	}
	total := partBytes / sec
	fatSz = 1
	for {
		clusters = (total - reserved - numFATs*fatSz) / spc
		need := ((clusters+2)*4 + sec - 1) / sec
		if need <= fatSz {
			break
		}
		fatSz = need
	}
	return partBytes, spc, fatSz, (total - reserved - numFATs*fatSz) / spc
}

func sdImage(files []sdFile) (*sdImg, error) {
	h := sha256.New()
	for _, f := range files {
		if strings.ContainsAny(f.name, "/\\") || f.name == "" {
			return nil, fmt.Errorf("a file name like %q", f.name)
		}
		if len(f.data) == 0 {
			return nil, fmt.Errorf("%s is empty", f.name)
		}
		if int64(len(f.data)) > 0xFFFFFFFF {
			return nil, fmt.Errorf("%s is 4 GiB or more: FAT32 holds no such file", f.name)
		}
		fmt.Fprintf(h, "%s\x00%d\x00", f.name, len(f.data))
		h.Write(f.data)
	}
	sum := h.Sum(nil)

	// the root directory's entries
	dir, err := rootDir(files)
	if err != nil {
		return nil, err
	}

	var content int64
	for _, f := range files {
		content += int64(len(f.data))
	}
	partBytes, spc, fatSz, clusters := fatGeometry(content)
	if clusters < minCluster || clusters > 0x0FFFFFF5 {
		return nil, fmt.Errorf("%d clusters: no FAT32", clusters)
	}
	cb := spc * sec // bytes in a cluster
	total := partBytes / sec

	// where everything goes: the root directory from cluster 2, then each file
	clus := func(n int64) int64 { return (n + cb - 1) / cb }
	next := int64(2)
	alloc := func(bytes int64) int64 {
		first := next
		next += max(1, clus(bytes))
		return first
	}
	rootClusters := max(1, clus(int64(len(dir.bytes))+32)) // and an empty entry that ends it
	rootFirst := next
	next += rootClusters
	firsts := make([]int64, len(files))
	for i, f := range files {
		firsts[i] = alloc(int64(len(f.data)))
	}
	used := next - 2
	if used > clusters {
		return nil, errors.New("the files do not fit")
	}
	dir.setClusters(firsts)

	// the FAT: each file a chain of the clusters that follow each other
	fat := make([]byte, fatSz*sec)
	put := func(c, v int64) { binary.LittleEndian.PutUint32(fat[c*4:], uint32(v)) }
	put(0, 0x0FFFFFF8)
	put(1, 0x0FFFFFFF)
	chain := func(first, n int64) {
		for c := first; c < first+n-1; c++ {
			put(c, c+1)
		}
		put(first+n-1, 0x0FFFFFFF)
	}
	chain(rootFirst, rootClusters)
	for i, f := range files {
		chain(firsts[i], max(1, clus(int64(len(f.data)))))
	}

	// the boot sector, FSInfo, and their copies at sectors 6 and 7
	volID := binary.LittleEndian.Uint32(sum[4:])
	bs := make([]byte, sec)
	copy(bs, []byte{0xEB, 0x58, 0x90})
	copy(bs[3:], "K15STUDI")
	le16(bs[11:], sec)
	bs[13] = byte(spc)
	le16(bs[14:], reserved)
	bs[16] = numFATs
	bs[21] = 0xF8
	le16(bs[24:], 63)
	le16(bs[26:], 255)
	le32(bs[28:], partStart)
	le32(bs[32:], uint32(total))
	le32(bs[36:], uint32(fatSz))
	le32(bs[44:], uint32(rootFirst))
	le16(bs[48:], 1)
	le16(bs[50:], 6)
	bs[64] = 0x80
	bs[66] = 0x29
	le32(bs[67:], volID)
	copy(bs[71:], "K15BOOT    ")
	copy(bs[82:], "FAT32   ")
	copy(bs[90:], []byte{0xF4, 0xEB, 0xFD}) // not a disk to start a PC from: hlt
	bs[510], bs[511] = 0x55, 0xAA
	fsinfo := make([]byte, sec)
	le32(fsinfo[0:], 0x41615252)
	le32(fsinfo[484:], 0x61417272)
	le32(fsinfo[488:], uint32(clusters-used))
	le32(fsinfo[492:], uint32(next))
	le32(fsinfo[508:], 0xAA550000)

	// the MBR
	mbr := make([]byte, sec)
	copy(mbr[440:], sum[:4])
	pe := mbr[446:]
	pe[0] = 0x00
	copy(pe[1:], chs(partStart))
	pe[4] = 0x0C
	copy(pe[5:], chs(partStart+total-1))
	le32(pe[8:], partStart)
	le32(pe[12:], uint32(total))
	mbr[510], mbr[511] = 0x55, 0xAA

	p := int64(partStart * sec)
	img := &sdImg{size: p + total*sec, pieces: map[int64][]byte{}}
	img.pieces[0] = mbr
	img.pieces[p] = bs
	img.pieces[p+sec] = fsinfo
	img.pieces[p+6*sec] = bs
	img.pieces[p+7*sec] = fsinfo
	fatAt := p + reserved*sec
	for i := int64(0); i < numFATs; i++ {
		img.pieces[fatAt+i*fatSz*sec] = fat
	}
	data := fatAt + numFATs*fatSz*sec
	at := func(c int64) int64 { return data + (c-2)*cb }
	img.pieces[at(rootFirst)] = dir.bytes
	for i, f := range files {
		img.pieces[at(firsts[i])] = f.data
	}
	return img, nil
}

func le16(b []byte, v uint16) { binary.LittleEndian.PutUint16(b, v) }
func le32(b []byte, v uint32) { binary.LittleEndian.PutUint32(b, v) }

// chs: a sector's place as cylinder, head and sector of 255 heads and 63 sectors a track
// (what is past 1,023 cylinders says 1023/254/63)
func chs(lba int64) []byte {
	c, h, s := lba/(255*63), (lba/63)%255, lba%63+1
	if c > 1023 {
		c, h, s = 1023, 254, 63
	}
	return []byte{byte(h), byte(s) | byte((c>>2)&0xC0), byte(c)}
}

// the root directory: the volume's label, then each file, under its short name and, where
// that is not the name, its long one (VFAT) in front of it
type fatDir struct {
	bytes []byte
	at    []int // where each file's short entry is
}

func rootDir(files []sdFile) (*fatDir, error) {
	d := &fatDir{}
	label := make([]byte, 32)
	copy(label, "K15BOOT    ")
	label[11] = 0x08
	le16(label[24:], fatDate)
	d.bytes = append(d.bytes, label...)
	// (the names that are short names themselves first: a ~1 name made for a long one must
	// not take one of theirs)
	taken, names := map[string]bool{}, map[string]bool{}
	for _, f := range files {
		if names[strings.ToUpper(f.name)] {
			return nil, fmt.Errorf("two files are %s", f.name)
		}
		names[strings.ToUpper(f.name)] = true
		if short, _, fits := shortName(f.name); fits {
			if taken[short] {
				return nil, fmt.Errorf("two files are %s", f.name)
			}
			taken[short] = true
		}
	}
	for _, f := range files {
		short, lower, fits := shortName(f.name)
		if !fits {
			short = tailName(f.name, taken)
			taken[short] = true
		}
		if !fits {
			d.bytes = append(d.bytes, longEntries(f.name, short)...)
		}
		e := make([]byte, 32)
		copy(e, short)
		e[11] = 0x20
		e[12] = lower
		le16(e[16:], fatDate)
		le16(e[18:], fatDate)
		le16(e[24:], fatDate)
		le32(e[28:], uint32(len(f.data)))
		d.at = append(d.at, len(d.bytes))
		d.bytes = append(d.bytes, e...)
	}
	return d, nil
}

func (d *fatDir) setClusters(firsts []int64) {
	for i, at := range d.at {
		le16(d.bytes[at+20:], uint16(firsts[i]>>16))
		le16(d.bytes[at+26:], uint16(firsts[i]))
	}
}

const shortChars = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789!#$%&'()-@^_`{}~"

// shortName: the 8.3 name, when the name is one (in one case for the base and one for the
// extension: the NT flags 0x08 and 0x10 say which is lower case)
func shortName(name string) (string, byte, bool) {
	base, ext, _ := strings.Cut(name, ".")
	if strings.Contains(ext, ".") || len(base) < 1 || len(base) > 8 || len(ext) > 3 {
		return "", 0, false
	}
	var flags byte
	for i, part := range []string{base, ext} {
		up, low := strings.ToUpper(part), strings.ToLower(part)
		switch part {
		case up:
		case low:
			flags |= byte(0x08 << i)
		default:
			return "", 0, false
		}
		for _, r := range up {
			if !strings.ContainsRune(shortChars, r) {
				return "", 0, false
			}
		}
	}
	return fmt.Sprintf("%-8s%-3s", strings.ToUpper(base), strings.ToUpper(ext)), flags, true
}

// tailName: a short name for a long one, NAME~N.EXT
func tailName(name string, taken map[string]bool) string {
	base, ext := name, ""
	if i := strings.LastIndex(name, "."); i > 0 {
		base, ext = name[:i], name[i+1:]
	}
	clean := func(s string, n int) string {
		var b strings.Builder
		for _, r := range strings.ToUpper(s) {
			if b.Len() == n {
				break
			}
			if strings.ContainsRune(shortChars, r) {
				b.WriteRune(r)
			} else if r != ' ' && r != '.' {
				b.WriteByte('_')
			}
		}
		return b.String()
	}
	e := clean(ext, 3)
	for n := 1; ; n++ {
		tail := fmt.Sprintf("~%d", n)
		b := clean(base, 8-len(tail))
		if b == "" {
			b = "_"
		}
		s := fmt.Sprintf("%-8s%-3s", b+tail, e)
		if !taken[s] {
			return s
		}
	}
}

func shortSum(short string) byte {
	var s byte
	for i := 0; i < 11; i++ {
		s = (s&1)<<7 + s>>1 + short[i]
	}
	return s
}

// longEntries: the name in UTF-16, 13 characters an entry, the last part first
func longEntries(name, short string) []byte {
	u := utf16.Encode([]rune(name))
	n := (len(u) + 12) / 13
	chars := make([]uint16, n*13)
	for i := range chars {
		switch {
		case i < len(u):
			chars[i] = u[i]
		case i == len(u):
			chars[i] = 0
		default:
			chars[i] = 0xFFFF
		}
	}
	sum := shortSum(short)
	var out []byte
	for k := n; k >= 1; k-- {
		e := make([]byte, 32)
		e[0] = byte(k)
		if k == n {
			e[0] |= 0x40
		}
		e[11] = 0x0F
		e[13] = sum
		part := chars[(k-1)*13 : k*13]
		for i, c := range part {
			var off int
			switch {
			case i < 5:
				off = 1 + 2*i
			case i < 11:
				off = 14 + 2*(i-5)
			default:
				off = 28 + 2*(i-11)
			}
			le16(e[off:], c)
		}
		out = append(out, e...)
	}
	return out
}
