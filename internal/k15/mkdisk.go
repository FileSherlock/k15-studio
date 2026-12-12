package k15

import (
	"bytes"
	"encoding/binary"
	"errors"
	"os"
)

// MkDisk: k15's tools/mkdisk.py BOOT EFI OS OUT, the same bytes: a disk a BIOS boots and UEFI
// firmware too, of a whole image alone (its descriptor says that it ends where it does). Its first sector is the boot sector, with a partition table of one partition,
// a FAT16 file system with two files in it: os.bin, and EFI/BOOT/BOOTX64.EFI. Both are told
// where the image goes, where it is entered and how long it is (mkdisk.py says how).
func MkDisk(bootPath, efiPath, osPath, outPath string) error {
	var in [3][]byte
	for i, p := range []string{bootPath, efiPath, osPath} {
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		in[i] = b
	}
	boot, efi, osbin := in[0], in[1], in[2]
	if len(boot) != 512 || !bytes.Equal(boot[510:], []byte{0x55, 0xaa}) || !bytes.Equal(boot[420:510], make([]byte, 90)) {
		return errors.New("mkdisk: boot sector")
	}
	if len(efi) < 524 || string(efi[:2]) != "MZ" || len(efi)%512 != 0 || !bytes.Equal(efi[512:524], make([]byte, 12)) {
		return errors.New("mkdisk: EFI application")
	}
	if len(osbin) < 32 {
		return errors.New("mkdisk: the image's multiboot header")
	}
	u := func(i int) uint32 { return binary.LittleEndian.Uint32(osbin[4*i:]) }
	magic, flags, check, header, load, entry := u(0), u(1), u(2), u(3), u(4), u(7)
	if magic != 0x1BADB002 || magic+flags+check != 0 || flags&0x10000 == 0 {
		return errors.New("mkdisk: the image's multiboot header")
	}
	if header != load || load < 0x100000 || load >= 0x101000 || entry < load || uint64(entry) >= uint64(load)+uint64(len(osbin)) {
		return errors.New("mkdisk: where the image says it goes")
	}
	if desc := LocateX86(osbin); desc < 0 || binary.LittleEndian.Uint32(osbin[desc-sysIDLen+8:]) != load {
		return errors.New("mkdisk: a whole image of a k15 system (tools/mkimage.py), whose descriptor says it ends where it does")
	}
	ceil := func(a, b int) int { return (a + b - 1) / b }
	sectors := ceil(len(osbin), 512)
	pieces := ceil(sectors, 64) * 64 // (it reads whole pieces: they must be there)
	efi = append([]byte(nil), efi...)
	binary.LittleEndian.PutUint32(efi[512:], load)
	binary.LittleEndian.PutUint32(efi[516:], entry)
	binary.LittleEndian.PutUint32(efi[520:], uint32(len(osbin)))

	const root, dirs = 32, 2
	var spc, need, size, total, fat, clusters int
	for _, spc = range []int{1, 2, 4, 8, 16, 32, 64} {
		need = dirs + ceil(len(efi), 512*spc) + ceil(pieces, spc)
		size = max(8<<20, ceil(512*(2+2*256+root+need*spc), 1<<20)<<20)
		total = size/512 - 1
		fat = 1
		for {
			clusters = (total - 1 - 2*fat - root) / spc
			if clusters+2 <= fat*256 {
				break
			}
			fat++
		}
		if clusters <= 65524 {
			break
		}
	}
	if clusters < 4085 || clusters > 65524 || clusters < need {
		return errors.New("mkdisk: an image of this length does not fit a FAT16 file system")
	}
	data := 1 + 1 + 2*fat + root // the disk's sector that cluster 2 begins at
	atEFI := 2 + dirs
	atOS := atEFI + ceil(len(efi), 512*spc)
	first := data + (atOS-2)*spc // the image's first sector

	table := []uint16{0xFFF8, 0xFFFF, 0xFFFF, 0xFFFF}
	chain := func(start, length int) {
		n := ceil(length, 512*spc)
		for c := start + 1; c < start+n; c++ {
			table = append(table, uint16(c))
		}
		table = append(table, 0xFFFF)
	}
	chain(atEFI, len(efi))
	if len(table) != atOS {
		return errors.New("mkdisk: the clusters")
	}
	chain(atOS, len(osbin))

	entryOf := func(name string, cluster, length int, dir bool) []byte {
		e := make([]byte, 32)
		copy(e, name)
		e[11] = 0x20
		if dir {
			e[11] = 0x10
		}
		binary.LittleEndian.PutUint16(e[16:], 0x21) // (the date: 1 January 1980)
		binary.LittleEndian.PutUint16(e[18:], 0x21)
		binary.LittleEndian.PutUint16(e[24:], 0x21)
		binary.LittleEndian.PutUint16(e[26:], uint16(cluster))
		binary.LittleEndian.PutUint32(e[28:], uint32(length))
		return e
	}

	vbr := make([]byte, 512)
	copy(vbr, "\xEB\x3C\x90k15     ")
	le16 := func(at int, v int) { binary.LittleEndian.PutUint16(vbr[at:], uint16(v)) }
	le16(11, 512)
	vbr[13] = byte(spc)
	le16(14, 1)
	vbr[16] = 2
	le16(17, root*16)
	if total < 65536 {
		le16(19, total)
	}
	vbr[21] = 0xF8
	le16(22, fat)
	le16(24, 63)
	le16(26, 255)
	binary.LittleEndian.PutUint32(vbr[28:], 1)
	if total >= 65536 {
		binary.LittleEndian.PutUint32(vbr[32:], uint32(total))
	}
	vbr[36], vbr[38] = 0x80, 0x29
	copy(vbr[43:], "NO NAME    FAT16   ")
	vbr[510], vbr[511] = 0x55, 0xaa

	part := make([]byte, 16)
	copy(part, "\x80\x00\x02\x00\xEF\xFE\xFF\xFF")
	binary.LittleEndian.PutUint32(part[8:], 1)
	binary.LittleEndian.PutUint32(part[12:], uint32(total))
	b := append([]byte(nil), boot...)
	binary.LittleEndian.PutUint64(b[420:], uint64(first))
	binary.LittleEndian.PutUint32(b[428:], load)
	binary.LittleEndian.PutUint32(b[432:], entry)
	binary.LittleEndian.PutUint32(b[436:], uint32(sectors))
	copy(b[446:], part)

	fats := make([]byte, fat*512)
	for i, v := range table {
		binary.LittleEndian.PutUint16(fats[2*i:], v)
	}

	f, err := os.OpenFile(outPath, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o666)
	if err != nil {
		return err
	}
	head := bytes.Join([][]byte{b, vbr, fats, fats, entryOf("EFI        ", 2, 0, true), entryOf("OS      BIN", atOS, len(osbin), false)}, nil)
	writes := []struct {
		at   int64
		data []byte
	}{
		{0, head},
		{int64(data) * 512, append(append(entryOf(".          ", 2, 0, true), entryOf("..         ", 0, 0, true)...), entryOf("BOOT       ", 3, 0, true)...)},
		{int64(data+spc) * 512, append(append(entryOf(".          ", 3, 0, true), entryOf("..         ", 2, 0, true)...), entryOf("BOOTX64 EFI", atEFI, len(efi), false)...)},
		{int64(data+(atEFI-2)*spc) * 512, efi},
		{int64(data+(atOS-2)*spc) * 512, osbin},
	}
	for _, w := range writes {
		if _, err := f.WriteAt(w.data, w.at); err != nil {
			f.Close()
			return err
		}
	}
	if err := f.Truncate(int64(size)); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}
