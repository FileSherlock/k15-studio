package main

import (
	"bytes"
	"encoding/binary"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func testFiles(big int) []sdFile {
	mk := func(n int, seed byte) []byte {
		b := make([]byte, n)
		for i := range b {
			b[i] = seed + byte(i*7)
		}
		return b
	}
	return []sdFile{
		{"config.txt", []byte(piConfig(false))},
		{"start4.elf", append([]byte("\x7fELF"), mk(2298908, 1)...)},
		{"fixup4.dat", mk(5510, 2)},
		{"bcm2711-rpi-4-b.dtb", append([]byte{0xd0, 0x0d, 0xfe, 0xed}, mk(56403, 3)...)},
		{"kernel8.img", mk(big, 4)},
	}
}

// fsck.fat reads the partition as Linux would, and lists what is in it
func checkWithFsck(t *testing.T, img string, files []sdFile) {
	fsck, err := exec.LookPath("fsck.fat")
	if err != nil {
		t.Skip("no fsck.fat (dosfstools)")
	}
	b, err := os.ReadFile(img)
	if err != nil {
		t.Fatal(err)
	}
	if b[510] != 0x55 || b[511] != 0xAA || b[446+4] != 0x0C {
		t.Fatal("no MBR with a FAT32 partition")
	}
	start := int64(binary.LittleEndian.Uint32(b[446+8:])) * 512
	n := int64(binary.LittleEndian.Uint32(b[446+12:])) * 512
	if start+n != int64(len(b)) {
		t.Fatalf("the partition ends at %d, the image at %d", start+n, len(b))
	}
	part := filepath.Join(t.TempDir(), "part.img")
	if err := os.WriteFile(part, b[start:start+n], 0o600); err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command(fsck, "-n", "-v", "-l", part).CombinedOutput()
	t.Logf("%s", out)
	if err != nil {
		t.Fatalf("fsck.fat: %v", err)
	}
	s := string(out)
	if !strings.Contains(s, "32 bit entries") {
		t.Error("not FAT32")
	}
	// (it shows a short name in capitals, whatever its NT flags say, and a long one as it is)
	for _, f := range files {
		if !strings.Contains(s, "Checking file /"+f.name+" (") && !strings.Contains(s, "Checking file /"+strings.ToUpper(f.name)+"\n") {
			t.Errorf("%s is not listed", f.name)
		}
	}
	if strings.Contains(s, "differ") || strings.Contains(s, "Free cluster summary wrong") || strings.Contains(s, "will be") {
		t.Error("fsck.fat found something to fix")
	}
}

// each file's bytes are where its directory entry and its chain of clusters say
func readBack(t *testing.T, img []byte, files []sdFile) {
	start := int64(binary.LittleEndian.Uint32(img[446+8:])) * 512
	p := img[start:]
	spc := int64(p[13])
	rsvd := int64(binary.LittleEndian.Uint16(p[14:]))
	fatSz := int64(binary.LittleEndian.Uint32(p[36:]))
	root := int64(binary.LittleEndian.Uint32(p[44:]))
	fat := p[rsvd*512:]
	data := (rsvd + 2*fatSz) * 512
	cb := spc * 512
	chain := func(c int64) []byte {
		var out []byte
		for c < 0x0FFFFFF8 {
			out = append(out, p[data+(c-2)*cb:data+(c-1)*cb]...)
			c = int64(binary.LittleEndian.Uint32(fat[c*4:]) & 0x0FFFFFFF)
		}
		return out
	}
	dir := chain(root)
	found := 0
	var long []uint16
	for i := 0; i+32 <= len(dir) && dir[i] != 0; i += 32 {
		e := dir[i : i+32]
		if e[11] == 0x0F {
			var part []uint16
			for _, off := range []int{1, 3, 5, 7, 9, 14, 16, 18, 20, 22, 24, 28, 30} {
				part = append(part, binary.LittleEndian.Uint16(e[off:]))
			}
			long = append(part, long...)
			continue
		}
		if e[11]&0x08 != 0 {
			continue
		}
		name := ""
		if long != nil {
			for _, c := range long {
				if c == 0 || c == 0xFFFF {
					break
				}
				name += string(rune(c))
			}
			long = nil
		} else {
			base, ext := strings.TrimRight(string(e[:8]), " "), strings.TrimRight(string(e[8:11]), " ")
			if e[12]&0x08 != 0 {
				base = strings.ToLower(base)
			}
			if e[12]&0x10 != 0 {
				ext = strings.ToLower(ext)
			}
			name = base + "." + ext
		}
		first := int64(binary.LittleEndian.Uint16(e[20:]))<<16 | int64(binary.LittleEndian.Uint16(e[26:]))
		size := int(binary.LittleEndian.Uint32(e[28:]))
		for _, f := range files {
			if f.name == name {
				found++
				if got := chain(first); len(got) < size || !bytes.Equal(got[:size], f.data) {
					t.Errorf("%s: its bytes are not there", name)
				}
			}
		}
	}
	if found != len(files) {
		t.Errorf("%d of %d files found", found, len(files))
	}
}

func TestSDCard(t *testing.T) {
	sizes := []int{40000, 300 << 20} // clusters of 512 bytes
	if !testing.Short() {
		sizes = append(sizes, 420<<20) // and of 4 KiB
	}
	for _, big := range sizes {
		files := testFiles(big)
		path := filepath.Join(t.TempDir(), "sd.img")
		size, err := writeSDCard(path, files)
		if err != nil {
			t.Fatal(err)
		}
		t.Logf("%d bytes of kernel: an image of %d MiB", big, size>>20)
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		readBack(t, b, files)
		checkWithFsck(t, path, files)

		// the same files, the same bytes
		again := filepath.Join(t.TempDir(), "again.img")
		if _, err := writeSDCard(again, files); err != nil {
			t.Fatal(err)
		}
		if b2, _ := os.ReadFile(again); !bytes.Equal(b, b2) {
			t.Error("two images of the same files differ")
		}
	}
}

func TestShortNames(t *testing.T) {
	for name, want := range map[string]string{
		"config.txt": "CONFIG  TXT", "kernel8.img": "KERNEL8 IMG", "START4.ELF": "START4  ELF",
	} {
		got, _, ok := shortName(name)
		if !ok || got != want {
			t.Errorf("%s: %q %v", name, got, ok)
		}
	}
	for _, name := range []string{"bcm2711-rpi-4-b.dtb", "Config.txt", "a.b.c", "toolongname.txt"} {
		if _, _, ok := shortName(name); ok {
			t.Errorf("%s has no short name of its own", name)
		}
	}
	if got := tailName("bcm2711-rpi-4-b.dtb", map[string]bool{}); got != "BCM271~1DTB" {
		t.Errorf("tail name %q", got)
	}
}

// Clusters of 4 KiB only where there are about twice the clusters FAT32 needs: never near
// the line below which a FAT is FAT16
func TestFATGeometry(t *testing.T) {
	for content := int64(0); content <= 3<<30; content += 1 << 20 {
		part, spc, _, clusters := fatGeometry(content)
		if clusters < 120000 || clusters > 0x0FFFFFF5 {
			t.Fatalf("%d bytes of files: %d clusters", content, clusters)
		}
		if (spc == 8) != (part > 512<<20) {
			t.Fatalf("%d bytes of files: a partition of %d with %d sectors a cluster", content, part, spc)
		}
	}
}

// A long name's short name is never one a file has as its own (whatever their order), and
// a file of 4 GiB is refused
func TestShortNamesReserved(t *testing.T) {
	files := []sdFile{{"config-long.txt", []byte("a")}, {"CONFIG~1.TXT", []byte("b")}}
	d, err := rootDir(files)
	if err != nil {
		t.Fatal(err)
	}
	var shorts []string
	for _, at := range d.at {
		shorts = append(shorts, string(d.bytes[at:at+11]))
	}
	if shorts[0] == shorts[1] || shorts[1] != "CONFIG~1TXT" {
		t.Errorf("short names %q", shorts)
	}
	if _, err := rootDir([]sdFile{{"a.txt", []byte("a")}, {"A.TXT", []byte("b")}}); err == nil {
		t.Error("two files of one name")
	}
	if _, err := sdImage([]sdFile{{"big.img", make([]byte, 1<<32)}}); err == nil || !strings.Contains(err.Error(), "4 GiB") {
		t.Errorf("a file of 4 GiB: %v", err)
	}
}
