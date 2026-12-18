package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"
)

// a STORAGE_DEVICE_DESCRIPTOR, as a USB card reader's
func TestParseStorageDescriptor(t *testing.T) {
	b := make([]byte, 128)
	b[10] = 1 // RemovableMedia
	put := func(at int, s string, off int) {
		binary.LittleEndian.PutUint32(b[at:], uint32(off))
		copy(b[off:], s+"\x00")
	}
	put(12, "Generic ", 40)
	put(16, "STORAGE DEVICE  ", 60)
	put(24, "000000009407", 90)
	binary.LittleEndian.PutUint32(b[28:], busUSB)
	d, err := parseStorageDescriptor(b)
	if err != nil {
		t.Fatal(err)
	}
	if d.vendor != "Generic" || d.product != "STORAGE DEVICE" || d.serial != "000000009407" || !d.removable || d.busName() != "usb" || !d.isCardBus() {
		t.Fatalf("%+v", d)
	}
	b[10] = 0
	binary.LittleEndian.PutUint32(b[28:], 0x11) // NVMe
	if d, _ := parseStorageDescriptor(b); d.isCardBus() {
		t.Fatal("an NVMe disk is a card")
	}
	if _, err := parseStorageDescriptor(b[:20]); err == nil {
		t.Fatal("too short, and read")
	}
	for id, ok := range map[string]bool{`\\.\PhysicalDrive3`: true, `\\.\PhysicalDrive12`: true, `\\.\C:`: false, `\\.\PhysicalDrive3\x`: false, "/dev/disk3": false} {
		if cardIDWin.MatchString(id) != ok {
			t.Errorf("%q: %v", id, !ok)
		}
	}
}

func TestVolumeExtents(t *testing.T) {
	b := make([]byte, 8+24*2)
	binary.LittleEndian.PutUint32(b, 2)
	binary.LittleEndian.PutUint32(b[8:], 4)
	binary.LittleEndian.PutUint64(b[8+16:], 64<<20)
	binary.LittleEndian.PutUint32(b[32:], 4)
	binary.LittleEndian.PutUint64(b[32+16:], 1<<20)
	if got := volumeExtents(b); len(got) != 1 || got[4] != 65<<20 {
		t.Fatalf("%v", got)
	}
}

// the card as a file: the image written through firstLast is the image, and the first MiB
// went last
type order struct {
	*os.File
	writes []int64
}

func (o *order) WriteAt(p []byte, off int64) (int, error) {
	o.writes = append(o.writes, off)
	return o.File.WriteAt(p, off)
}

func TestFirstLast(t *testing.T) {
	dir := t.TempDir()
	img := make([]byte, 20<<20)
	for i := range img {
		img[i] = byte(i*7 + i>>20)
	}
	os.WriteFile(filepath.Join(dir, "img"), img, 0o600)
	in, _ := os.Open(filepath.Join(dir, "img"))
	defer in.Close()
	f, _ := os.Create(filepath.Join(dir, "card"))
	defer f.Close()
	o := &order{File: f}
	fl := newFirstLast(o)
	if err := copyTo(context.Background(), fl, in, int64(len(img)), func(string) {}); err != nil {
		t.Fatal(err)
	}
	for _, off := range o.writes {
		if off < 1<<20 {
			t.Fatalf("written at %d before the end: %v", off, o.writes)
		}
	}
	if err := fl.flush(); err != nil {
		t.Fatal(err)
	}
	if last := o.writes[len(o.writes)-1]; last != 0 {
		t.Fatalf("the first MiB not last: %v", o.writes)
	}
	got, _ := os.ReadFile(filepath.Join(dir, "card"))
	if !bytes.Equal(got, img) {
		t.Fatal("the card is not the image")
	}
	if err := compareCard(context.Background(), f, in, int64(len(img)), func(string) {}); err != nil {
		t.Fatal(err)
	}
	f.WriteAt([]byte{0}, 5<<20)
	if err := compareCard(context.Background(), f, in, int64(len(img)), func(string) {}); err == nil {
		t.Fatal("a card that differs passes")
	}
}
