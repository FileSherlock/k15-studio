package main

import (
	"encoding/binary"
	"fmt"
	"regexp"
	"strings"
)

// What Windows says of a disk, read (card_windows.go asks it): here for every system, so
// that it is tested everywhere.

// cardIDWin: a card's id on Windows, as the page sends it back: its physical drive
var cardIDWin = regexp.MustCompile(`^\\\\\.\\PhysicalDrive[0-9]{1,2}$`)

// the buses a card or a USB stick is on (STORAGE_BUS_TYPE)
const (
	busUSB = 0x07
	busSD  = 0x0C
	busMMC = 0x0D
)

// storageDevice: of a STORAGE_DEVICE_DESCRIPTOR (IOCTL_STORAGE_QUERY_PROPERTY), what it
// says the disk is: its maker's and product's names, serial number, bus, and whether its
// medium can be taken out
type storageDevice struct {
	vendor, product, serial string
	bus                     uint32
	removable               bool
}

func parseStorageDescriptor(b []byte) (storageDevice, error) {
	if len(b) < 36 {
		return storageDevice{}, fmt.Errorf("a storage descriptor of %d bytes", len(b))
	}
	str := func(at int) string {
		off := int(binary.LittleEndian.Uint32(b[at:]))
		if off == 0 || off >= len(b) {
			return ""
		}
		end := off
		for end < len(b) && b[end] != 0 {
			end++
		}
		return strings.Join(strings.Fields(string(b[off:end])), " ")
	}
	return storageDevice{
		removable: b[10] != 0,
		vendor:    str(12),
		product:   str(16),
		serial:    str(24),
		bus:       binary.LittleEndian.Uint32(b[28:]),
	}, nil
}

// isCardBus: a disk to write a card to: on USB or SD, or with a medium that is taken out
func (d storageDevice) isCardBus() bool {
	return d.removable || d.bus == busUSB || d.bus == busSD || d.bus == busMMC
}

func (d storageDevice) busName() string {
	switch d.bus {
	case busUSB:
		return "usb"
	case busSD, busMMC:
		return "sd"
	}
	return ""
}

// volumeExtents: the disks a volume is on (VOLUME_DISK_EXTENTS), and how much of each
func volumeExtents(b []byte) map[uint32]int64 {
	out := map[uint32]int64{}
	if len(b) < 8 {
		return out
	}
	n := int(binary.LittleEndian.Uint32(b))
	for i := 0; i < n && 8+24*(i+1) <= len(b); i++ {
		e := b[8+24*i:]
		out[binary.LittleEndian.Uint32(e)] += int64(binary.LittleEndian.Uint64(e[16:]))
	}
	return out
}

// firstLast: a card's writer for Windows, which mounts a volume as soon as it sees a
// partition table: what goes into the first MiB (the MBR, in front of the partition) is kept
// back and written last, by flush, once all behind it is on the card
type firstLast struct {
	card
	head  []byte // the first MiB (aligned), as it is to be
	have  bool
	limit int64
}

func newFirstLast(c card) *firstLast {
	return &firstLast{card: c, head: aligned(1 << 20), limit: 1 << 20}
}

func (f *firstLast) WriteAt(p []byte, off int64) (int, error) {
	n := len(p)
	if off < f.limit {
		k := min(int64(n), f.limit-off)
		copy(f.head[off:], p[:k])
		f.have = true
		p, off = p[k:], off+k
		if len(p) == 0 {
			return n, nil
		}
	}
	if _, err := f.card.WriteAt(p, off); err != nil {
		return 0, err
	}
	return n, nil
}

// flush: the first MiB, at last
func (f *firstLast) flush() error {
	if !f.have {
		return nil
	}
	if _, err := f.card.WriteAt(f.head, 0); err != nil {
		return fmt.Errorf("writing the start of the card: %w", err)
	}
	return f.card.Sync()
}
