package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"github.com/godbus/dbus/v5"
)

// On Linux the cards are UDisks' (org.freedesktop.UDisks2, on the system bus): it lists the
// drives, unmounts what is mounted from them, and opens one for writing to those who may,
// which polkit decides: on a desktop it asks for the password itself (as GNOME Disks does
// when it restores an image). Nothing is run for it, and k15-studio is never root.

const (
	udisks      = "org.freedesktop.UDisks2"
	udBlock     = udisks + ".Block"
	udDrive     = udisks + ".Drive"
	udPartition = udisks + ".Partition"
	udFS        = udisks + ".Filesystem"
)

type udObjects map[dbus.ObjectPath]map[string]map[string]dbus.Variant

func udisksObjects(ctx context.Context, conn *dbus.Conn) (udObjects, error) {
	var objs udObjects
	err := conn.Object(udisks, "/org/freedesktop/UDisks2").CallWithContext(ctx,
		"org.freedesktop.DBus.ObjectManager.GetManagedObjects", 0).Store(&objs)
	return objs, err
}

func systemBus() (*dbus.Conn, error) {
	conn, err := dbus.ConnectSystemBus()
	if err != nil {
		return nil, noCards(fmt.Sprintf("The system's D-Bus is not there (%v): save the image as a file instead.", err))
	}
	return conn, nil
}

func listCards(ctx context.Context) ([]Card, error) {
	conn, err := systemBus()
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	objs, err := udisksObjects(ctx, conn)
	if err != nil {
		var de dbus.Error
		if errors.As(err, &de) && strings.HasPrefix(de.Name, "org.freedesktop.DBus.Error.") {
			return nil, noCards("UDisks, which writes cards on Linux, is not running (Debian, Ubuntu: sudo apt install udisks2).")
		}
		return nil, err
	}
	return cardsOf(objs), nil
}

// cardsOf: the whole disks that are removable (or on USB or SD), with a medium in them, that
// the system neither uses nor hides
func cardsOf(objs udObjects) []Card {
	var cards []Card
	for path, ifs := range objs {
		b, ok := ifs[udBlock]
		if !ok {
			continue
		}
		if _, part := ifs[udPartition]; part {
			continue
		}
		drivePath, _ := b["Drive"].Value().(dbus.ObjectPath)
		d, ok := objs[drivePath][udDrive]
		if !ok || boolOf(b["HintIgnore"]) || boolOf(b["HintSystem"]) || boolOf(d["Optical"]) {
			continue
		}
		bus := strOf(d["ConnectionBus"])
		if !boolOf(d["Removable"]) && !boolOf(d["MediaRemovable"]) && bus != "usb" && bus != "sdio" {
			continue
		}
		size := int64(u64Of(b["Size"]))
		if size == 0 { // (a card reader with no card in it)
			continue
		}
		name := strings.Join(strings.Fields(strOf(d["Vendor"])+" "+strOf(d["Model"])), " ")
		if name == "" {
			name = "Card"
		}
		c := Card{ID: string(path), Device: cstr(b["PreferredDevice"]), Name: name, Size: size, Bus: bus,
			Locked: boolOf(b["ReadOnly"]), Key: fmt.Sprintf("%s:%d", strOf(d["Id"]), size), Parts: []string{}}
		if c.Device == "" {
			c.Device = cstr(b["Device"])
		}
		c.Parts = partsOf(objs, path)
		cards = append(cards, c)
	}
	sort.Slice(cards, func(i, j int) bool { return cards[i].Device < cards[j].Device })
	return cards
}

// partsOf: what is on a disk, as its partitions' (or its own) labels, kinds and sizes say
func partsOf(objs udObjects, disk dbus.ObjectPath) []string {
	type part struct {
		n    uint32
		text string
	}
	var parts []part
	say := func(b map[string]dbus.Variant, ifs map[string]map[string]dbus.Variant) string {
		var bits []string
		if l := strOf(b["IdLabel"]); l != "" {
			bits = append(bits, l)
		}
		if t := strOf(b["IdType"]); t != "" {
			bits = append(bits, t)
		}
		bits = append(bits, gb(int64(u64Of(b["Size"]))))
		if fs, ok := ifs[udFS]; ok && len(mountPoints(fs)) > 0 {
			bits = append(bits, "mounted at "+strings.Join(mountPoints(fs), ", "))
		}
		return strings.Join(bits, ", ")
	}
	for _, ifs := range objs {
		p, ok := ifs[udPartition]
		if !ok {
			continue
		}
		if t, _ := p["Table"].Value().(dbus.ObjectPath); t != disk {
			continue
		}
		parts = append(parts, part{uint32(u64Of(p["Number"])), say(ifs[udBlock], ifs)})
	}
	sort.Slice(parts, func(i, j int) bool { return parts[i].n < parts[j].n })
	out := []string{}
	for _, p := range parts {
		out = append(out, p.text)
	}
	if ifs := objs[disk]; len(out) == 0 && strOf(ifs[udBlock]["IdType"]) != "" { // (a filesystem on the whole disk)
		out = append(out, say(ifs[udBlock], ifs))
	}
	return out
}

func mountPoints(fs map[string]dbus.Variant) []string {
	var out []string
	if mps, ok := fs["MountPoints"].Value().([][]byte); ok {
		for _, m := range mps {
			out = append(out, string(bytes.TrimRight(m, "\x00")))
		}
	}
	return out
}

func boolOf(v dbus.Variant) bool  { b, _ := v.Value().(bool); return b }
func strOf(v dbus.Variant) string { s, _ := v.Value().(string); return s }
func u64Of(v dbus.Variant) uint64 {
	switch n := v.Value().(type) {
	case uint64:
		return n
	case uint32:
		return uint64(n)
	case int32:
		return uint64(n)
	}
	return 0
}
func cstr(v dbus.Variant) string {
	b, _ := v.Value().([]byte)
	return string(bytes.TrimRight(b, "\x00"))
}

// writeCard writes the image over the whole card, checks what is on the card against it,
// and leaves the card unmounted, to be taken out. The card must still be the one that was
// asked about (the same drive, the same size).
func writeCard(ctx context.Context, want Card, image string, log func(string)) error {
	img, err := os.Open(image)
	if err != nil {
		return err
	}
	defer img.Close()
	fi, err := img.Stat()
	if err != nil {
		return err
	}
	size := fi.Size()

	conn, err := systemBus()
	if err != nil {
		return err
	}
	defer conn.Close()
	objs, err := udisksObjects(ctx, conn)
	if err != nil {
		return err
	}
	var card *Card
	for _, c := range cardsOf(objs) {
		if c.ID == want.ID && c.Key == want.Key {
			card = &c
		}
	}
	switch {
	case card == nil:
		return errors.New("the card is not the one chosen any more (or it was taken out): choose it again")
	case card.Locked:
		return errors.New("the card is locked: slide the little switch on its side up, away from LOCK, and put it in again")
	case size > card.Size:
		return fmt.Errorf("the card is %s, and the image needs %s: a larger card", gb(card.Size), gb(size))
	}
	disk := dbus.ObjectPath(card.ID)

	// what is mounted from it, unmounted (as the desktop mounted it: no password)
	for path, ifs := range objs {
		fs, ok := ifs[udFS]
		if !ok || len(mountPoints(fs)) == 0 {
			continue
		}
		if t, _ := ifs[udPartition]["Table"].Value().(dbus.ObjectPath); t != disk && path != disk {
			continue
		}
		log("Unmounting " + strings.Join(mountPoints(fs), ", "))
		if err := conn.Object(udisks, path).CallWithContext(ctx, udFS+".Unmount", dbus.FlagAllowInteractiveAuthorization,
			map[string]dbus.Variant{}).Err; err != nil {
			return udisksErr("unmount "+strings.Join(mountPoints(fs), ", "), err)
		}
	}

	// opened for writing: here polkit asks for the password, on the desktop
	log("Opening " + card.Device + " for writing: your system may ask for your password.")
	opts := map[string]dbus.Variant{}
	blk := conn.Object(udisks, disk)
	var fd dbus.UnixFD
	err = blk.CallWithContext(ctx, udBlock+".OpenForRestore", dbus.FlagAllowInteractiveAuthorization, opts).Store(&fd)
	if isUnknownMethod(err) { // (a UDisks before 2.7)
		err = blk.CallWithContext(ctx, udBlock+".OpenDevice", dbus.FlagAllowInteractiveAuthorization, "w", opts).Store(&fd)
	}
	if err != nil {
		return udisksErr("open "+card.Device+" for writing", err)
	}
	dev := os.NewFile(uintptr(fd), card.Device)
	if err := copyTo(ctx, dev, img, size, log); err != nil {
		dev.Close()
		return err
	}
	// (the end of the card too: a GPT's copy there would make some systems see the old disk)
	if tail := int64(1 << 20); card.Size >= size+tail {
		if _, err := dev.WriteAt(make([]byte, tail), card.Size-tail); err != nil {
			dev.Close()
			return fmt.Errorf("writing the end of the card: %w", err)
		}
	}
	log("Making sure it is all on the card…")
	if err := dev.Sync(); err != nil {
		dev.Close()
		return fmt.Errorf("writing to the card: %w", err)
	}
	if err := dev.Close(); err != nil {
		return fmt.Errorf("writing to the card: %w", err)
	}
	log(fmt.Sprintf("Written: %d MiB.", size>>20))

	// read back past the system's cache (O_DIRECT), and compared
	if err := verifyCard(ctx, blk, img, size, log); err != nil {
		return err
	}

	// the system reads the new partition table; what the desktop mounts of it is unmounted
	blk.CallWithContext(ctx, udBlock+".Rescan", 0, map[string]dbus.Variant{})
	unmountNew(ctx, conn, disk, log)
	log("The card is ready: you can take it out.")
	return nil
}

// copyTo: the image onto the card, saying how far it is every tenth. Each 8 MiB is synced
// before the next, so that what is said is what the card has, not the system's cache.
func copyTo(ctx context.Context, dev *os.File, img *os.File, size int64, log func(string)) error {
	buf := make([]byte, 8<<20)
	var done int64
	next := size / 10
	for done < size {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		n, err := img.ReadAt(buf[:min(int64(len(buf)), size-done)], done)
		if n == 0 && err != nil {
			return err
		}
		if _, err := dev.WriteAt(buf[:n], done); err != nil {
			return fmt.Errorf("writing to the card at %d MiB: %w", done>>20, err)
		}
		if err := dev.Sync(); err != nil {
			return fmt.Errorf("writing to the card at %d MiB: %w", done>>20, err)
		}
		done += int64(n)
		if done >= next && done < size {
			log(fmt.Sprintf("Writing… %d%% (%d of %d MiB)", done*100/size, done>>20, size>>20))
			for next <= done {
				next += size / 10
			}
		}
	}
	return nil
}

// verifyCard: what the card holds, read past the cache, is the image. Where the card cannot
// be opened so (an old UDisks), it is said, and not an error.
func verifyCard(ctx context.Context, blk dbus.BusObject, img *os.File, size int64, log func(string)) error {
	var fd dbus.UnixFD
	err := blk.CallWithContext(ctx, udBlock+".OpenDevice", dbus.FlagAllowInteractiveAuthorization, "r",
		map[string]dbus.Variant{"flags": dbus.MakeVariant(int32(syscall.O_DIRECT))}).Store(&fd)
	if err != nil {
		log("(The card could not be read back to check it: " + err.Error() + ")")
		return nil
	}
	dev := os.NewFile(uintptr(fd), "card")
	defer dev.Close()
	log("Checking what is on the card…")
	const chunk = 4 << 20
	got := aligned(chunk)
	want := make([]byte, chunk)
	for off := int64(0); off < size; off += chunk {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		n := int(min(chunk, size-off))
		if _, err := io.ReadFull(io.NewSectionReader(img, off, int64(n)), want[:n]); err != nil {
			return err
		}
		if _, err := io.ReadFull(io.NewSectionReader(dev, off, int64(n)), got[:n]); err != nil {
			return fmt.Errorf("reading the card back at %d MiB: %w", off>>20, err)
		}
		if !bytes.Equal(got[:n], want[:n]) {
			return fmt.Errorf("the card does not hold what was written to it (at %d MiB): it may be worn out, or not as large as it says. Try another card", off>>20)
		}
	}
	log("Checked: the card holds the image.")
	return nil
}

// aligned: a buffer that starts on a 4 KiB boundary, as O_DIRECT wants
func aligned(n int) []byte {
	b := make([]byte, n+4096)
	off := int(-uintptr(unsafe.Pointer(&b[0])) & 4095)
	return b[off : off+n]
}

// unmountNew: the new partition, where the desktop has mounted it by itself (as it does as
// soon as it sees it), unmounted, so that the card can be taken out
func unmountNew(ctx context.Context, conn *dbus.Conn, disk dbus.ObjectPath, log func(string)) {
	for range 6 {
		time.Sleep(500 * time.Millisecond)
		objs, err := udisksObjects(ctx, conn)
		if err != nil {
			return
		}
		for path, ifs := range objs {
			if t, _ := ifs[udPartition]["Table"].Value().(dbus.ObjectPath); t != disk {
				continue
			}
			if fs, ok := ifs[udFS]; ok && len(mountPoints(fs)) > 0 {
				conn.Object(udisks, path).CallWithContext(ctx, udFS+".Unmount", 0, map[string]dbus.Variant{})
				log("(Unmounted the card's new partition, which your desktop had opened.)")
				return
			}
		}
	}
}

func isUnknownMethod(err error) bool {
	var de dbus.Error
	return errors.As(err, &de) && de.Name == "org.freedesktop.DBus.Error.UnknownMethod"
}

// udisksErr: what UDisks said, as the page is to say it
func udisksErr(what string, err error) error {
	var de dbus.Error
	if !errors.As(err, &de) {
		return fmt.Errorf("could not %s: %w", what, err)
	}
	msg := ""
	if len(de.Body) > 0 {
		msg, _ = de.Body[0].(string)
	}
	switch {
	case strings.HasSuffix(de.Name, ".NotAuthorizedDismissed"):
		return errors.New("the password was not given, so the card was not written")
	case strings.HasSuffix(de.Name, ".NotAuthorized"), strings.HasSuffix(de.Name, ".NotAuthorizedCanObtain"):
		return fmt.Errorf("your system did not let k15-studio %s (%s). Without a desktop to ask for the password, save the image as a file and write it with Raspberry Pi Imager", what, msg)
	case strings.HasSuffix(de.Name, ".DeviceBusy"):
		return fmt.Errorf("could not %s: a program has a file on the card open. Close it (and any window that shows the card), and try again", what)
	}
	if msg == "" {
		msg = de.Name
	}
	return fmt.Errorf("could not %s: %s", what, msg)
}
