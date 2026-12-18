package main

import (
	"slices"
	"testing"

	"github.com/godbus/dbus/v5"
)

// what UDisks says of a machine with a system disk, a card reader with a card, one without,
// and a loop device
func fakeUDisks() udObjects {
	v := dbus.MakeVariant
	blk := "/org/freedesktop/UDisks2/block_devices/"
	drv := "/org/freedesktop/UDisks2/drives/"
	return udObjects{
		dbus.ObjectPath(blk + "sda"): {udBlock: {"Drive": v(dbus.ObjectPath(drv + "ssd")), "Size": v(uint64(1e12)), "HintSystem": v(true),
			"PreferredDevice": v([]byte("/dev/sda\x00"))}},
		dbus.ObjectPath(drv + "ssd"): {udDrive: {"Id": v("SSD-1"), "ConnectionBus": v(""), "Model": v("SSD")}},
		dbus.ObjectPath(blk + "sdc"): {udBlock: {"Drive": v(dbus.ObjectPath(drv + "reader")), "Size": v(uint64(7818182656)),
			"PreferredDevice": v([]byte("/dev/sdc\x00"))}},
		dbus.ObjectPath(blk + "sdc2"): {
			udBlock:     {"Size": v(uint64(2e9)), "IdType": v("ext4"), "IdLabel": v("rootfs")},
			udPartition: {"Table": v(dbus.ObjectPath(blk + "sdc")), "Number": v(uint32(2))}},
		dbus.ObjectPath(blk + "sdc1"): {
			udBlock:     {"Size": v(uint64(67108864)), "IdType": v("vfat"), "IdLabel": v("bootfs")},
			udPartition: {"Table": v(dbus.ObjectPath(blk + "sdc")), "Number": v(uint32(1))},
			udFS:        {"MountPoints": v([][]byte{[]byte("/media/me/bootfs\x00")})}},
		dbus.ObjectPath(drv + "reader"): {udDrive: {"Id": v("Generic-STORAGE-DEVICE-9407"), "ConnectionBus": v("usb"),
			"Vendor": v("Generic"), "Model": v("STORAGE DEVICE  "), "Removable": v(true), "MediaRemovable": v(true)}},
		dbus.ObjectPath(blk + "sdd"):   {udBlock: {"Drive": v(dbus.ObjectPath(drv + "empty")), "Size": v(uint64(0))}},
		dbus.ObjectPath(drv + "empty"): {udDrive: {"Id": v("Empty"), "MediaRemovable": v(true)}},
		dbus.ObjectPath(blk + "loop0"): {udBlock: {"Drive": v(dbus.ObjectPath("/")), "Size": v(uint64(1e8))}},
	}
}

func TestCardsOf(t *testing.T) {
	cards := cardsOf(fakeUDisks())
	if len(cards) != 1 {
		t.Fatalf("%d cards: %+v", len(cards), cards)
	}
	c := cards[0]
	if c.ID != "/org/freedesktop/UDisks2/block_devices/sdc" || c.Device != "/dev/sdc" || c.Name != "Generic STORAGE DEVICE" ||
		c.Size != 7818182656 || c.Bus != "usb" || c.Key != "Generic-STORAGE-DEVICE-9407:7818182656" {
		t.Fatalf("%+v", c)
	}
	want := []string{"bootfs, vfat, 67 MB, mounted at /media/me/bootfs", "rootfs, ext4, 2.0 GB"}
	if !slices.Equal(c.Parts, want) {
		t.Fatalf("parts %q", c.Parts)
	}
	if !cardID.MatchString(c.ID) {
		t.Fatal("its id is refused")
	}
}
