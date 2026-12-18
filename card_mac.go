package main

import (
	"fmt"
	"regexp"
	"strings"
)

// cardIDMac: a card's id on macOS, as the page sends it back: its whole disk's device
var cardIDMac = regexp.MustCompile(`^/dev/disk[0-9]+$`)

// What macOS's diskutil says of a disk, read into a Card (card_darwin.go runs diskutil): here
// for every system, so that it is tested everywhere.

// darwinCard: a whole disk, as diskutil info says it, if it is one to write a card to:
// physical, not the system's, removable or outside the Mac (or an SD card in its own reader),
// with a medium in it
func darwinCard(info, listed pl) (Card, bool) {
	bus := info.str("BusProtocol")
	size := info.num("Size")
	if size == 0 {
		size = info.num("TotalSize")
	}
	switch {
	case !info.yes("Whole"), info.yes("OSInternalMedia"), info.str("VirtualOrPhysical") == "Virtual", size == 0:
		return Card{}, false
	case !info.yes("RemovableMediaOrExternalDevice") && !info.yes("RemovableMedia") && info.yes("Internal") && bus != "Secure Digital":
		return Card{}, false
	}
	name := strings.Join(strings.Fields(info.str("MediaName")), " ")
	if name == "" {
		name = "Card"
	}
	dev := info.str("DeviceNode")
	if dev == "" {
		dev = "/dev/" + info.str("DeviceIdentifier")
	}
	c := Card{ID: dev, Device: dev, Name: name, Size: size, Bus: strings.ToLower(bus),
		Locked: info["WritableMedia"] != nil && !info.yes("WritableMedia"),
		Key:    fmt.Sprintf("%s:%s:%d", info.str("IORegistryEntryName"), name, size), Parts: []string{}}
	for _, p := range listed.list("Partitions") {
		part := pl(p.(map[string]any))
		var bits []string
		if v := part.str("VolumeName"); v != "" {
			bits = append(bits, v)
		}
		if t := part.str("Content"); t != "" {
			bits = append(bits, t)
		}
		bits = append(bits, gb(part.num("Size")))
		if m := part.str("MountPoint"); m != "" {
			bits = append(bits, "mounted at "+m)
		}
		c.Parts = append(c.Parts, strings.Join(bits, ", "))
	}
	return c, true
}
