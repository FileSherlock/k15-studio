package main

import (
	"slices"
	"strings"
	"testing"
)

// diskutil info -plist and list -plist, as macOS writes them, of an SD card in a Mac's own
// reader, and of the Mac's own disk
const macCardInfo = `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>BusProtocol</key>
	<string>Secure Digital</string>
	<key>DeviceIdentifier</key>
	<string>disk4</string>
	<key>DeviceNode</key>
	<string>/dev/disk4</string>
	<key>Ejectable</key>
	<true/>
	<key>IORegistryEntryName</key>
	<string>SD Card Reader Media</string>
	<key>Internal</key>
	<true/>
	<key>MediaName</key>
	<string>SD Card Reader</string>
	<key>OSInternalMedia</key>
	<false/>
	<key>Removable</key>
	<true/>
	<key>RemovableMedia</key>
	<true/>
	<key>RemovableMediaOrExternalDevice</key>
	<true/>
	<key>Size</key>
	<integer>31914983424</integer>
	<key>VirtualOrPhysical</key>
	<string>Physical</string>
	<key>Whole</key>
	<true/>
	<key>WritableMedia</key>
	<true/>
	<key>Bootable</key>
	<false/>
	<key>SMARTStatus</key>
	<string>Not Supported</string>
	<key>MediaType</key>
	<data>
	AAEC
	</data>
	<key>Fragments</key>
	<array>
		<real>1.5</real>
	</array>
</dict>
</plist>`

const macCardList = `<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0">
<dict>
	<key>AllDisksAndPartitions</key>
	<array>
		<dict>
			<key>Content</key>
			<string>FDisk_partition_scheme</string>
			<key>DeviceIdentifier</key>
			<string>disk4</string>
			<key>Partitions</key>
			<array>
				<dict>
					<key>Content</key>
					<string>Windows_FAT_32</string>
					<key>DeviceIdentifier</key>
					<string>disk4s1</string>
					<key>MountPoint</key>
					<string>/Volumes/bootfs</string>
					<key>Size</key>
					<integer>536870912</integer>
					<key>VolumeName</key>
					<string>bootfs</string>
				</dict>
				<dict>
					<key>Content</key>
					<string>Linux</string>
					<key>DeviceIdentifier</key>
					<string>disk4s2</string>
					<key>Size</key>
					<integer>4294967296</integer>
				</dict>
			</array>
			<key>Size</key>
			<integer>31914983424</integer>
		</dict>
	</array>
</dict>
</plist>`

func plistOf(t *testing.T, s string) pl {
	v, err := parsePlist(strings.NewReader(s))
	if err != nil {
		t.Fatal(err)
	}
	return pl(v.(map[string]any))
}

func TestDarwinCard(t *testing.T) {
	info := plistOf(t, macCardInfo)
	if b, _ := info["MediaType"].([]byte); !slices.Equal(b, []byte{0, 1, 2}) || info.list("Fragments")[0] != 1.5 {
		t.Fatalf("data and real: %v %v", info["MediaType"], info["Fragments"])
	}
	disk := pl(plistOf(t, macCardList).list("AllDisksAndPartitions")[0].(map[string]any))
	c, ok := darwinCard(info, disk)
	if !ok {
		t.Fatal("the SD card is not a card")
	}
	if c.ID != "/dev/disk4" || c.Name != "SD Card Reader" || c.Size != 31914983424 || c.Bus != "secure digital" || c.Locked ||
		c.Key != "SD Card Reader Media:SD Card Reader:31914983424" {
		t.Fatalf("%+v", c)
	}
	if want := []string{"bootfs, Windows_FAT_32, 536 MB, mounted at /Volumes/bootfs", "Linux, 4.3 GB"}; !slices.Equal(c.Parts, want) {
		t.Fatalf("parts %q", c.Parts)
	}
	if !cardIDMac.MatchString(c.ID) {
		t.Fatal("its id would be refused")
	}

	// the Mac's own disk; an empty reader; a locked card
	own := plistOf(t, strings.NewReplacer("Secure Digital", "Apple Fabric", "<key>RemovableMedia</key>\n\t<true/>", "<key>RemovableMedia</key>\n\t<false/>",
		"<key>RemovableMediaOrExternalDevice</key>\n\t<true/>", "<key>RemovableMediaOrExternalDevice</key>\n\t<false/>").Replace(macCardInfo))
	if _, ok := darwinCard(own, pl{}); ok {
		t.Fatal("the Mac's own disk is a card")
	}
	empty := plistOf(t, strings.Replace(macCardInfo, "31914983424", "0", 1))
	if _, ok := darwinCard(empty, pl{}); ok {
		t.Fatal("an empty reader is a card")
	}
	locked := plistOf(t, strings.Replace(macCardInfo, "<key>WritableMedia</key>\n\t<true/>", "<key>WritableMedia</key>\n\t<false/>", 1))
	if c, _ := darwinCard(locked, pl{}); !c.Locked {
		t.Fatal("a locked card is not said to be")
	}
}
