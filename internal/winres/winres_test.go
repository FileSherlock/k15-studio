package main

import (
	"debug/pe"
	"encoding/binary"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"unicode/utf16"
)

// TestLinkedPEVersionInfo builds real Windows amd64 and arm64 executables with the
// generated .syso files and checks the linked PE .rsrc RT_VERSION directory, its
// relocated RVA, VS_FIXEDFILEINFO, and every StringFileInfo attribute SignPath checks.
func TestLinkedPEVersionInfo(t *testing.T) {
	dir := t.TempDir()
	src := `package main
func main() {}
`
	if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module testpe\ngo 1.22\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "main.go"), []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}
	const ver = "0.1.2"
	for _, arch := range []string{"amd64", "arm64"} {
		orig := "k15-studio-windows-" + arch + ".exe"
		syso, err := buildSyso(arch, ver, orig)
		if err != nil {
			t.Fatalf("%s: %v", arch, err)
		}
		if err := os.WriteFile(filepath.Join(dir, "rsrc_windows_"+arch+".syso"), syso, 0o644); err != nil {
			t.Fatal(err)
		}
	}

	for _, arch := range []string{"amd64", "arm64"} {
		exe := filepath.Join(dir, "out-"+arch+".exe")
		cmd := exec.Command("go", "build", "-o", exe, ".")
		cmd.Dir = dir
		cmd.Env = append(os.Environ(), "CGO_ENABLED=0", "GOOS=windows", "GOARCH="+arch)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("go build windows/%s: %v\n%s", arch, err, out)
		}

		f, err := pe.Open(exe)
		if err != nil {
			t.Fatalf("pe.Open %s: %v", arch, err)
		}
		defer f.Close()

		sec := f.Section(".rsrc")
		if sec == nil {
			t.Fatalf("%s: missing .rsrc section", arch)
		}
		oh, ok := f.OptionalHeader.(*pe.OptionalHeader64)
		if !ok {
			t.Fatalf("%s: expected PE32+ header", arch)
		}
		resDir := oh.DataDirectory[pe.IMAGE_DIRECTORY_ENTRY_RESOURCE]
		if resDir.VirtualAddress != sec.VirtualAddress || resDir.Size == 0 {
			t.Fatalf("%s: resource data directory = %+v, section VA = %#x", arch, resDir, sec.VirtualAddress)
		}

		data, err := sec.Data()
		if err != nil {
			t.Fatalf("%s: .rsrc data: %v", arch, err)
		}
		// Walk RT_VERSION (16) -> 1 -> 0x0409 -> leaf data entry at 0x48
		if got := binary.LittleEndian.Uint32(data[0x10:]); got != 16 {
			t.Fatalf("%s: root entry type = %d, want 16 (RT_VERSION)", arch, got)
		}
		rva := binary.LittleEndian.Uint32(data[0x48:])
		size := binary.LittleEndian.Uint32(data[0x4c:])
		if rva != sec.VirtualAddress+0x58 {
			t.Fatalf("%s: leaf RVA = %#x, want %#x (relocation did not land)", arch, rva, sec.VirtualAddress+0x58)
		}
		blob := data[0x58 : 0x58+size]

		rootKey, rootVal, children := parseVerNode(t, blob)
		if rootKey != "VS_VERSION_INFO" {
			t.Fatalf("%s: root key = %q", arch, rootKey)
		}
		if sig := binary.LittleEndian.Uint32(rootVal[0:]); sig != 0xFEEF04BD {
			t.Fatalf("%s: VS_FIXEDFILEINFO sig = %#x", arch, sig)
		}
		if ms, ls := binary.LittleEndian.Uint32(rootVal[16:]), binary.LittleEndian.Uint32(rootVal[20:]); ms != 0x00000001 || ls != 0x00020000 {
			t.Fatalf("%s: fixed product version = %#x / %#x, want 0.1.2.0", arch, ms, ls)
		}

		if len(children) != 2 {
			t.Fatalf("%s: root children = %d, want 2", arch, len(children))
		}
		sfiKey, _, sfiChildren := parseVerNode(t, children[0])
		if sfiKey != "StringFileInfo" || len(sfiChildren) != 1 {
			t.Fatalf("%s: StringFileInfo = %q (%d children)", arch, sfiKey, len(sfiChildren))
		}
		stKey, _, stChildren := parseVerNode(t, sfiChildren[0])
		if stKey != "040904B0" {
			t.Fatalf("%s: StringTable key = %q", arch, stKey)
		}
		got := map[string]string{}
		for _, c := range stChildren {
			k, v, _ := parseVerNode(t, c)
			got[k] = decodeUTF16Z(v)
		}
		want := map[string]string{
			"ProductName":      "k15-studio",
			"ProductVersion":   ver,
			"FileVersion":      ver,
			"CompanyName":      "FileSherlock",
			"LegalCopyright":   "Copyright (C) 2026 FileSherlock",
			"OriginalFilename": "k15-studio-windows-" + arch + ".exe",
		}
		for k, w := range want {
			if got[k] != w {
				t.Errorf("%s: %s = %q, want %q", arch, k, got[k], w)
			}
		}
	}
}

func parseVerNode(t *testing.T, b []byte) (key string, val []byte, children [][]byte) {
	t.Helper()
	if len(b) < 6 {
		t.Fatalf("short version node: %d", len(b))
	}
	wLen := int(binary.LittleEndian.Uint16(b[0:]))
	wValLen := int(binary.LittleEndian.Uint16(b[2:]))
	wType := binary.LittleEndian.Uint16(b[4:])
	if wLen > len(b) {
		t.Fatalf("node wLength %d > %d", wLen, len(b))
	}
	b = b[:wLen]
	off := 6
	var ku []uint16
	for {
		u := binary.LittleEndian.Uint16(b[off:])
		off += 2
		if u == 0 {
			break
		}
		ku = append(ku, u)
	}
	key = string(utf16.Decode(ku))
	off = (off + 3) &^ 3
	valBytes := wValLen
	if wType == 1 {
		valBytes = wValLen * 2
	}
	val = b[off : off+valBytes]
	off += valBytes
	for off < len(b) {
		off = (off + 3) &^ 3
		if off >= len(b) {
			break
		}
		cLen := int(binary.LittleEndian.Uint16(b[off:]))
		if cLen <= 0 || off+cLen > len(b) {
			t.Fatalf("bad child length %d at %d (total %d)", cLen, off, len(b))
		}
		children = append(children, b[off:off+cLen])
		off += cLen
	}
	return key, val, children
}

func decodeUTF16Z(b []byte) string {
	var u []uint16
	for i := 0; i+1 < len(b); i += 2 {
		v := binary.LittleEndian.Uint16(b[i:])
		if v == 0 {
			break
		}
		u = append(u, v)
	}
	return string(utf16.Decode(u))
}
