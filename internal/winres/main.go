// winres writes rsrc_windows_amd64.syso and rsrc_windows_arm64.syso, the COFF .rsrc
// objects that go build links into the Windows executables so that their PE headers carry
// a VS_VERSION_INFO resource (ProductName, ProductVersion and the rest, which SignPath
// Foundation's artifact configuration checks before signing).
package main

import (
	"encoding/binary"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"unicode/utf16"
)

const (
	productName    = "k15-studio"
	companyName    = "FileSherlock"
	legalCopyright = "Copyright (C) 2026 FileSherlock"
)

func main() {
	dir := flag.String("dir", ".", "directory to write rsrc_windows_*.syso into")
	flag.Parse()
	if flag.NArg() != 1 {
		fmt.Fprintln(os.Stderr, "usage: go run ./internal/winres [-dir DIR] VERSION")
		os.Exit(2)
	}
	ver := strings.TrimPrefix(flag.Arg(0), "v")
	if ver == "" {
		fmt.Fprintln(os.Stderr, "winres: empty version")
		os.Exit(2)
	}
	for _, arch := range []string{"amd64", "arm64"} {
		orig := fmt.Sprintf("k15-studio-windows-%s.exe", arch)
		syso, err := buildSyso(arch, ver, orig)
		if err != nil {
			fmt.Fprintln(os.Stderr, "winres:", err)
			os.Exit(1)
		}
		out := filepath.Join(*dir, fmt.Sprintf("rsrc_windows_%s.syso", arch))
		if err := os.WriteFile(out, syso, 0o644); err != nil {
			fmt.Fprintln(os.Stderr, "winres:", err)
			os.Exit(1)
		}
	}
}

func buildSyso(arch, version, originalFilename string) ([]byte, error) {
	var machine, relType uint16
	switch arch {
	case "amd64":
		machine = 0x8664 // IMAGE_FILE_MACHINE_AMD64
		relType = 0x0003 // IMAGE_REL_AMD64_ADDR32NB
	case "arm64":
		machine = 0xAA64 // IMAGE_FILE_MACHINE_ARM64
		relType = 0x0002 // IMAGE_REL_ARM64_ADDR32NB
	default:
		return nil, fmt.Errorf("unsupported arch %q", arch)
	}

	verInfo := buildVersionInfo(version, originalFilename)

	// .rsrc layout:
	//   0x00: root directory (16) + 1 entry (8): RT_VERSION (16) -> 0x18
	//   0x18: name directory (16) + 1 entry (8): ID 1            -> 0x30
	//   0x30: lang directory (16) + 1 entry (8): 0x0409 (en-US)  -> 0x48
	//   0x48: IMAGE_RESOURCE_DATA_ENTRY (16): OffsetToData=0x58 (relocated), Size=len(verInfo)
	//   0x58: VS_VERSIONINFO, padded to 4 bytes
	const dataEntryOff = 0x48
	const dataOff = 0x58
	rsrcLen := align4(dataOff + len(verInfo))
	rsrc := make([]byte, rsrcLen)

	// Root directory: 1 ID entry -> 0x18
	putU16(rsrc[0x0e:], 1)
	putU32(rsrc[0x10:], 16) // RT_VERSION
	putU32(rsrc[0x14:], 0x80000000|0x18)

	// Name directory: 1 ID entry -> 0x30
	putU16(rsrc[0x18+0x0e:], 1)
	putU32(rsrc[0x28:], 1) // VS_VERSION_INFO
	putU32(rsrc[0x2c:], 0x80000000|0x30)

	// Language directory: 1 ID entry -> 0x48 (leaf)
	putU16(rsrc[0x30+0x0e:], 1)
	putU32(rsrc[0x40:], 0x0409)
	putU32(rsrc[0x44:], dataEntryOff)

	// Leaf IMAGE_RESOURCE_DATA_ENTRY
	putU32(rsrc[dataEntryOff+0:], dataOff)
	putU32(rsrc[dataEntryOff+4:], uint32(len(verInfo)))
	copy(rsrc[dataOff:], verInfo)

	// COFF object: file header (20) + section header (40) + rsrc + 1 reloc (10) + 1 symbol (18) + string table (4)
	const fileHdrLen = 20
	const sectHdrLen = 40
	const relocLen = 10
	const symLen = 18
	const strTabLen = 4

	rawOff := uint32(fileHdrLen + sectHdrLen)
	relocOff := rawOff + uint32(len(rsrc))
	symOff := relocOff + relocLen
	buf := make([]byte, int(symOff)+symLen+strTabLen)

	// COFF File Header
	putU16(buf[0:], machine)
	putU16(buf[2:], 1) // NumberOfSections
	putU32(buf[8:], symOff)
	putU32(buf[12:], 1)      // NumberOfSymbols
	putU16(buf[18:], 0x0004) // IMAGE_FILE_LINE_NUMS_STRIPPED

	// Section Header (.rsrc)
	sh := buf[fileHdrLen:]
	copy(sh[0:8], ".rsrc")
	putU32(sh[16:], uint32(len(rsrc))) // SizeOfRawData
	putU32(sh[20:], rawOff)            // PointerToRawData
	putU32(sh[24:], relocOff)          // PointerToRelocations
	putU16(sh[32:], 1)                 // NumberOfRelocations
	putU32(sh[36:], 0x40000040)        // IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ

	// Section Data
	copy(buf[rawOff:], rsrc)

	// Relocation at dataEntryOff against symbol 0 (.rsrc)
	rel := buf[relocOff:]
	putU32(rel[0:], dataEntryOff)
	putU32(rel[4:], 0)
	putU16(rel[8:], relType)

	// Symbol 0: .rsrc static section symbol
	sym := buf[symOff:]
	copy(sym[0:8], ".rsrc")
	putU16(sym[12:], 1) // SectionNumber = 1
	sym[16] = 3         // IMAGE_SYM_CLASS_STATIC

	// Empty COFF string table (length = 4)
	putU32(buf[int(symOff)+symLen:], strTabLen)
	return buf, nil
}

func buildVersionInfo(version, originalFilename string) []byte {
	maj, min, pat, bld := parseQuad(version)
	fixed := make([]byte, 52)
	putU32(fixed[0:], 0xFEEF04BD) // VS_FFI_SIGNATURE
	putU32(fixed[4:], 0x00010000) // VS_FFI_STRUCVERSION
	putU32(fixed[8:], uint32(maj)<<16|uint32(min))
	putU32(fixed[12:], uint32(pat)<<16|uint32(bld))
	putU32(fixed[16:], uint32(maj)<<16|uint32(min))
	putU32(fixed[20:], uint32(pat)<<16|uint32(bld))
	putU32(fixed[24:], 0x0000003F) // VS_FFI_FILEFLAGSMASK
	putU32(fixed[32:], 0x00040004) // VOS_NT_WINDOWS32
	putU32(fixed[36:], 0x00000001) // VFT_APP

	pairs := [][2]string{
		{"CompanyName", companyName},
		{"FileDescription", productName},
		{"FileVersion", version},
		{"InternalName", productName},
		{"LegalCopyright", legalCopyright},
		{"OriginalFilename", originalFilename},
		{"ProductName", productName},
		{"ProductVersion", version},
	}
	var strNodes [][]byte
	for _, kv := range pairs {
		val := utf16Z(kv[1])
		strNodes = append(strNodes, verNode(1, kv[0], val, uint16(len(val)/2), nil))
	}
	strTable := verNode(1, "040904B0", nil, 0, strNodes)
	strFileInfo := verNode(1, "StringFileInfo", nil, 0, [][]byte{strTable})

	trans := []byte{0x09, 0x04, 0xB0, 0x04} // 0x0409 (en-US), 0x04B0 (UTF-16LE)
	varNode := verNode(0, "Translation", trans, uint16(len(trans)), nil)
	varFileInfo := verNode(1, "VarFileInfo", nil, 0, [][]byte{varNode})

	return verNode(0, "VS_VERSION_INFO", fixed, uint16(len(fixed)), [][]byte{strFileInfo, varFileInfo})
}

func verNode(wType uint16, key string, val []byte, valLen uint16, children [][]byte) []byte {
	k := utf16Z(key)
	b := make([]byte, 6+len(k))
	putU16(b[2:], valLen)
	putU16(b[4:], wType)
	copy(b[6:], k)
	for len(b)%4 != 0 {
		b = append(b, 0)
	}
	b = append(b, val...)
	for _, c := range children {
		for len(b)%4 != 0 {
			b = append(b, 0)
		}
		b = append(b, c...)
	}
	putU16(b[0:], uint16(len(b)))
	return b
}

func utf16Z(s string) []byte {
	u := utf16.Encode([]rune(s))
	u = append(u, 0)
	b := make([]byte, len(u)*2)
	for i, v := range u {
		putU16(b[i*2:], v)
	}
	return b
}

func parseQuad(v string) (uint16, uint16, uint16, uint16) {
	if i := strings.IndexAny(v, "-+"); i >= 0 {
		v = v[:i]
	}
	var out [4]uint16
	parts := strings.Split(v, ".")
	for i := 0; i < len(parts) && i < 4; i++ {
		if n, err := strconv.ParseUint(parts[i], 10, 16); err == nil {
			out[i] = uint16(n)
		}
	}
	return out[0], out[1], out[2], out[3]
}

func align4(n int) int { return (n + 3) &^ 3 }

var putU16 = binary.LittleEndian.PutUint16
var putU32 = binary.LittleEndian.PutUint32
