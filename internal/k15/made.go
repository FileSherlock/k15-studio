package k15

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
)

// Made: k15's tools/made.py OUT DEFINES: OUT/made, how the image was made and what it is
// without its key (the hashes tools/repro.sh compares). The lines are made.py's, as make
// writes them at K15Source with the system it ships (systems/x86): the commit, the assembler
// that made the systems, the defines the system was assembled with (its variant's, and
// DELTA, which SYSID says: where it is loaded); the line that says what packed the site says
// this program did.
func Made(out string, o PackOptions, headersEnv string) (string, error) {
	image, err := os.ReadFile(filepath.Join(out, "os.bin"))
	if err != nil {
		return "", err
	}
	system, err := os.ReadFile(filepath.Join(out, "sys", "system.bin"))
	if err != nil {
		return "", err
	}
	site, err := os.ReadFile(filepath.Join(out, "site.bin"))
	if err != nil {
		return "", err
	}
	sid, d, err := VerifyImageX86(system, image)
	if err != nil {
		return "", fmt.Errorf("made: %v", err)
	}
	at := len(system) + dKey // where the key is: behind the descriptor
	keyless := !bytes.ContainsFunc(image[at:at+32], func(r rune) bool { return r != 0 })
	image = append([]byte(nil), image...)
	clear(image[at : at+32])
	if len(site) > len(image) || !bytes.Equal(image[len(image)-len(site):], site) {
		return "", errors.New("made: the image does not end with the site")
	}
	var defines []string
	if sid.Flags&fOurIP != 0 {
		defines = append(defines, "-DOURIP")
	}
	if sid.Flags&fOurIP6 != 0 {
		defines = append(defines, "-DOURIP6")
	}
	if sid.Mon {
		defines = append(defines, "-DMON")
	}
	defines = append(defines, fmt.Sprintf("-DDELTA=%d", sid.Load-0x100000))
	ourip, ip6 := "none", "none"
	if d.OURIP != 0 {
		var b [4]byte
		binary.LittleEndian.PutUint32(b[:], d.OURIP)
		ourip = netip.AddrFrom4(b).String()
	}
	if d.IP6 != [16]byte{} {
		ip6 = netip.AddrFrom16(d.IP6).String()
	}
	desc := fmt.Sprintf("ROLAST=%d BSSOFF=%d OURIP=%s EECERT_LEN=%d IP6=%s SITE_OFF=%d SITE_LEN=%d PT_MASK=%d AT_OFF=%d "+
		"P80_OFF=%d P80_LEN=%d OBMAX_DIV_P80=%d P80_ROOM=%d A_404=%d A_405=%d A_400=%d IP6S=%d HS_SHIFT=%d LOW=%d",
		d.ROLAST, d.BSSOFF, ourip, d.EECERTLen, ip6, d.SiteOff, d.SiteLen, d.PTMask, d.ATOff, d.P80Off, d.P80Len,
		d.OBMaxDivP80, d.P80Room, d.A404, d.A405, d.A400, d.IP6S, d.HSShift, d.LOW)
	gen, err := os.ReadFile(filepath.Join(out, "gen.inc"))
	if err != nil {
		return "", err
	}
	name, err := os.ReadFile(filepath.Join(out, "name"))
	if err != nil {
		return "", err
	}
	compress := "1"
	if !o.Compress {
		compress = "0"
	}
	key := "its 32 bytes"
	if keyless {
		key = "none (an image for comparing: it cannot sign)"
	}
	text := fmt.Sprintf(`commit: %s
assembler: %s
system: %s, %d bytes, sha256 %s
defines: %s
descriptor: %s
chain: %s
site: NAME=%s P80=%s HSTS=%s CACHE=%s COMPRESS=%s HEADERS=%s%s
packed with: %s
key: %s at %d
without its key, sha256 of
  the system (%d bytes): %s
  the site (%d bytes): %s
  the image (%d bytes): %s
`, K15Source, SystemsAssembler, X86Variant(sid.Flags), len(system), sha256hex(system), strings.Join(defines, " "), desc,
		sha256hex(gen), pyStrip(string(name)), orDefault(o.P80, "page"), o.HSTS, o.Cache, compress, headersEnv, madeMon(o), PackedWith,
		key, at, len(system), sha256hex(system), len(site), sha256hex(site), len(image), sha256hex(image))
	return text, os.WriteFile(filepath.Join(out, "made"), []byte(text), 0o666)
}

// madeMon: what made's site line ends with for a site packed with MON=1
func madeMon(o PackOptions) string {
	if o.Mon {
		return " MON=1"
	}
	return ""
}

// PackedWith: what made says packed the site
const PackedWith = "k15-studio (tools/pack.py in Go: zlib 1.3.1's deflate at level 9; brotli 1.2.0's encoder, " +
	"as github.com/andybalholm/brotli v1.3.0 has it; Python 3.14's mimetypes table)"

func orDefault(s, d string) string {
	if s == "" {
		return d
	}
	return s
}
