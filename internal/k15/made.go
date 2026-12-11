package k15

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Made: k15's tools/made.py OUT DEFINES: OUT/made, how the image was made and what it is
// without its key (the hashes tools/repro.sh compares). The lines are made.py's; the one
// that says what packed the site says this program did.
func Made(k15, out string, defines []string, o PackOptions, headersEnv string) (string, error) {
	image, err := os.ReadFile(filepath.Join(out, "os.bin"))
	if err != nil {
		return "", err
	}
	site, err := os.ReadFile(filepath.Join(out, "site.bin"))
	if err != nil {
		return "", err
	}
	at, err := keyAt(filepath.Join(out, "os.lst"), `EDC:`, 64)
	if err != nil {
		return "", err
	}
	if at+32 > len(image) {
		return "", errors.New("made: the key is not where the listing says")
	}
	keyless := !bytes.ContainsFunc(image[at:at+32], func(r rune) bool { return r != 0 })
	image = append([]byte(nil), image...)
	clear(image[at : at+32])
	if len(site) > len(image) || !bytes.Equal(image[len(image)-len(site):], site) {
		return "", errors.New("made: the image does not end with the site")
	}
	system := image[:len(image)-len(site)]

	commit := said(k15, "git", "-C", k15, "rev-parse", "HEAD")
	if commit == "" {
		commit = "?"
	}
	if said(k15, "git", "-C", k15, "status", "--porcelain", "--untracked-files=no") != "" {
		commit += " and changes that are not committed"
	}
	inc, err := os.ReadFile(filepath.Join(out, "site.inc"))
	if err != nil {
		return "", err
	}
	var numbers []string
	numRe := regexp.MustCompile(`^(?:%assign\s+)?(\w+)\s+(?:equ\s+)?(\d+)\s*$`)
	for _, line := range strings.Split(string(inc), "\n") {
		if m := numRe.FindStringSubmatch(line); m != nil {
			numbers = append(numbers, m[1]+"="+m[2])
		}
	}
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
	sum := func(b []byte) string { s := sha256.Sum256(b); return hex.EncodeToString(s[:]) }
	text := fmt.Sprintf(`commit: %s
assembler: %s
defines: %s
site.inc: %s
chain: %s
site: NAME=%s P80=%s HSTS=%s CACHE=%s COMPRESS=%s HEADERS=%s
packed with: %s
key: %s at %d
without its key, sha256 of
  the system (%d bytes): %s
  the site (%d bytes): %s
  the image (%d bytes): %s
`, commit, said(k15, "nasm", "-v"), strings.Join(strings.Fields(strings.Join(defines, " ")), " "), strings.Join(numbers, " "),
		sum(gen), pyStrip(string(name)), orDefault(o.P80, "page"), o.HSTS, o.Cache, compress, headersEnv, PackedWith,
		key, at, len(system), sum(system), len(site), sum(site), len(image), sum(image))
	return text, os.WriteFile(filepath.Join(out, "made"), []byte(text), 0o666)
}

// PackedWith: what made says packed the site
const PackedWith = "k15-studio (tools/pack.py in Go: zlib 1.3.1's deflate at level 9; brotli 1.2.0's encoder, " +
	"as github.com/andybalholm/brotli v1.3.0 has it; Python 3.14's mimetypes table)"

// keyAt: where the key is, from the listing: so many bytes behind the label
func keyAt(lst, label string, behind int) (int, error) {
	data, err := os.ReadFile(lst)
	if err != nil {
		return 0, err
	}
	re := regexp.MustCompile(`^\s*\d+\s+([0-9A-F]{8})\s+\S+\s+(?:<\d+>\s*)?` + regexp.QuoteMeta(label))
	for _, line := range strings.Split(string(data), "\n") {
		if m := re.FindStringSubmatch(line); m != nil {
			n, _ := strconv.ParseUint(m[1], 16, 32)
			return int(n) + behind, nil
		}
	}
	return 0, errors.New("made: the listing has no EDC (where the key is)")
}

// said: the first line a program writes (nothing if it is not there)
func said(dir string, args ...string) string {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, args[0], args[1:]...)
	cmd.Dir = dir
	out, err := cmd.Output()
	if err != nil && len(out) == 0 {
		if _, ok := err.(*exec.ExitError); !ok {
			return "?"
		}
	}
	line, _, _ := strings.Cut(strings.TrimSpace(string(out)), "\n")
	return line
}

func orDefault(s, d string) string {
	if s == "" {
		return d
	}
	return s
}
