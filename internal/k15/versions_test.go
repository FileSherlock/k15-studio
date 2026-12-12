package k15

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// knownTools: k15's files, as they are at K15Commit, that this program does in Go (the tests
// compare with a checkout's: what they say of one with other files is not of this port)
var knownTools = map[string]string{
	"Makefile":         "5772222500a0da877568ee258e728fbf1a3bf9a1ac52b2b77b215136b4a168cf",
	"tools/gen.py":     "18fad586a98ab9d67236b555eb7abbd4149aa5b45ed9e552cdf6ae7733d001cf",
	"tools/ec.py":      "cfa3d95e71abad00d43cfda00db82621ac40fff16db24484fd214f06327a1ffa",
	"tools/pack.py":    "898a187faebc87a323908dfbc6338b481b065b7b80ce23ad44cf756a0e1a70ca",
	"tools/mkimage.py": "da37d452d00101365bfadfc4513cb27308a434e7f7959ca94cbbb51b7809eb1d",
	"tools/made.py":    "73a1443d38c45ae57721d3da179c4011301038801a530b9e265287e5c439e6ea",
	"tools/mkdisk.py":  "a42d980cd138add4cf6c0b63a17243db778a62a9189aa37b63e493e776eb8572",
	"k15":              "acd25eb4d50cdc261518dc7b27f07b6ac4e899c288436f958fb4ed6c5978a669",
}

// checkTools: whether a k15 checkout's files are the ones this program follows
func checkTools(k15 string) error {
	var changed []string
	for file, want := range knownTools {
		data, err := os.ReadFile(filepath.Join(k15, filepath.FromSlash(file)))
		if err != nil {
			return fmt.Errorf("%s has no %s: %v", k15, file, err)
		}
		sum := sha256.Sum256(data)
		if hex.EncodeToString(sum[:]) != want {
			changed = append(changed, file)
		}
	}
	if len(changed) == 0 {
		return nil
	}
	sort.Strings(changed)
	return fmt.Errorf("k15's %s in %s: not as at %s, which k15-studio follows (port what changed, then K15Commit and knownTools)",
		strings.Join(changed, ", "), k15, K15Commit)
}
