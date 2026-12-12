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
	"Makefile":         "20c871a055e6b42f2584653b2bfa27e791436e7124a0668ad9d14952e018ca37",
	"tools/gen.py":     "9a9d962476aeb63c895302e9c638710984067454bcb30f589653213ce010f86b",
	"tools/ec.py":      "cfa3d95e71abad00d43cfda00db82621ac40fff16db24484fd214f06327a1ffa",
	"tools/pack.py":    "898a187faebc87a323908dfbc6338b481b065b7b80ce23ad44cf756a0e1a70ca",
	"tools/mkimage.py": "53b0ea891fd9f069fc7226bd46e46cc4b68bccdf1728a8db99e3c89f5a5c769e",
	"tools/made.py":    "a8e89cbffcd22ce4272a1e0bfd869f4979abac18023ebcc28a50ff27cd37c9bb",
	"tools/mkdisk.py":  "526b20653c1fe20775284d8780b8ecc40d97588598182ade3e1cd58cb417a466",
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
