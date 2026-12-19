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
	"Makefile":         "d2c394341856ee51097a0d7b1d747fd2a2c55a0f752b600837c406fcea55f979",
	"tools/gen.py":     "18fad586a98ab9d67236b555eb7abbd4149aa5b45ed9e552cdf6ae7733d001cf",
	"tools/ec.py":      "cfa3d95e71abad00d43cfda00db82621ac40fff16db24484fd214f06327a1ffa",
	"tools/pack.py":    "cfdd26b045f639d4a65145f5bd20bd45c8527e1c1682eb7fb54742046fce94dc",
	"tools/mkimage.py": "b0e6917b27de9fc6c4fb5bdd7e3060d50e6dbd8995321765bbf09b7400e4540a",
	"tools/made.py":    "0080eae1110b1d4f3bebf1ce607650eed2e6e5f16f11c46e989acd385d3d265b",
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
