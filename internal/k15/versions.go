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

// What this program does in Go is what these files of k15 do, as they are at this commit (on
// its repository's main): the same bytes come out (the tests compare). The x86 source
// (src/) is assembled as the checkout has it, whatever its commit. Where a checkout has another
// version of one of them, what it would make here might not be what k15 makes, and an image
// that is not what k15 makes is not built: CheckTools says which file, and what to do.
//
// For ARM64 servers and the Raspberry Pi nothing of a checkout is used: the systems are built
// into this program (systems/: k15-arm's make systems at ArmCommit, with their SHA256SUMS),
// and what k15-arm's tools/mkimage.py, efidisk.py and hz.sh do with them is done here in Go.
const (
	K15Commit = "7e2a324" // 2026-12-11
	ArmCommit = "e46504f" // 2026-12-12: the system/image split
)

var knownTools = map[string]string{
	"k15:Makefile":        "2398a1de8630ad85e05b30e4f8e5f9ba6e1796b57b9b4a5ff42dd00b7b69099f",
	"k15:tools/gen.py":    "1854a19ab0e1a29823f7ec759a0cdd7f38b17cb0b25bdc3528260cb04f88a105",
	"k15:tools/ec.py":     "cfa3d95e71abad00d43cfda00db82621ac40fff16db24484fd214f06327a1ffa",
	"k15:tools/pack.py":   "898a187faebc87a323908dfbc6338b481b065b7b80ce23ad44cf756a0e1a70ca",
	"k15:tools/mkdisk.py": "7e2eaa7896abf9427b0628d389e5d966d6d216d1842035df180e40672b166cea",
	"k15:tools/made.py":   "0c6eedb73f9d8e8a3a636891df058c2dac3938faba321f7cd4d21b6e9c0262bb",
	"k15:tools/jcc.py":    "c1796fa93a2e566a71628ec6739448f6c4a047b0c76b0066c788c7e6afadf489",
	"k15:k15":             "85f48ee3febe34b1cd0246de59bfb906b3e17dbe4b62341a3143939b36bd511b",
}

// What each thing this program does follows
var (
	ToolsX86Build   = []string{"k15:Makefile", "k15:tools/gen.py", "k15:tools/ec.py", "k15:tools/pack.py", "k15:tools/mkdisk.py", "k15:tools/made.py", "k15:tools/jcc.py"}
	ToolsX86Publish = append(append([]string(nil), ToolsX86Build...), "k15:k15")
)

// CheckTools: whether the k15 checkout's files are the ones this program follows
func CheckTools(k15 string, which []string) error {
	var changed []string
	for _, w := range which {
		repo, file, _ := strings.Cut(w, ":")
		dir := k15
		data, err := os.ReadFile(filepath.Join(dir, filepath.FromSlash(file)))
		if err != nil {
			return fmt.Errorf("%s has no %s: %v", dir, file, err)
		}
		sum := sha256.Sum256(data)
		if hex.EncodeToString(sum[:]) != knownTools[w] {
			changed = append(changed, repo+"/"+file)
		}
	}
	if len(changed) == 0 {
		return nil
	}
	sort.Strings(changed)
	return fmt.Errorf("these are not the versions k15-studio does in Go: %s. It follows k15's tools as at commit %s; "+
		"with others, what it made could differ from what k15 makes, so it makes nothing. "+
		"Use a commit whose tools are those (git -C %s checkout %s), or a k15-studio made for the ones you have",
		strings.Join(changed, ", "), K15Commit, k15, K15Commit)
}

// ToolFiles: the files of a checkout ("k15") that this program follows
func ToolFiles(repo string) []string {
	var out []string
	for w := range knownTools {
		if r, _, _ := strings.Cut(w, ":"); r == repo {
			out = append(out, w)
		}
	}
	sort.Strings(out)
	return out
}
