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

// What this program does in Go is what these files of k15 and k15-arm do, as they are at
// these commits (both on their repositories' main): the same bytes come out (the tests
// compare). The source (src/) is assembled as the checkout has it, whatever its commit. Where a checkout has another
// version of one of them, what it would make here might not be what k15 makes, and an image
// that is not what k15 makes is not built: CheckTools says which file, and what to do.
const (
	K15Commit = "7e2a324" // 2026-12-11
	ArmCommit = "67149af" // 2026-12-09
)

var knownTools = map[string]string{
	"k15:Makefile":             "2398a1de8630ad85e05b30e4f8e5f9ba6e1796b57b9b4a5ff42dd00b7b69099f",
	"k15:tools/gen.py":         "1854a19ab0e1a29823f7ec759a0cdd7f38b17cb0b25bdc3528260cb04f88a105",
	"k15:tools/ec.py":          "cfa3d95e71abad00d43cfda00db82621ac40fff16db24484fd214f06327a1ffa",
	"k15:tools/pack.py":        "898a187faebc87a323908dfbc6338b481b065b7b80ce23ad44cf756a0e1a70ca",
	"k15:tools/mkdisk.py":      "7e2eaa7896abf9427b0628d389e5d966d6d216d1842035df180e40672b166cea",
	"k15:tools/made.py":        "0c6eedb73f9d8e8a3a636891df058c2dac3938faba321f7cd4d21b6e9c0262bb",
	"k15:tools/jcc.py":         "c1796fa93a2e566a71628ec6739448f6c4a047b0c76b0066c788c7e6afadf489",
	"k15:k15":                  "85f48ee3febe34b1cd0246de59bfb906b3e17dbe4b62341a3143939b36bd511b",
	"k15-arm:Makefile":         "745f4c27717b21b2e04431f743d93603e14adc011d1eac7691fff6740b4c1abe",
	"k15-arm:tools/inc.py":     "8b04297abe7f0a8a87714055efff987357ae1a3779934e3c34ed3bbf86682421",
	"k15-arm:tools/ecgen.py":   "46d550fc88a75494843ba28558b49a24d5c3116b7eccf775d2ba5ece372dddbb",
	"k15-arm:tools/efidisk.py": "eb609abdde1b3ea085789efdab6fade69534c03530e45fd7ea39d2495f3bf35e",
	"k15-arm:tools/hz.sh":      "f0cb932d6c4834ed656a11914f0d1830863b9eb60f4269034984d002e69ad85c",
}

// What each thing this program does follows
var (
	ToolsX86Build   = []string{"k15:Makefile", "k15:tools/gen.py", "k15:tools/ec.py", "k15:tools/pack.py", "k15:tools/mkdisk.py", "k15:tools/made.py", "k15:tools/jcc.py"}
	ToolsX86Publish = append(append([]string(nil), ToolsX86Build...), "k15:k15")
	ToolsArmBuild   = []string{"k15:tools/gen.py", "k15:tools/ec.py", "k15:tools/pack.py", "k15-arm:Makefile", "k15-arm:tools/inc.py", "k15-arm:tools/ecgen.py", "k15-arm:tools/efidisk.py"}
	ToolsArmDeploy  = append(append([]string(nil), ToolsArmBuild...), "k15-arm:tools/hz.sh")
)

// CheckTools: whether the checkouts' files are the ones this program follows
func CheckTools(k15, arm string, which []string) error {
	var changed []string
	for _, w := range which {
		repo, file, _ := strings.Cut(w, ":")
		dir := k15
		if repo == "k15-arm" {
			dir = arm
		}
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
	var use []string
	for _, r := range []struct{ repo, dir, commit string }{{"k15", k15, K15Commit}, {"k15-arm", arm, ArmCommit}} {
		for _, c := range changed {
			if strings.HasPrefix(c, r.repo+"/") {
				use = append(use, fmt.Sprintf("git -C %s checkout %s", r.dir, r.commit))
				break
			}
		}
	}
	return fmt.Errorf("these are not the versions k15-studio does in Go: %s. It follows k15's tools as at commit %s and "+
		"k15-arm's as at %s; with others, what it made could differ from what k15 makes, so it makes nothing. "+
		"Use a commit whose tools are those (%s), or a k15-studio made for the ones you have",
		strings.Join(changed, ", "), K15Commit, ArmCommit, strings.Join(use, "; "))
}

// ToolFiles: the files of a checkout ("k15" or "k15-arm") that this program follows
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
