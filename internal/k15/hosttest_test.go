package k15

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// k15's hosttest with publish done by the port (hosttest.sh): what publish does with a
// machine, from rescue to serving, against a made-up one booted in QEMU. Two and a half
// minutes, in a user and network namespace of its own; so only when asked:
//
//	K15_HOSTTEST=1 go test -run HostTest -timeout 10m ./internal/k15
func TestHostTest(t *testing.T) {
	if os.Getenv("K15_HOSTTEST") == "" {
		t.Skip("K15_HOSTTEST=1 to run it (two and a half minutes, with QEMU)")
	}
	k15dir := k15Checkout(t)
	need(t, "unshare", "bash", "qemu-system-x86_64")
	k15go := filepath.Join(t.TempDir(), "k15go")
	if out, err := exec.Command("go", "build", "-o", k15go, "./k15go").CombinedOutput(); err != nil {
		t.Fatalf("go build: %v\n%s", err, out)
	}
	script, _ := filepath.Abs("hosttest.sh")
	cmd := exec.Command("unshare", "-Urn", "bash", script)
	cmd.Env = append(os.Environ(), "K15="+k15dir, "K15GO="+k15go)
	out, err := cmd.CombinedOutput()
	lines := strings.Split(strings.TrimSpace(string(out)), "\n")
	for _, l := range lines {
		if strings.Contains(l, "FAIL") {
			t.Error(l)
		}
	}
	if err != nil {
		t.Fatalf("hosttest: %v\n%s", err, strings.Join(lines[max(0, len(lines)-40):], "\n"))
	}
	t.Log(lines[len(lines)-1])
}
