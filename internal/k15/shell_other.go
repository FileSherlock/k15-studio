//go:build !windows

package k15

import "os/exec"

// shell: a line for the shell, as the k15 tool runs it
func shell(line string) *exec.Cmd {
	sh := "bash"
	if _, err := exec.LookPath(sh); err != nil {
		sh = "sh"
	}
	return exec.Command(sh, "-c", line)
}
