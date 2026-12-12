package k15

import (
	"os/exec"
	"syscall"
)

// shell: a line for cmd.exe, which is always there (a bash.exe that is found may be WSL's,
// another system without this one's programs). The line goes as it is: cmd.exe does not
// read the quotes that exec would put around it.
func shell(line string) *exec.Cmd {
	cmd := exec.Command("cmd.exe")
	cmd.SysProcAttr = &syscall.SysProcAttr{CmdLine: `cmd.exe /S /C "` + line + `"`}
	return cmd
}
