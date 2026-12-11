//go:build unix

package main

import (
	"os/exec"
	"syscall"
)

func setUmask() { syscall.Umask(0o077) }

// a command and whatever it starts are one process group, so that stopping it stops them all
func prepare(cmd *exec.Cmd) { cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true} }

func signalGroup(cmd *exec.Cmd, kill bool) {
	if cmd.Process == nil {
		return
	}
	sig := syscall.SIGTERM
	if kill {
		sig = syscall.SIGKILL
	}
	syscall.Kill(-cmd.Process.Pid, sig)
}
