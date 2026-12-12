//go:build unix

package main

import (
	"os/exec"
	"os/signal"
	"syscall"
	"time"
)

func setUmask() { syscall.Umask(0o077) }

// ignoreTTIN: a program in the background (./k15-studio &) that reads its terminal is stopped
// by SIGTTIN; with that ignored, the read fails (EIO)
func ignoreTTIN() { signal.Ignore(syscall.SIGTTIN) }

// a command and whatever it starts are one process group, so that stopping it stops them all
func prepare(cmd *exec.Cmd) { cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true} }

// endGroup: after the command has ended, what is left of its process group may take until
// grace has passed to end too; then it gets SIGKILL. (A group with a member left keeps its
// number: it cannot be another's while it is looked at here.)
func endGroup(cmd *exec.Cmd, grace time.Duration) {
	if cmd.Process == nil {
		return
	}
	for end := time.Now().Add(grace); time.Now().Before(end); time.Sleep(100 * time.Millisecond) {
		if syscall.Kill(-cmd.Process.Pid, 0) == syscall.ESRCH {
			return
		}
	}
	syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
	// (SIGKILL takes effect a moment later: until then the group is waited for, a second at
	// most; a zombie its new parent has yet to reap still counts as there)
	for end := time.Now().Add(time.Second); time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
		if syscall.Kill(-cmd.Process.Pid, 0) == syscall.ESRCH {
			return
		}
	}
}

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
