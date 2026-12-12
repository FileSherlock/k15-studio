//go:build !unix

package main

import (
	"os/exec"
	"time"
)

func setUmask() {}

func ignoreTTIN() {}

func prepare(cmd *exec.Cmd) {}

func endGroup(cmd *exec.Cmd, grace time.Duration) {}

func signalGroup(cmd *exec.Cmd, kill bool) {
	if cmd.Process != nil {
		cmd.Process.Kill()
	}
}
