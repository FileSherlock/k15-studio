//go:build !unix

package main

import "os/exec"

func setUmask() {}

func prepare(cmd *exec.Cmd) {}

func signalGroup(cmd *exec.Cmd, kill bool) {
	if cmd.Process != nil {
		cmd.Process.Kill()
	}
}
