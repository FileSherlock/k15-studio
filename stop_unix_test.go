//go:build unix

package main

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// Stopped, a job's command ends, and so does what it left running: SIGKILL for what does
// not end on SIGTERM.
func TestStopEndsAll(t *testing.T) {
	if _, err := exec.LookPath("sh"); err != nil {
		t.Skip("no sh")
	}
	pidFile := filepath.Join(t.TempDir(), "pid")
	j := newJob()
	j.state = "running"
	j.Steps = []Step{{Title: "a command that leaves one behind", Func: func(j *Job) error {
		cmd := exec.Command("sh", "-c", `sh -c 'trap "" TERM; echo $$ > `+pidFile+`; while :; do sleep 0.1; done' & sleep 30`)
		return j.Exec(cmd)
	}}}
	go j.run()
	pid := readPID(t, pidFile)
	start := time.Now()
	j.stop()
	select {
	case <-j.done:
	case <-time.After(15 * time.Second):
		t.Fatal("the job did not end")
	}
	if !goneWithin(pid, 2*time.Second) {
		syscall.Kill(pid, syscall.SIGKILL)
		t.Fatalf("what the command left running is still there after %v", time.Since(start))
	}
	if v := j.view(0); v.State != "cancelled" {
		t.Errorf("the job is %s", v.State)
	}
}

// A second Ctrl-C (kill) while a stopped command's group is given its five seconds ends what
// is left of it at once.
func TestKillWhileStopping(t *testing.T) {
	if _, err := exec.LookPath("sh"); err != nil {
		t.Skip("no sh")
	}
	dir := t.TempDir()
	outerFile, pidFile := filepath.Join(dir, "outer"), filepath.Join(dir, "pid")
	j := newJob()
	j.state = "running"
	j.Steps = []Step{{Title: "a command that leaves one behind", Func: func(j *Job) error {
		cmd := exec.Command("sh", "-c", `echo $$ > `+outerFile+`; sh -c 'trap "" TERM; echo $$ > `+pidFile+`; while :; do sleep 0.1; done' & sleep 30`)
		return j.Exec(cmd)
	}}}
	go j.run()
	outer, pid := readPID(t, outerFile), readPID(t, pidFile)
	defer syscall.Kill(pid, syscall.SIGKILL)
	j.stop()
	// (the command itself ends on SIGTERM and is waited for; what it left does not)
	for end := time.Now().Add(5 * time.Second); syscall.Kill(outer, 0) != syscall.ESRCH; time.Sleep(20 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("the command did not end on SIGTERM")
		}
	}
	time.Sleep(300 * time.Millisecond)
	if goneWithin(pid, 0) {
		t.Fatal("what the command left ended on SIGTERM: nothing to test")
	}
	start := time.Now()
	j.kill()
	if !goneWithin(pid, 2*time.Second) {
		t.Fatalf("what the command left running is still there %v after kill", time.Since(start))
	}
	select {
	case <-j.done:
	case <-time.After(5 * time.Second):
		t.Fatal("the job did not end")
	}
	if v := j.view(0); v.State != "cancelled" {
		t.Errorf("the job is %s", v.State)
	}
}

// readPID: the number a command wrote to file, waited for 5 seconds at most
func readPID(t *testing.T, file string) int {
	t.Helper()
	for end := time.Now().Add(5 * time.Second); time.Now().Before(end); time.Sleep(50 * time.Millisecond) {
		b, _ := os.ReadFile(file)
		if pid, _ := strconv.Atoi(strings.TrimSpace(string(b))); pid != 0 {
			return pid
		}
	}
	t.Fatal("the command did not start")
	return 0
}

// goneWithin: whether process pid has ended within d: gone, or a zombie that its new parent
// has yet to reap
func goneWithin(pid int, d time.Duration) bool {
	gone := func() bool {
		if syscall.Kill(pid, 0) == syscall.ESRCH {
			return true
		}
		b, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
		_, rest, _ := strings.Cut(string(b), ") ")
		return err == nil && strings.HasPrefix(rest, "Z")
	}
	for end := time.Now().Add(d); !gone(); time.Sleep(20 * time.Millisecond) {
		if time.Now().After(end) {
			return false
		}
	}
	return true
}
