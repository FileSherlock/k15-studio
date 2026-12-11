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
	var pid int
	for end := time.Now().Add(5 * time.Second); pid == 0 && time.Now().Before(end); time.Sleep(50 * time.Millisecond) {
		b, _ := os.ReadFile(pidFile)
		pid, _ = strconv.Atoi(strings.TrimSpace(string(b)))
	}
	if pid == 0 {
		t.Fatal("the child did not start")
	}
	start := time.Now()
	j.stop()
	select {
	case <-j.done:
	case <-time.After(15 * time.Second):
		t.Fatal("the job did not end")
	}
	// (gone, or a zombie that its new parent has yet to reap: ended either way)
	gone := func() bool {
		if syscall.Kill(pid, 0) == syscall.ESRCH {
			return true
		}
		b, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
		_, rest, _ := strings.Cut(string(b), ") ")
		return err == nil && strings.HasPrefix(rest, "Z")
	}
	for end := time.Now().Add(2 * time.Second); !gone() && time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
	}
	if !gone() {
		syscall.Kill(pid, syscall.SIGKILL)
		t.Fatalf("what the command left running is still there after %v", time.Since(start))
	}
	if v := j.view(0); v.State != "cancelled" {
		t.Errorf("the job is %s", v.State)
	}
}
