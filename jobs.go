package main

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"sync"
	"time"
)

// A Step is one thing a job does; the k15 package does most of them, with the job as its
// Env (what it says goes to the job's log, what it runs is stopped with the job)
type Step struct {
	Title string
	Func  func(j *Job) error
}

// A Result is what a finished job leaves: a file to save, a link to open, a note.
type Result struct {
	Kind   string `json:"kind"` // file, link, note
	Label  string `json:"label"`
	Text   string `json:"text,omitempty"`
	URL    string `json:"url,omitempty"`
	Name   string `json:"name,omitempty"` // a file's name when it is saved
	Size   int64  `json:"size,omitempty"`
	Secret bool   `json:"secret,omitempty"` // it holds the private key
	ID     int    `json:"id"`
	path   string
}

type Job struct {
	ID      string
	Title   string
	Steps   []Step
	Warning string   // said before the job is stopped half way
	Notes   []string // what is wrong with what was asked for, though it can be done: the page shows them
	results func() []Result
	what    any // what it makes: a *k15.Build, *k15.Publish or *k15.HZ (for the tests)

	mu        sync.Mutex
	lines     []string
	base      int // lines dropped from the front, so that offsets stay as they were
	state     string
	step      int
	err       string
	out       []Result
	cmd       *exec.Cmd
	cancelled bool
	ctx       context.Context
	cancel    context.CancelFunc
	done      chan struct{} // closed when run has returned
	started   time.Time
	ended     time.Time
}

const maxLines = 20000

var ansi = regexp.MustCompile(`\x1b\[[0-9;?]*[A-Za-z]`)

func (j *Job) log(line string) {
	line = ansi.ReplaceAllString(line, "")
	j.mu.Lock()
	defer j.mu.Unlock()
	j.lines = append(j.lines, line)
	if len(j.lines) > maxLines {
		drop := len(j.lines) - maxLines
		j.lines = append([]string(nil), j.lines[drop:]...)
		j.base += drop
	}
}

// what k15's tools read from the environment: none of it from ours, should a program run
// here read it too
var ourVars = map[string]bool{
	"B": true, "CERT": true, "SITE": true, "IP": true, "IP6": true, "NAME": true, "SAN": true,
	"P80": true, "HSTS": true, "CACHE": true, "HEADERS": true, "COMPRESS": true, "KEYLESS": true,
	"K15": true, "PLAT": true, "DEBUG": true, "LIFE": true, "DHMAX": true, "CAP": true, "IDLE": true,
	"TSHARE": true, "WIN": true, "NOTSO": true, "BIGSH": true, "RACE": true, "CRYPTO": true,
	"TEST": true, "MAKEFLAGS": true, "MAKELEVEL": true, "MFLAGS": true, "GNUMAKEFLAGS": true,
	"MAKEFILES": true, "HZ": true, "KEY": true, "MAKEARGS": true, "EFI": true, "KVM": true,
	"OUT": true, "V": true, "X": true, "WXTEST": true, "WXOPEN": true, "WXPAD": true,
	"ISNTOP": true, "ISNBITS": true, "KEYLIFE": true, "STLIFE": true, "PORT": true, "HPORT": true,
}

func baseEnv() []string { return withoutOurs(os.Environ()) }

func withoutOurs(environ []string) []string {
	var env []string
	for _, kv := range environ {
		k, _, _ := strings.Cut(kv, "=")
		if !ourVars[k] {
			env = append(env, kv)
		}
	}
	return env
}

func newJob() *Job { return &Job{done: make(chan struct{})} }

func (j *Job) run() {
	j.mu.Lock()
	if j.ctx == nil {
		j.ctx, j.cancel = context.WithCancel(context.Background())
	}
	j.mu.Unlock()
	defer func() {
		j.mu.Lock()
		j.ended = time.Now()
		j.cmd = nil
		j.cancel()
		j.mu.Unlock()
		close(j.done)
	}()
	for _, n := range j.Notes {
		j.log("warning: " + n)
	}
	for i, s := range j.Steps {
		j.mu.Lock()
		if j.cancelled {
			j.mu.Unlock()
			j.finish("cancelled", "stopped")
			return
		}
		j.step = i
		j.mu.Unlock()
		j.log("")
		j.log("== " + s.Title)
		err := s.Func(j)
		j.mu.Lock()
		cancelled := j.cancelled
		j.mu.Unlock()
		if cancelled {
			j.finish("cancelled", "stopped")
			return
		}
		if err != nil {
			j.log("!! " + err.Error())
			j.finish("failed", s.Title+": "+err.Error())
			return
		}
	}
	var out []Result
	if j.results != nil {
		out = j.results()
	}
	for i := range out {
		out[i].ID = i
		if out[i].path != "" {
			if fi, err := os.Stat(out[i].path); err == nil {
				out[i].Size = fi.Size()
			}
		}
	}
	j.mu.Lock()
	j.out = out
	j.step = len(j.Steps)
	j.mu.Unlock()
	j.log("")
	j.log("== Done")
	j.finish("ok", "")
}

func (j *Job) finish(state, err string) {
	j.mu.Lock()
	j.state = state
	j.err = err
	j.mu.Unlock()
}

// Log: a line for the job's log (k15.Env)
func (j *Job) Log(line string) { j.log(line) }

// Context: done when the job is stopped (k15.Env)
func (j *Job) Context() context.Context {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.ctx == nil {
		j.ctx, j.cancel = context.WithCancel(context.Background())
	}
	return j.ctx
}

// Exec: a command, as the caller set it up; it and whatever it starts are stopped with the
// job (k15.Env)
func (j *Job) Exec(cmd *exec.Cmd) error {
	if cmd.Env == nil {
		cmd.Env = os.Environ()
	}
	cmd.Env = withoutOurs(cmd.Env)
	prepare(cmd)
	j.mu.Lock()
	if j.cancelled {
		j.mu.Unlock()
		return errors.New("stopped")
	}
	if err := cmd.Start(); err != nil {
		j.mu.Unlock()
		return err
	}
	j.cmd = cmd
	j.mu.Unlock()
	err := cmd.Wait()
	j.mu.Lock()
	cancelled := j.cancelled
	if !cancelled && j.cmd == cmd {
		j.cmd = nil
	}
	j.mu.Unlock()
	if cancelled {
		// (it ended, but what it started need not have: it is given the rest of five
		// seconds, then SIGKILL. Until its group is gone the job still names it, so that
		// kill, a second Ctrl-C, ends the group at once)
		endGroup(cmd, 5*time.Second)
		j.mu.Lock()
		if j.cmd == cmd {
			j.cmd = nil
		}
		j.mu.Unlock()
	}
	return err
}

// stop: the running command and all it started (its process group) get SIGTERM, and
// SIGKILL five seconds later if they are still there (Exec sees to what outlives the
// command itself)
func (j *Job) stop() {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.state != "running" || j.cancelled {
		return
	}
	j.cancelled = true
	if j.cancel != nil {
		j.cancel()
	}
	cmd := j.cmd
	if cmd == nil {
		return
	}
	signalGroup(cmd, false)
	go func() {
		time.Sleep(5 * time.Second)
		j.mu.Lock()
		still := j.cmd == cmd
		j.mu.Unlock()
		if still {
			signalGroup(cmd, true)
		}
	}()
}

// kill: the running command and all it started get SIGKILL now (and the job is stopped)
func (j *Job) kill() {
	j.stop()
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.cmd != nil {
		signalGroup(j.cmd, true)
	}
}

type jobView struct {
	ID      string   `json:"id"`
	Title   string   `json:"title"`
	State   string   `json:"state"`
	Error   string   `json:"error,omitempty"`
	Steps   []string `json:"steps"`
	Step    int      `json:"step"`
	Lines   []string `json:"lines"`
	Next    int      `json:"next"`
	Results []Result `json:"results"`
	Warning string   `json:"warning,omitempty"`
	Notes   []string `json:"notes,omitempty"`
	Seconds int      `json:"seconds"`
}

func (j *Job) view(since int) jobView {
	j.mu.Lock()
	defer j.mu.Unlock()
	v := jobView{ID: j.ID, Title: j.Title, State: j.state, Error: j.err, Step: j.step, Warning: j.Warning, Notes: j.Notes,
		Results: j.out, Next: j.base + len(j.lines)}
	for _, s := range j.Steps {
		v.Steps = append(v.Steps, s.Title)
	}
	if since < j.base {
		since = j.base
	}
	if since < v.Next {
		v.Lines = append([]string(nil), j.lines[since-j.base:]...)
	}
	end := j.ended
	if end.IsZero() {
		end = time.Now()
	}
	v.Seconds = int(end.Sub(j.started).Seconds())
	return v
}
