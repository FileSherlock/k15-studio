package k15

import (
	"context"
	"os/exec"
)

// Command: what starts a machine's rescue system, or the machine from its disk, from this
// machine: a line of the caller's for a shell, or a function of the caller's (a host's API,
// asked by k15-studio: no program runs). Text says what the function does, for the log
type Command struct {
	Shell string
	Func  func(ctx context.Context, log func(string)) error
	Text  string
}

func (c Command) None() bool { return c.Shell == "" && c.Func == nil }

func (c Command) String() string {
	if c.Func != nil {
		return c.Text
	}
	return c.Shell
}

func (c Command) cmd() *exec.Cmd { return shell(c.Shell) }
