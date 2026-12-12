//go:build unix

package k15

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// What a publish does where it cannot go on: a site that cannot be packed costs the machine
// nothing, and one whose rescue system takes no key of ours is started as it was
func TestPublishLeavesMachine(t *testing.T) {
	was, port, pool := probeEvery, httpsPort, rootPool
	probeEvery, httpsPort = time.Millisecond, freePort(t) // (no site answers there)
	defer func() { probeEvery, httpsPort, rootPool = was, port, pool }()
	dir := t.TempDir()
	site, done := filepath.Join(dir, "site"), filepath.Join(dir, "done")
	os.Mkdir(site, 0o700)
	write(t, filepath.Join(site, "index.html"), []byte("hello"))
	ssh := filepath.Join(dir, "ssh")
	publish := func(said string) (string, string) {
		os.Remove(done)
		write(t, ssh, []byte("#!/bin/sh\necho \"$*\" >> '"+dir+"/args'\necho '"+said+"' >&2\nexit 255\n"))
		os.Chmod(ssh, 0o700)
		e := &logEnv{}
		p := &Publish{Host: "127.0.0.1", First: true, Days: 30, SSH: ssh, Key: "/a key"}
		p.Name, p.Site, p.Pack = "site.test", site, PackOptions{P80: "redirect", Cache: "600"}
		did := func(what string) Command {
			return Command{Text: what, Func: func(ctx context.Context, log func(string)) error {
				f, err := os.OpenFile(done, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
				if err == nil {
					_, err = f.WriteString(what + "\n")
					f.Close()
				}
				return err
			}}
		}
		p.Rescue, p.Undo = did("rescue"), did("disk")
		err := p.Run(e)
		if err == nil {
			t.Fatal("it worked?")
		}
		b, _ := os.ReadFile(done)
		return err.Error(), strings.Join(strings.Fields(string(b)), " ")
	}

	for said, want := range map[string]string{
		"root@127.0.0.1: Permission denied (publickey).": "takes none of your ssh keys",
		"ssh: connect to host: Connection refused":       "within five minutes (ssh said: ssh: connect to host: Connection refused)",
	} {
		err, did := publish(said)
		if !strings.Contains(err, want) || !strings.Contains(err, "as it was") || did != "rescue disk" {
			t.Errorf("%s: %q; done: %s", said, err, did)
		}
	}
	if args := string(readFile(t, filepath.Join(dir, "args"))); !strings.Contains(args, "-i /a key root@127.0.0.1 ") {
		t.Errorf("ssh was not given the key: %.300s", args)
	}

	// a function that fails says why, and the machine is left alone
	p := &Publish{Host: "127.0.0.1", First: true, Days: 30, SSH: ssh}
	p.Name, p.Site, p.Pack = "site.test", site, PackOptions{P80: "redirect", Cache: "600"}
	p.Rescue = Command{Text: "the host's API", Func: func(context.Context, func(string)) error { return errors.New("no such token") }}
	if err := p.Run(&logEnv{}); err == nil || err.Error() != "that did not work: the host's API (no such token)" {
		t.Errorf("a function that fails: %v", err)
	}

	write(t, filepath.Join(site, "a\xff.html"), []byte("no UTF-8"))
	if err, did := publish("no"); !strings.Contains(err, "not touched") || did != "" {
		t.Errorf("a site that cannot be packed: %q; done: %s", err, did)
	}
	if left, _ := filepath.Glob("/dev/shm/k15.*"); len(left) > 0 {
		t.Logf("in /dev/shm: %v", left)
	}
}
