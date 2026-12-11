// k15go: the k15 tool's publish, as k15-studio does it (in Go), for k15's own test of it:
// tools/hosttest.sh, with its `./k15 publish` this (internal/k15/hosttest.sh).
//
//	k15go publish SITE HOST -n NAME [--san NAME]... [-i IP] [-6 IP6] [--plain80] [--hsts S]
//	      [--cache S] [--header 'Name: value'] [--no-compress] [--rescue CMD] [--boot CMD]
//	      [--disk DEV] [--first] [--if-due] [--days N] [--email ADDRESS] [--staging]
//
// K15: the k15 checkout (the current folder); K15_SSH: the ssh program.
package main

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/FileSherlock/k15-studio/internal/k15"
)

type env struct{}

func (env) Log(s string)             { fmt.Println(s) }
func (env) Context() context.Context { return context.Background() }
func (env) Exec(cmd *exec.Cmd) error { return cmd.Run() }

func die(s string) {
	fmt.Fprintln(os.Stderr, "k15: "+s)
	os.Exit(1)
}

func main() {
	syscall.Umask(0o077)
	a := os.Args[1:]
	if len(a) < 3 || a[0] != "publish" {
		die("k15go publish SITE HOST -n NAME ...")
	}
	dir, _ := os.Getwd()
	src := os.Getenv("K15")
	if src == "" {
		src = dir
	}
	site, _ := filepath.Abs(a[1])
	p := &k15.Publish{Host: a[2], SSH: os.Getenv("K15_SSH")}
	p.K15, p.Site = src, site
	p.Pack = k15.PackOptions{P80: "redirect", Cache: "600", Compress: true}
	var headers []string
	for i := 3; i < len(a); i++ {
		arg := func() string {
			if i+1 >= len(a) {
				die(a[i] + " takes a value")
			}
			i++
			return a[i]
		}
		switch a[i] {
		case "-n":
			p.Name = arg()
		case "--san":
			s := arg()
			if s == "" || strings.ContainsAny(s, " \t\n,") {
				die("--san takes one name")
			}
			p.SANs = append(p.SANs, s)
		case "-i":
			p.IP = arg()
		case "-6":
			p.IP6 = arg()
		case "--plain80":
			p.Pack.P80 = "page"
		case "--hsts":
			p.Pack.HSTS = arg()
		case "--cache":
			p.Pack.Cache = arg()
		case "--header":
			headers = append(headers, arg())
		case "--no-compress":
			p.Pack.Compress = false
		case "--rescue":
			p.Rescue = arg()
		case "--boot":
			p.Boot = arg()
		case "--disk":
			p.Disk = arg()
		case "--first":
			p.First = true
		case "--if-due":
			p.IfDue = true
		case "--days":
			n, err := k15.ParseDays(arg())
			if err != nil {
				die(err.Error())
			}
			p.Days = n
		case "--email":
			p.Email = arg()
		case "--staging":
			p.Staging = true
		default:
			die("publish: what is '" + a[i] + "'?")
		}
	}
	p.Pack.Headers = k15.Headers(headers)
	if err := p.Run(env{}); err != nil {
		die(err.Error())
	}
}
