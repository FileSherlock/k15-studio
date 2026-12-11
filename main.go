// k15-studio: a page in the browser that makes k15 images and puts them on machines.
//
// It serves that page on 127.0.0.1 only. The link it opens (and prints) carries a token
// that works once: the page trades it for a session, and every call to the API has to
// show that session. The page can reach private keys, so nothing else may use it.
//
// Behind the page it does in Go what k15's and k15-arm's tools do (internal/k15: their
// Makefiles, the Python of tools/, ./k15 pack and publish, tools/hz.sh), with the same bytes
// coming out, from the checkouts' sources at the commits it follows. What it still runs:
// NASM for x86-64, GNU as, ld and objcopy for AArch64, and ssh to reach a server.
package main

import (
	"crypto/rand"
	"encoding/hex"
	"flag"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"syscall"
	"time"

	"github.com/FileSherlock/k15-studio/internal/k15"
)

func main() {
	k15Flag := flag.String("k15", "", "the k15 checkout (default: $K15, or k15 beside this program, the working folder or ~/code)")
	armFlag := flag.String("k15-arm", "", "the k15-arm checkout (default: $K15_ARM, or k15-arm beside ...)")
	dataFlag := flag.String("data", "", "where builds, certificates and firmware are kept (default: ~/.local/share/k15-studio)")
	noOpen := flag.Bool("no-browser", false, "print the page's address instead of opening a browser")
	flag.Parse()

	setUmask() // what is made here can hold a private key: for its owner's eyes only
	data, err := dataDir(*dataFlag)
	if err != nil {
		fatal(err)
	}
	st := newStudio(data)
	st.loadSettings()
	if *k15Flag != "" {
		st.settings.K15 = absPath(*k15Flag)
	} else if !isK15(st.settings.K15) {
		st.settings.K15 = findCheckout("K15", "k15", isK15)
	}
	if *armFlag != "" {
		st.settings.K15Arm = absPath(*armFlag)
	} else if !isK15Arm(st.settings.K15Arm) {
		st.settings.K15Arm = findCheckout("K15_ARM", "k15-arm", isK15Arm)
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		fatal(err)
	}
	st.host = ln.Addr().String()
	st.linkToken = randHex(32)
	link := "http://" + st.host + "/#t=" + st.linkToken
	fmt.Println("k15-studio is running. Its page (the link works once):")
	fmt.Println("  " + link)
	fmt.Println("Builds and certificates are kept in " + data + ". Stop with Ctrl-C.")
	if !*noOpen {
		go func() {
			time.Sleep(200 * time.Millisecond)
			if err := openBrowser(link); err != nil {
				fmt.Println("(no browser could be opened: open the link above)")
			}
		}()
	}
	go st.endOnSignal()
	srv := &http.Server{Handler: st.handler(), ReadHeaderTimeout: 10 * time.Second}
	fatal(srv.Serve(ln))
}

// endOnSignal: Ctrl-C (or SIGTERM) stops what runs, as the page's Stop does, and waits for
// it to end, so that what it holds is cleaned up (a publish's key, in /dev/shm) and what it
// started is stopped too; then the program ends. A second Ctrl-C ends it at once, and still
// stops what was started and removes the key.
func (st *Studio) endOnSignal() {
	sig := make(chan os.Signal, 2)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
	<-sig
	st.mu.Lock()
	j := st.current
	st.mu.Unlock()
	if j != nil && j.view(1<<30).State == "running" {
		fmt.Println("\nk15-studio: stopping " + j.Title + " (Ctrl-C again: at once)")
		if j.Warning != "" {
			fmt.Println("  " + j.Warning)
		}
		j.stop()
		select {
		case <-j.done:
		case <-sig:
			j.kill()
		case <-time.After(30 * time.Second):
			fmt.Println("k15-studio: it did not end within 30 seconds")
			j.kill()
		}
	}
	k15.RemoveWorkDirs()
	os.Exit(130)
}

func fatal(err error) {
	fmt.Fprintln(os.Stderr, "k15-studio:", err)
	os.Exit(1)
}

func randHex(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b)
}

// dataDir: where builds (with their keys), certificates and firmware are kept, made if it
// is not there, and readable by its owner only.
func dataDir(flagged string) (string, error) {
	dir := flagged
	if dir == "" {
		base := os.Getenv("XDG_DATA_HOME")
		if base == "" {
			home, err := os.UserHomeDir()
			if err != nil {
				return "", err
			}
			base = filepath.Join(home, ".local", "share")
		}
		dir = filepath.Join(base, "k15-studio")
	}
	dir = absPath(dir)
	for _, sub := range []string{"", "builds", "certs", "firmware", "sites"} {
		if err := os.MkdirAll(filepath.Join(dir, sub), 0o700); err != nil {
			return "", err
		}
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		return "", err
	}
	return dir, nil
}

func absPath(p string) string {
	if p == "" {
		return ""
	}
	if len(p) > 1 && p[0] == '~' && (p[1] == '/' || p[1] == filepath.Separator) {
		if home, err := os.UserHomeDir(); err == nil {
			p = filepath.Join(home, p[2:])
		}
	} else if p == "~" {
		if home, err := os.UserHomeDir(); err == nil {
			p = home
		}
	}
	if a, err := filepath.Abs(p); err == nil {
		return a
	}
	return p
}

func isFile(p string) bool {
	fi, err := os.Stat(p)
	return err == nil && fi.Mode().IsRegular()
}

func isDir(p string) bool {
	fi, err := os.Stat(p)
	return err == nil && fi.IsDir()
}

func isK15(dir string) bool {
	return dir != "" && isFile(filepath.Join(dir, "k15")) && isFile(filepath.Join(dir, "tools", "pack.py")) &&
		isFile(filepath.Join(dir, "src", "os.asm"))
}

func isK15Arm(dir string) bool {
	return dir != "" && isFile(filepath.Join(dir, "Makefile")) && isFile(filepath.Join(dir, "tools", "efidisk.py")) &&
		isFile(filepath.Join(dir, "tools", "hz.sh")) && isFile(filepath.Join(dir, "src", "os.s"))
}

// findCheckout looks for a checkout named name: in $env, beside this program, beside and in
// the working folder, and in ~/code, ~/src and ~.
func findCheckout(env, name string, ok func(string) bool) string {
	var tries []string
	if v := os.Getenv(env); v != "" {
		tries = append(tries, v)
	}
	if exe, err := os.Executable(); err == nil {
		d := filepath.Dir(exe)
		tries = append(tries, filepath.Join(d, name), filepath.Join(d, "..", name))
	}
	if wd, err := os.Getwd(); err == nil {
		tries = append(tries, filepath.Join(wd, name), filepath.Join(wd, "..", name), wd)
	}
	if home, err := os.UserHomeDir(); err == nil {
		tries = append(tries, filepath.Join(home, "code", name), filepath.Join(home, "src", name), filepath.Join(home, name))
	}
	for _, t := range tries {
		if t = absPath(t); ok(t) {
			return t
		}
	}
	return ""
}

func openBrowser(url string) error {
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "darwin":
		cmd = exec.Command("open", url)
	case "windows":
		cmd = exec.Command("rundll32", "url.dll,FileProtocolHandler", url)
	default:
		cmd = exec.Command("xdg-open", url)
	}
	return cmd.Start()
}

// openFolder shows a folder in the system's file manager.
func openFolder(dir string) error {
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "darwin":
		cmd = exec.Command("open", dir)
	case "windows":
		cmd = exec.Command("explorer", dir)
	default:
		cmd = exec.Command("xdg-open", dir)
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	go cmd.Wait()
	return nil
}
