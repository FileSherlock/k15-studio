// k15-studio: a page in the browser that makes k15 images and puts them on machines.
//
// It serves that page on 127.0.0.1 only. The link it opens (and prints) carries a token
// that works once: the page trades it for a session, and every call to the API has to
// show that session. The page can reach private keys, so nothing else may use it.
//
// Behind the page it does in Go what k15's and k15-arm's tools do (internal/k15: their
// Makefiles, the Python of tools/, ./k15 pack and publish, tools/hz.sh), with the same bytes
// coming out, of their systems (make systems at the commits it follows), which are built
// in. What it still runs is ssh, to reach a server.
package main

import (
	"bufio"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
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
	if cardHelper() { // (Windows: started again as an administrator, to write a card)
		return
	}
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

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		fatal(err)
	}
	st.host = ln.Addr().String()
	link := st.newLink()
	fmt.Println("k15-studio is running. Its page (the link works once):")
	fmt.Println("  " + link)
	if isTerminal(os.Stdin) {
		fmt.Println("For another link, to open it in another browser say, press Enter here.")
		ignoreTTIN()
		go st.linkOnEnter(os.Stdin, os.Stdout)
	}
	fmt.Println("Builds and certificates are kept in " + data + ". Stop with Ctrl-C, or Quit in the page.")
	for _, due := range st.dueSites(time.Now()) {
		fmt.Println("To renew: " + due)
	}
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

// newLink: a link that works once, in place of the one before if that was not used. The
// session there is goes on until the new link is used.
func (st *Studio) newLink() string {
	t := randHex(32)
	st.mu.Lock()
	st.linkToken = t
	st.mu.Unlock()
	return "http://" + st.host + "/#t=" + t
}

// linkOnEnter: a new link for every line typed. Only who has the terminal can ask for one.
func (st *Studio) linkOnEnter(in io.Reader, out io.Writer) {
	r := bufio.NewReader(in)
	for {
		_, err := r.ReadString('\n')
		if errors.Is(err, syscall.EIO) {
			// (in the background, where a terminal gives nothing: until it is in front again)
			time.Sleep(2 * time.Second)
			continue
		}
		if err != nil {
			return
		}
		fmt.Fprintln(out, "A new link (it works once; a page open elsewhere ends when it is used):")
		fmt.Fprintln(out, "  "+st.newLink())
	}
}

// isTerminal: somebody may type there (a terminal, and not /dev/null, is a character device)
func isTerminal(f *os.File) bool {
	fi, err := f.Stat()
	if err != nil || fi.Mode()&os.ModeCharDevice == 0 {
		return false
	}
	null, err := os.Stat(os.DevNull)
	return err != nil || !os.SameFile(fi, null)
}

// endOnSignal: Ctrl-C (or SIGTERM, or the page's Quit) stops what runs, as the page's Stop does, and waits for
// it to end, so that what it holds is cleaned up (a publish's key, in /dev/shm) and what it
// started is stopped too; then the program ends. A second Ctrl-C ends it at once, and still
// stops what was started and removes the key.
func (st *Studio) endOnSignal() {
	sig := make(chan os.Signal, 2)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
	code := 130
	select {
	case <-sig:
	case <-st.quit:
		code = 0
		time.Sleep(200 * time.Millisecond) // (for the answer to get to the page)
	}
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
	os.Exit(code)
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
	for _, sub := range []string{"", "builds", "certs", "firmware"} {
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

// openInSystem shows a folder in the system's file manager, or opens a file with what the
// system has for its kind (a calendar file: the calendar).
func openInSystem(dir string) error {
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
