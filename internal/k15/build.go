package k15

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
)

// Env: where a job tells what it does, and runs the programs it needs (ssh):
// Exec runs a command as the caller set it up (its input and output), and stops it when the
// job is stopped; Context is done then too
type Env interface {
	Log(string)
	Context() context.Context
	Exec(cmd *exec.Cmd) error
}

// lineWriter: what a program writes, as lines for the log (a line ends at \n or \r)
type lineWriter struct {
	log  func(string)
	mu   sync.Mutex
	line []byte
}

func (w *lineWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	for _, c := range p {
		if c == '\n' || c == '\r' {
			if len(w.line) > 0 || c == '\n' {
				w.log(string(w.line))
			}
			w.line = w.line[:0]
		} else if len(w.line) < 4096 {
			w.line = append(w.line, c)
		}
	}
	return len(p), nil
}

func (w *lineWriter) Flush() {
	w.mu.Lock()
	defer w.mu.Unlock()
	if len(w.line) > 0 {
		w.log(string(w.line))
		w.line = nil
	}
}

// Build: one image, and what it is made of. Paths are absolute.
type Build struct {
	Out     string // where it is made (make's B)
	Cert    string // the server's identity (CERT): made there if it is not
	OwnCert bool   // Cert is a folder of the user's: read, and changed in no way
	Site    string
	Name    string
	SANs    []string
	IP, IP6 string
	Pack    PackOptions
}

// Headers: HEADERS as the k15 tool hands it on (each line and ";;")
func Headers(lines []string) string {
	var b strings.Builder
	for _, l := range lines {
		b.WriteString(l + ";;")
	}
	return b.String()
}

// Prepare: the build's folder and the certificate's, for their owner's eyes only
func (b *Build) Prepare() error {
	for _, d := range b.ours() {
		if err := os.MkdirAll(d, 0o700); err != nil {
			return err
		}
		if err := os.Chmod(d, 0o700); err != nil {
			return err
		}
	}
	// (what make keeps to know what changed: gone, so that a make after this makes all anew)
	for _, f := range []string{"site.conf", "names.conf", "ip", "ip6", "sys/opts"} {
		os.Remove(filepath.Join(b.Out, f))
	}
	// (and what an image assembled here before left, which nothing makes now: the listing
	// holds a key)
	for _, f := range []string{"os.lst", "os.sizing", "delta", "ec.inc", "step.inc"} {
		os.Remove(filepath.Join(b.Out, f))
	}
	return nil
}

// ours: the folders this program made and keeps (not a certificate folder of the user's)
func (b *Build) ours() []string {
	if b.OwnCert {
		return []string{b.Out}
	}
	return []string{b.Out, b.Cert}
}

// Gen: gen.py, into dir
func (b *Build) Gen(e Env, dir string) error {
	if b.OwnCert {
		for _, f := range []string{"server.key", "server.pem"} {
			if fi, err := os.Stat(filepath.Join(b.Cert, f)); err != nil || !fi.Mode().IsRegular() {
				return fmt.Errorf("%s has no %s (nothing is made in a folder of yours)", b.Cert, f)
			}
		}
		if fi, err := os.Stat(filepath.Join(b.Cert, "server.key")); err == nil && fi.Mode().Perm()&0o077 != 0 {
			e.Log(fmt.Sprintf("note: %s is readable by others than you (%v): k15-studio leaves your folder as it is (chmod go= %s, to change that)",
				filepath.Join(b.Cert, "server.key"), fi.Mode().Perm(), filepath.Join(b.Cert, "server.key")))
		}
	}
	made, err := Gen(dir, GenOptions{Cert: b.Cert, Name: b.Name, SANs: b.SANs})
	if made {
		e.Log(fmt.Sprintf("a private CA and a certificate for %s, in %s (the CA's key is nobody's: it signed this one alone)",
			strings.Join(append([]string{orDefault(b.Name, "127.0.0.1")}, b.SANs...), ", "), b.Cert))
	}
	if err == nil {
		name, _ := os.ReadFile(filepath.Join(dir, "name"))
		e.Log(fmt.Sprintf("certificate chain and key for https://%s/", urlHost(string(name))))
	}
	return err
}

// PackSite: pack.py, into dir
func (b *Build) PackSite(e Env, dir string) error {
	said, err := Pack(e.Context(), b.Site, dir, b.Pack)
	if err == nil {
		e.Log(said)
	}
	return err
}

// ImageX86: the Makefile's os.bin: the system for the image's addresses, built into this
// program (make systems), and behind it the descriptor, the key, the chain and the site
// (mkimage); then made
func (b *Build) ImageX86(e Env) error {
	if b.Pack.Mon {
		// (k15 has the variant, make MON=1, but make systems makes none: none is built in)
		return errors.New("no x86 system that says what the machine is doing is built in (MON=1: a Raspberry Pi 4's)")
	}
	name, system, err := X86System(b.IP != "", b.IP6 != "")
	if err != nil {
		return err
	}
	img, err := MkImageX86(system, b.Out, b.IP, b.IP6)
	if err != nil {
		return fmt.Errorf("mkimage: %v", err)
	}
	if err := os.MkdirAll(filepath.Join(b.Out, "sys"), 0o700); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(b.Out, "sys", "system.bin"), system, 0o600); err != nil {
		return err
	}
	if err := put(filepath.Join(b.Out, "os.bin"), img, true); err != nil {
		return err
	}
	if _, err := Made(b.Out, b.Pack, b.Pack.Headers); err != nil {
		return err
	}
	si, _ := os.Stat(filepath.Join(b.Out, "site.bin"))
	e.Log(fmt.Sprintf("image: %d bytes: the system %s %d (built in, sha256 %s), the descriptor, key and chain %d, the site %d",
		len(img), name, len(system), sha256hex(system), len(img)-len(system)-int(si.Size()), si.Size()))
	return nil
}

// DiskX86: the disk of the boot sector, the EFI application (make systems' boot.bin and
// efi.bin, built into this program) and the image
func (b *Build) DiskX86(e Env) error {
	boot, efi, err := X86Disk()
	if err != nil {
		return err
	}
	for n, data := range map[string][]byte{"boot.bin": boot, "efi.bin": efi} {
		if err := os.WriteFile(filepath.Join(b.Out, n), data, 0o600); err != nil {
			return err
		}
	}
	disk := filepath.Join(b.Out, "disk.img")
	if err := MkDisk(filepath.Join(b.Out, "boot.bin"), filepath.Join(b.Out, "efi.bin"), filepath.Join(b.Out, "os.bin"), disk); err != nil {
		return err
	}
	return ownerOnly(disk)
}

// FinishX86: what the k15 tool's pack does after make: pack.conf (for k15 renew), the
// folders for their owner's eyes only, and what was made
func (b *Build) FinishX86(e Env) error {
	p80 := "page" // (what was packed: anything but redirect is the page, as in pack.py)
	if b.Pack.P80 == "redirect" {
		p80 = "redirect"
	}
	compress := "1"
	if !b.Pack.Compress {
		compress = "0"
	}
	var conf strings.Builder
	for _, kv := range [][2]string{{"site", b.Site}, {"name", b.Name}, {"ip", b.IP}, {"cert", b.Cert}, {"p80", p80},
		{"hsts", b.Pack.HSTS}, {"cache", b.Pack.Cache}, {"headers", b.Pack.Headers}, {"sans", strings.Join(b.SANs, " ")},
		{"compress", compress}, {"ip6", b.IP6}} {
		conf.WriteString(kv[0] + "=" + ShellQuote(kv[1]) + "\n")
	}
	if err := os.WriteFile(filepath.Join(b.Out, "pack.conf"), []byte(conf.String()), 0o600); err != nil {
		return err
	}
	for _, d := range b.ours() {
		if err := ownerOnlyTree(d); err != nil {
			return err
		}
	}
	bi, err := os.Stat(filepath.Join(b.Out, "os.bin"))
	if err != nil {
		return err
	}
	yi, err := os.Stat(filepath.Join(b.Out, "sys", "system.bin"))
	if err != nil {
		return err
	}
	si, _ := os.Stat(filepath.Join(b.Out, "site.bin"))
	name, _ := os.ReadFile(filepath.Join(b.Out, "name"))
	where := orDefault(b.IP, "the address it is given where it boots (DHCP)")
	if b.IP6 != "" {
		where += " and " + b.IP6
	}
	e.Log(fmt.Sprintf("%s/os.bin: %d bytes (%d of system, %d of descriptor, key and certificates, %d of site), for https://%s/ on %s",
		b.Out, bi.Size(), yi.Size(), bi.Size()-yi.Size()-si.Size(), si.Size(), urlHost(string(name)), where))
	if fi, err := os.Stat(filepath.Join(b.Out, "ca.pem")); err == nil && fi.Size() > 0 {
		e.Log(fmt.Sprintf("its certificate is under a private CA: clients need %s/ca.pem (curl --cacert %s/ca.pem)", b.Out, b.Out))
	}
	made, _ := os.ReadFile(filepath.Join(b.Out, "made"))
	var image, system, variant string
	for _, l := range strings.Split(string(made), "\n") {
		if v, ok := strings.CutPrefix(l, "  the image ("); ok {
			_, image, _ = strings.Cut(v, ": ")
		}
		if v, ok := strings.CutPrefix(l, "  the system ("); ok {
			_, system, _ = strings.Cut(v, ": ")
		}
		if v, ok := strings.CutPrefix(l, "system: "); ok {
			variant, _, _ = strings.Cut(v, ",")
		}
	}
	e.Log(fmt.Sprintf("without its key: sha256 %s (the system alone, %s: %s; %s/made says how it was made)", image, variant, system, b.Out))
	// (the name the image is for: gen.py's, which is 127.0.0.1 where none was given)
	if no := Lacks(filepath.Join(b.Cert, "server.pem"), append([]string{string(name)}, b.SANs...)); len(no) > 0 {
		e.Log("the certificate in " + b.Cert + " is not for: " + strings.Join(no, " "))
		if fi, err := os.Stat(filepath.Join(b.Out, "ca.pem")); err == nil && fi.Size() > 0 {
			e.Log("    (it is the private CA's: take " + b.Cert + " away and pack again for a new one)")
		}
	}
	return nil
}

// X86: the whole of k15 pack
func (b *Build) X86(e Env) error {
	for _, step := range []func() error{
		b.Prepare,
		func() error { return b.Gen(e, b.Out) },
		func() error { return b.PackSite(e, b.Out) },
		func() error { return b.ImageX86(e) },
		func() error { return b.DiskX86(e) },
		func() error { return b.FinishX86(e) },
	} {
		if err := step(); err != nil {
			return err
		}
	}
	return nil
}

// x86Again: an image X86 has made, with another identity (Cert). The site is packed as it
// was then, for the name given (a page of port 80 may say it), unless the name is another now
func (b *Build) x86Again(e Env, packedFor string) error {
	if err := b.Prepare(); err != nil {
		return err
	}
	if err := b.Gen(e, b.Out); err != nil {
		return err
	}
	if name, err := os.ReadFile(filepath.Join(b.Out, "name")); err != nil {
		return err
	} else if string(name) != packedFor {
		if err := b.PackSite(e, b.Out); err != nil {
			return err
		}
	}
	for _, step := range []func(Env) error{b.ImageX86, b.DiskX86, b.FinishX86} {
		if err := step(e); err != nil {
			return err
		}
	}
	return nil
}

// Lacks: the names a certificate (the first in the file) is not for
func Lacks(certPEM string, names []string) []string {
	c, _ := firstCert(certPEM)
	return lacks(c, names)
}

func ownerOnly(paths ...string) error {
	for _, p := range paths {
		fi, err := os.Stat(p)
		if err != nil {
			return err
		}
		if err := os.Chmod(p, fi.Mode().Perm()&0o700); err != nil {
			return err
		}
	}
	return nil
}

// ownerOnlyTree: chmod -R go=
func ownerOnlyTree(dir string) error {
	return filepath.WalkDir(dir, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.Type()&os.ModeSymlink != 0 {
			return nil
		}
		return ownerOnly(p)
	})
}

// ShellQuote: a word as a shell reads it back (pack.conf is read by bash's source)
func ShellQuote(s string) string {
	if s != "" && strings.Trim(s, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-./:=@%+,") == "" {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

func urlHost(name string) string {
	if strings.Contains(name, ":") {
		return "[" + name + "]"
	}
	return name
}
