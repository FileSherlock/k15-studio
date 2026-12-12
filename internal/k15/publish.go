package k15

import (
	"bytes"
	"cmp"
	"compress/gzip"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Publish: the k15 tool's publish (k15 at the commit versions.go names), in Go: a machine
// that is k15's alone gets the site, by way of its rescue system, with nothing kept here.
// What the tool did with openssl, curl and gzip is done here; ssh is still the system's.
// Its comments say why each step is as it is; what it says is what it says.
type Publish struct {
	Build           // the site, the name and the options (Out and Cert: made here, and gone after)
	Host    string  // where the machine is
	Rescue  Command // --rescue: the command that puts it into its rescue system
	Boot    Command // --boot: the command that starts it from its disk, if `reboot` there does not
	Undo    Command // what starts it from its disk where ssh does not get into its rescue system (or Boot)
	Key     string  // the ssh key ("": the ones ssh takes by itself)
	Disk    string  // --disk
	First   bool    // --first
	IfDue   bool    // --if-due
	Days    int     // --days: renew when the certificate ends within so many (the k15 tool says 30)
	Email   string  // --email
	Staging bool    // --staging
	SSH     string  // the ssh program ("ssh"; the k15 tool's K15_SSH)

	Phase func(int) // told how far Run is (nil: nobody asks): one of the Phase... below
	Until time.Time // (said by Run, when the site is up: when its certificate ends)
}

// How far a publish is
const (
	PhasePack   = iota // the machine is looked at, and the image made, while it still serves
	PhaseRescue        // into its rescue system, where it shows that it is the one
	PhaseCert          // its certificate, and the image with it
	PhaseWrite         // the image over its disk
	PhaseUp            // started, until it answers
)

func (p *Publish) phase(n int) {
	if p.Phase != nil {
		p.Phase(n)
	}
}

var (
	sshOpts = []string{"-o", "BatchMode=yes", "-o", "ConnectTimeout=5", "-o", "StrictHostKeyChecking=accept-new", "-o", "ForwardAgent=no",
		"-o", "ControlPath=none"} // (no connection of before: the machine behind the address changes)
	mailRe    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._%+-]*@[A-Za-z0-9][A-Za-z0-9.-]*$`)
	wantRe    = regexp.MustCompile(`^[A-Za-z0-9/._-]*$`)
	diskRe    = regexp.MustCompile(`^[A-Za-z0-9/._-]+$`)
	notDiskRe = regexp.MustCompile(`[^A-Za-z0-9/._ -]`)
	errStop   = errors.New("stopped")
)

// (the disk given, or the machine's only one; nothing of it may be in use: this has to be a
// rescue system, not the system that lives on that disk. Exit 3: several disks, 4: in use.)
const probeScript = `
d=$1
if [ -z "$d" ]; then
  set -- $(lsblk -dnpo NAME,TYPE,RM 2>/dev/null | awk "\$2 == \"disk\" && \$3 == 0 { print \$1 }")
  [ $# = 1 ] || { echo "$*"; exit 3; }
  d=$1
fi
[ -e "$d" ] || exit 5
if command -v lsblk >/dev/null 2>&1; then lsblk -nro MOUNTPOINT "$d" | grep -q . && exit 4
else grep -q "^$d" /proc/mounts /proc/swaps 2>/dev/null && exit 4; fi
[ "$(id -u)" = 0 ] && echo "$d"
`

// Who a machine is lies in the last 64 KiB of its disk: a line that says so, then
// server.key and server.pem as they are, then, if its CA is a private one, "# ca" and ca.pem.
const idSeek = `$(( $(blockdev --getsize64 "$d") / 65536 - 1 ))`

type machine struct {
	e     Env
	p     *Publish
	work  string
	known string
	disk  string
	heard string // what ssh said last, where that is not shown (a probe)
}

// failed: an error that has been said (the k15 tool's die)
type failed string

func (f failed) Error() string { return string(f) }

func (m *machine) die(format string, a ...any) error { return failed(fmt.Sprintf(format, a...)) }

func (m *machine) say(format string, a ...any) { m.e.Log(fmt.Sprintf(format, a...)) }

func (m *machine) sleep(d time.Duration) error {
	select {
	case <-time.After(d):
		return nil
	case <-m.e.Context().Done():
		return errStop
	}
}

// knownHostsOpt: ssh's option for this known_hosts file. Quoted: ssh takes several names
// there, with blanks between them, and the folder may have one in its name (a Windows
// user's, "First Last"); a "%" would name something of ssh's
func knownHostsOpt(path string) string {
	return `UserKnownHostsFile="` + strings.NewReplacer(`\`, `\\`, `"`, `\"`, `%`, `%%`).Replace(filepath.ToSlash(path)) + `"`
}

// rsh: a command for the machine's root shell; its exit status (255: ssh did not reach it)
func (m *machine) rsh(command string, in io.Reader, out io.Writer, quiet bool) (int, error) {
	args := append(append([]string(nil), sshOpts...), "-o", knownHostsOpt(m.known))
	if m.p.Key != "" {
		args = append(args, "-i", m.p.Key)
	}
	cmd := exec.Command(orDefault(m.p.SSH, "ssh"), append(args, "root@"+m.p.Host, command)...)
	cmd.Stdin, cmd.Stdout = in, out
	w := &lineWriter{log: m.e.Log}
	if quiet {
		m.heard = ""
		w.log = func(l string) {
			if l = clean(l); l != "" && !strings.HasPrefix(l, "Warning: Permanently added") {
				m.heard = l
			}
		}
	}
	cmd.Stderr = w
	err := m.e.Exec(cmd)
	w.Flush()
	if m.e.Context().Err() != nil {
		return -1, errStop
	}
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		return ee.ExitCode(), nil
	}
	if err != nil {
		return -1, err
	}
	return 0, nil
}

// clean: a line of ssh's (which may say what the far side sent) as it can be shown
func clean(l string) string {
	l = strings.TrimSpace(strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, l))
	return l[:min(len(l), 300)]
}

// local: a command of the caller's (--rescue, --boot), here
func (m *machine) local(command Command) error {
	var err error
	if command.Func != nil {
		err = command.Func(m.e.Context(), m.e.Log)
	} else {
		cmd := command.cmd()
		w := &lineWriter{log: m.e.Log}
		cmd.Stdout, cmd.Stderr = w, w
		err = m.e.Exec(cmd)
		w.Flush()
	}
	if m.e.Context().Err() != nil {
		return errStop
	}
	return err
}

// didNot: a command of the caller's failed. A function says why (a host's API: in words for
// the user); what a program said is in the log already
func (m *machine) didNot(c Command, err error) error {
	if c.Func != nil {
		return m.die("that did not work: %s (%v)", c, err)
	}
	return m.die("that did not work: %s", c)
}

// unreached: ssh does not get into the rescue system the machine was taken to. Nothing was
// written to it: it is started from its disk as it was, where there is a command for that
func (m *machine) unreached(why string) error {
	back := m.p.Undo
	if back.None() {
		back = m.p.Boot
	}
	if back.None() {
		return m.die("%s: it is still in its rescue system, and nothing was changed on its disk", why)
	}
	m.say("k15: %s: starting the machine as it was: %s", why, back)
	if err := m.local(back); err != nil {
		if err == errStop {
			return err
		}
		return m.die("%s, and it could not be started from its disk (%v): it is still in its rescue system; nothing was changed on its disk", why, err)
	}
	return m.die("%s: it was started from its disk again, as it was", why)
}

func (m *machine) probe(want string) (string, int, error) {
	var out bytes.Buffer
	rc, err := m.rsh("sh -s -- '"+want+"'", strings.NewReader(probeScript+"\n"), &out, true)
	return strings.TrimRight(out.String(), "\n"), rc, err
}

// rescue: when this returns, the machine is in its rescue system, rsh reaches it, and
// m.disk is its disk
func (m *machine) rescue() error {
	host, want := m.p.Host, m.p.Disk
	if !wantRe.MatchString(want) {
		return m.die("a disk called '%s'?", want)
	}
	dev, rc, err := m.probe(want)
	said, refused := "", 0
	for i := 0; i <= 100; i++ {
		if err != nil {
			return err
		}
		// (what the far side calls its disks goes into commands for it, and onto this screen)
		if rc == 0 && !diskRe.MatchString(dev) {
			rc = 6
		}
		dev = notDiskRe.ReplaceAllString(dev, "?")
		switch rc {
		case 0:
			m.disk = dev
			m.say("%s is in its rescue system; its disk is %s", host, dev)
			return nil
		case 3, 5, 6:
			if i != 0 { // (we took it there: it is started as it was)
				if err := m.boot(); err != nil {
					return err
				}
			}
			switch {
			case rc == 6:
				return m.die("%s says its disk is called '%s', which no disk is", host, dev)
			case rc == 3 && dev != "":
				return m.die("%s has several disks (%s): say which is to be k15's with --disk", host, dev)
			case rc == 3:
				return m.die("the rescue system of %s does not say which disks it has (no lsblk there): say which is to be k15's with --disk", host)
			}
			return m.die("%s has no disk %s", host, want)
		}
		if i == 0 { // nothing answers ssh (k15 is running there, or nothing is), or a Linux that lives on the disk
			if m.p.Rescue.None() {
				why, how := "", ""
				if rc == 255 && m.heard != "" {
					why = " (" + m.heard + ")"
				}
				if rc == 4 {
					why = ": a Linux answers there that lives on the disk"
					how = " (and the disk is then k15's alone; --grub puts k15 beside that Linux)"
				}
				return m.die("%s is not in its rescue system%s. Say how it gets there: --rescue 'COMMAND'%s", host, why, how)
			}
			m.say("putting %s into its rescue system: %s", host, m.p.Rescue)
			if err := m.local(m.p.Rescue); err != nil {
				if err == errStop {
					return err
				}
				return m.didNot(m.p.Rescue, err)
			}
		} else if rc == 255 {
			if m.heard != said && m.heard != "" {
				said = m.heard
				m.say("waiting for its rescue system: %s", said)
			}
			// (a refusal or two can be the old system's, on its way out)
			if !strings.Contains(m.heard, "Permission denied") && !strings.Contains(m.heard, "Too many authentication failures") {
				refused = 0
			} else if refused++; refused >= 20 {
				return m.unreached(fmt.Sprintf("%s answers, but takes none of your ssh keys (%s)", host, m.heard))
			}
		}
		if err := m.sleep(probeEvery); err != nil {
			return err
		}
		if err := os.WriteFile(m.known, nil, 0o600); err != nil {
			return err
		}
		dev, rc, err = m.probe(want)
	}
	if said != "" {
		said = " (ssh said: " + said + ")"
	}
	return m.unreached(fmt.Sprintf("no rescue system answered ssh root@%s within five minutes%s", host, said))
}

var probeEvery = 3 * time.Second // (tests: sooner)

// boot: the machine starts from its disk
func (m *machine) boot() error {
	if !m.p.Boot.None() {
		if err := m.local(m.p.Boot); err != nil {
			if err == errStop {
				return err
			}
			return m.didNot(m.p.Boot, err)
		}
		return nil
	}
	m.rsh(`sync; nohup sh -c "sleep 1; reboot" >/dev/null 2>&1 &`, nil, nil, false)
	return nil
}

// idSplit: the disk's last 64 KiB into dir; whether they are a key and the certificate that
// goes with it (what the far side sends is read as text, and then parsed: nothing of it is
// run, and it gets no say in where it goes)
func idSplit(data []byte, dir string) bool {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return false
	}
	files := map[string]*bytes.Buffer{}
	for _, f := range []string{"server.key", "server.pem", "ca.pem"} {
		os.Remove(filepath.Join(dir, f))
	}
	data = bytes.ReplaceAll(data[:min(len(data), 65536)], []byte{0}, nil)
	if len(data) == 0 {
		return false
	}
	lines := strings.Split(strings.TrimSuffix(string(data), "\n"), "\n")
	if lines[0] != "k15 identity" {
		return false
	}
	f := "server.key"
	for _, l := range lines[1:] {
		if l == "# ca" {
			f = "ca.pem"
			continue
		}
		if l == "-----BEGIN CERTIFICATE-----" && f == "server.key" {
			f = "server.pem"
		}
		if files[f] == nil {
			files[f] = &bytes.Buffer{}
		}
		files[f].WriteString(l + "\n")
	}
	for name, b := range files {
		if err := os.WriteFile(filepath.Join(dir, name), b.Bytes(), 0o600); err != nil {
			return false
		}
	}
	if files["server.key"] == nil || files["server.pem"] == nil {
		return false
	}
	c, err := firstCert(filepath.Join(dir, "server.pem"))
	return err == nil && proves(filepath.Join(dir, "server.key"), c)
}

func (m *machine) idGet(dir string) bool {
	var out bytes.Buffer
	rc, err := m.rsh("d='"+m.disk+"'; dd if=\"$d\" bs=65536 skip="+idSeek+" count=1 2>/dev/null", nil, &out, false)
	return err == nil && rc == 0 && idSplit(out.Bytes(), dir)
}

func (m *machine) idPut(certDir string) error {
	var id bytes.Buffer
	id.WriteString("k15 identity\n")
	for _, f := range []string{"server.key", "server.pem"} {
		b, err := os.ReadFile(filepath.Join(certDir, f))
		if err != nil {
			return err
		}
		id.Write(bytes.ReplaceAll(b, []byte("\r"), nil))
		id.WriteString("\n")
	}
	if b, err := os.ReadFile(filepath.Join(certDir, "ca.pem")); err == nil {
		id.WriteString("# ca\n")
		id.Write(bytes.ReplaceAll(b, []byte("\r"), nil))
	}
	if id.Len() > 65536 {
		return errors.New("key and certificates take more than the 64 KiB they have on the disk")
	}
	if !idSplit(id.Bytes(), filepath.Join(m.work, "idback")) {
		return fmt.Errorf("%s does not hold a key and the certificate for it", certDir)
	}
	block := ljust(id.Bytes(), 65536)
	rc, err := m.rsh("d='"+m.disk+"'; dd of=\"$d\" bs=65536 seek="+idSeek+" conv=notrunc,fsync 2>/dev/null", bytes.NewReader(block), nil, false)
	if err == nil && rc != 0 {
		err = fmt.Errorf("dd ended with status %d", rc)
	}
	return err
}

// itself: the machine in its rescue system shows that it is the one we mean. What answers
// ssh there has host keys nobody has seen, so that says nothing. What does: its disk holds
// the key of the certificate ref (the one the site showed a moment ago), which it shows by
// signing with it. dir gets what the disk says the machine is. If it cannot show that,
// nothing is sent to it, and it is started as it was. With --first nothing is asked of it.
func (m *machine) itself(dir string, ref *x509.Certificate) error {
	has := m.idGet(dir)
	if m.p.First {
		return nil
	}
	if has && ref != nil && proves(filepath.Join(dir, "server.key"), ref) {
		m.say("it has the key of the certificate: it is the same machine")
		return nil
	}
	if has {
		what := ""
		if ref != nil {
			what = fmt.Sprintf("subject=%s notAfter=%s", ref.Subject, enddate(ref))
		}
		m.say("k15: the machine that answers at %s does not have the key of the certificate %s", m.p.Host, what)
	} else {
		m.say("k15: the machine that answers at %s has no key at the end of its disk (its image is from before k15 put one there, or it is not the machine)", m.p.Host)
	}
	m.say("    nothing is sent to it, and it is started as it was. (--first, if you know that it is the machine all the same)")
	if err := m.boot(); err != nil {
		return err
	}
	return m.die("the machine at %s did not show that it is the one", m.p.Host)
}

// write: the image over the machine's disk (and nothing else on it), who it is at the
// disk's end, and the machine started from it
func (m *machine) write(out, certDir string) error {
	host, disk := m.p.Host, m.disk
	img := filepath.Join(out, "disk.img")
	fi, err := os.Stat(img)
	if err != nil {
		return err
	}
	n := fi.Size()
	f, err := os.Open(img)
	if err != nil {
		return err
	}
	defer f.Close()
	pr, pw := io.Pipe()
	sent := make(chan error, 1)
	go func() {
		z := gzip.NewWriter(pw)
		_, err := io.Copy(z, f)
		if err == nil {
			err = z.Close()
		}
		pw.CloseWithError(err)
		sent <- err
	}()
	rc, err := m.rsh(fmt.Sprintf(`set -e; d='%s'
    [ $(blockdev --getsize64 "$d") -ge %d ]
    blkdiscard -f "$d" 2>/dev/null || dd if=/dev/zero of="$d" bs=1M count=128 conv=fsync 2>/dev/null
    gunzip | dd of="$d" bs=1M conv=notrunc,fsync 2>/dev/null`, disk, n+65536), pr, nil, false)
	pr.Close()
	serr := <-sent
	if err == errStop {
		return err
	}
	if err != nil || rc != 0 || serr != nil {
		return m.die("the image could not be written to %s on %s: it is still in its rescue system (if its disk is not what it was, the next time: --first)", disk, host)
	}
	if err := m.idPut(certDir); err != nil {
		if err == errStop {
			return err
		}
		m.say("k15: %v", err)
		return m.die("the image is on %s on %s, but not what says who the machine is: it is still in its rescue system (the next time: --first)", disk, host)
	}
	var sum bytes.Buffer
	if _, err := m.rsh(fmt.Sprintf("head -c %d '%s' | sha256sum", n, disk), nil, &sum, false); err == errStop {
		return err
	}
	h := sha256.New()
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return err
	}
	if _, err := io.Copy(h, f); err != nil {
		return err
	}
	got, _, _ := strings.Cut(sum.String(), " ")
	if got != hex.EncodeToString(h.Sum(nil)) {
		return m.die("what is on %s on %s now is not the image: it is still in its rescue system (the next time: --first)", disk, host)
	}
	m.say("written: %d bytes of image over %s, and who it is at its end", n, disk)
	return m.boot()
}

// certNew: Let's Encrypt's certificate for the request csr, by way of certbot on the
// machine (its rescue system), into dst
func (m *machine) certNew(csr, dst string) error {
	contact := "--register-unsafely-without-email"
	if m.p.Email != "" {
		contact = "--email=" + m.p.Email
	}
	staging := ""
	if m.p.Staging {
		staging = "--staging"
	}
	in, err := os.ReadFile(csr)
	if err != nil {
		return err
	}
	var out bytes.Buffer
	rc, err := m.rsh(`set -e
      d=$(mktemp -d)
      trap 'rm -rf "$d"' EXIT
      cat > "$d/csr"
      command -v certbot >/dev/null || { apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq certbot >/dev/null; } </dev/null
      certbot certonly --standalone --non-interactive --agree-tos `+contact+` `+staging+` --csr "$d/csr" \
        --cert-path "$d/cert.pem" --chain-path "$d/chain.pem" --fullchain-path "$d/full.pem" >/dev/null </dev/null
      cat "$d/full.pem"`, bytes.NewReader(in), &out, false)
	if err == nil && rc != 0 {
		err = fmt.Errorf("certbot: status %d", rc)
	}
	if err != nil {
		return err
	}
	return os.WriteFile(dst, out.Bytes(), 0o600)
}

// Run: k15 publish SITE HOST -n NAME ...
func (p *Publish) Run(e Env) error {
	if p.Name == "" {
		return failed("publish: for which name? (-n NAME)")
	}
	if p.Email != "" && !mailRe.MatchString(p.Email) {
		return failed("an address like '" + p.Email + "'?")
	}
	if fi, err := os.Stat(p.Site); err != nil || !fi.IsDir() {
		return failed("publish: no such folder: '" + p.Site + "'")
	}
	if p.Days < 0 {
		return failed(fmt.Sprintf("--days %d?", p.Days))
	}
	work, err := tmpDir()
	if err != nil {
		return err
	}
	defer removeWorkDir(work)
	m := &machine{e: e, p: p, work: work, known: filepath.Join(work, "known_hosts")}
	ctx := e.Context()
	names := append([]string{p.Name}, p.SANs...)
	cert, out := filepath.Join(work, "cert"), filepath.Join(work, "build")

	// What the site shows now: the last look at it before the machine leaves, and what the
	// machine will be held to. (Three tries: a moment's silence is no reason to take a
	// machine for a new one.)
	var live *x509.Certificate
	for i := 1; i <= 3; i++ {
		if live, err = liveCert(ctx, p.Host, p.Name); err == nil {
			break
		}
		live = nil
		if p.First {
			break
		}
		if i < 3 {
			if err := m.sleep(3 * time.Second); err != nil {
				return err
			}
		}
	}
	if live != nil {
		if p.IfDue && len(lacks(live, names)) == 0 && goodFor(live, p.Days) {
			m.say("https://%s/ is up, and its certificate is good until %s: nothing to do", urlHost(p.Name), enddate(live))
			return nil
		}
	} else if !p.First {
		return m.die("https://%s/ on %s shows no certificate that can be checked, so nothing would vouch for the machine once it is in its rescue system: it is left as it is. (--first, if this is its first image, or if it is in its rescue system already)", urlHost(p.Name), p.Host)
	}
	// A new key and a request for its certificate, should they be needed: made before the
	// machine is touched, so that what can go wrong with them goes wrong now
	newDir := filepath.Join(work, "new")
	san, err := keyNew(newDir, names)
	if err != nil {
		return m.die("no request for a certificate could be made for: %s (%v)", strings.Join(names, " "), err)
	}
	// And the whole image, with a certificate of no worth: a site that cannot be packed is
	// found while the machine still serves, and packing a large one costs it no time
	b := p.Build
	b.Out, b.Cert, b.OwnCert = out, filepath.Join(work, "trial"), false
	if err := b.X86(siteOnly{e}); err != nil {
		if ctx.Err() != nil {
			return errStop
		}
		return m.die("the site could not be packed: %v. (The machine was not touched)", err)
	}
	packedFor, _ := os.ReadFile(filepath.Join(out, "name"))
	p.phase(PhaseRescue)
	if err := m.rescue(); err != nil {
		return err
	}
	if err := m.itself(cert, live); err != nil {
		return err
	}
	// A new certificate, if the machine has none, or one that ends soon or lacks a name, or
	// one that nobody believes: a private CA's or the test server's, which an earlier image
	// left on the disk (--first lets such a machine in; with --staging that is what is asked for)
	p.phase(PhaseCert)
	have, _ := firstCert(filepath.Join(cert, "server.pem"))
	if have == nil || !goodFor(have, p.Days) || len(lacks(have, names)) > 0 || (!p.Staging && !trusted(filepath.Join(cert, "server.pem"))) {
		m.say("asking Let's Encrypt for a certificate for %s, with a new key", san)
		err := m.certNew(filepath.Join(newDir, "csr.pem"), filepath.Join(newDir, "server.pem"))
		if err == errStop {
			return err
		}
		if err != nil || !came(filepath.Join(newDir, "server.key"), filepath.Join(newDir, "server.pem"), p.Staging) {
			m.say("k15: no certificate came for %s: starting the machine as it was", p.Name)
			if err := m.boot(); err != nil {
				return err
			}
			return m.die("no certificate came for %s", p.Name)
		}
		if err := os.RemoveAll(cert); err != nil {
			return err
		}
		if err := os.MkdirAll(cert, 0o700); err != nil {
			return err
		}
		for _, f := range []string{"server.key", "server.pem"} {
			if err := os.Rename(filepath.Join(newDir, f), filepath.Join(cert, f)); err != nil {
				return err
			}
		}
		c, _ := firstCert(filepath.Join(cert, "server.pem"))
		m.say("a new certificate, good until %s", enddate(c))
	}
	b.Cert = cert
	if err := b.x86Again(e, string(packedFor)); err != nil {
		if ctx.Err() != nil {
			return errStop
		}
		m.say("k15: the site could not be packed (%v): starting the machine as it was", err)
		if err := m.boot(); err != nil {
			return err
		}
		return m.die("the site could not be packed: %v", err)
	}
	p.phase(PhaseWrite)
	if err := m.write(out, cert); err != nil {
		return err
	}
	p.phase(PhaseUp)
	name, _ := os.ReadFile(filepath.Join(out, "name"))
	if !up(m, p.Host, string(name), p.Staging, p.SANs) {
		if ctx.Err() != nil {
			return errStop
		}
		return m.die("the server did not answer https://%s/ within two minutes", urlHost(p.Name))
	}
	if c, err := firstCert(filepath.Join(cert, "server.pem")); err == nil {
		p.Until = c.NotAfter
	}
	return nil
}

// siteOnly: of what is said while the image is made the first time, what it says of the site
type siteOnly struct{ Env }

func (s siteOnly) Log(l string) {
	if strings.HasPrefix(l, "site: ") {
		s.Env.Log(l)
	}
}

// tmpDir: where keys are while this runs: in memory, where there is such a place
// (registered: what ends this program early removes them with RemoveWorkDirs)
func tmpDir() (string, error) {
	d, err := "", errors.New("no /dev/shm")
	if fi, serr := os.Stat("/dev/shm"); serr == nil && fi.IsDir() {
		d, err = os.MkdirTemp("/dev/shm", "k15.")
	}
	if err != nil {
		d, err = os.MkdirTemp("", "k15.")
	}
	if err == nil {
		workDirs.Store(d, true)
	}
	return d, err
}

var workDirs sync.Map

func removeWorkDir(d string) error {
	err := os.RemoveAll(d)
	workDirs.Delete(d)
	return err
}

// RemoveWorkDirs: the folders a publish that has not ended holds its keys in, gone (for a
// program that ends before the publish could remove them itself)
func RemoveWorkDirs() {
	workDirs.Range(func(k, _ any) bool {
		removeWorkDir(k.(string))
		return true
	})
}

// (tests: a port and a certificate authority of their own)
var (
	httpsPort = "443"
	rootPool  = x509.SystemCertPool
)

// liveCert: the certificate the site at host shows for name now, if a certificate
// authority that we believe stands behind it. (Whether its time is over does not matter
// here: the question is whose key it is about.)
func liveCert(ctx context.Context, host, name string) (*x509.Certificate, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	var leaf *x509.Certificate
	cfg := &tls.Config{ServerName: name, InsecureSkipVerify: true, // (verified below, at the times that make sense)
		VerifyConnection: func(cs tls.ConnectionState) error {
			c, err := verifyAnyTime(cs.PeerCertificates, name)
			leaf = c
			return err
		}}
	d := tls.Dialer{Config: cfg}
	conn, err := d.DialContext(ctx, "tcp", net.JoinHostPort(host, httpsPort))
	if err != nil {
		return nil, err
	}
	conn.Close()
	return leaf, nil
}

// LiveCert: the certificate the site at host shows for name now, if somebody we believe
// stands behind it: what vouches for a machine before it is taken into its rescue system
func LiveCert(ctx context.Context, host, name string) (*x509.Certificate, error) {
	return liveCert(ctx, host, name)
}

func verifyAnyTime(chain []*x509.Certificate, name string) (*x509.Certificate, error) {
	if len(chain) == 0 {
		return nil, errors.New("no certificate")
	}
	roots, err := rootPool()
	if err != nil {
		return nil, err
	}
	inter := x509.NewCertPool()
	for _, c := range chain[1:] {
		inter.AddCert(c)
	}
	leaf := chain[0]
	for _, at := range []time.Time{time.Now(), leaf.NotAfter.Add(-time.Second), leaf.NotBefore.Add(time.Second)} {
		if _, err = leaf.Verify(x509.VerifyOptions{Roots: roots, Intermediates: inter, DNSName: name, CurrentTime: at}); err == nil {
			return leaf, nil
		}
	}
	return nil, err
}

func firstCert(path string) (*x509.Certificate, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	bs := pemBlocks(data, "CERTIFICATE", "X509 CERTIFICATE", "TRUSTED CERTIFICATE")
	if len(bs) == 0 {
		return nil, fmt.Errorf("%s holds no certificate", path)
	}
	return x509.ParseCertificate(bs[0].Bytes)
}

// lacks: of these names, the ones the certificate is not good for
func lacks(c *x509.Certificate, names []string) []string {
	var no []string
	for _, n := range names {
		if c == nil || c.VerifyHostname(n) != nil {
			no = append(no, n)
		}
	}
	return no
}

// goodFor: the certificate does not end within so many days
func goodFor(c *x509.Certificate, days int) bool {
	return c.NotAfter.After(time.Now().Add(time.Duration(days) * 24 * time.Hour))
}

func enddate(c *x509.Certificate) string {
	if c == nil {
		return "?"
	}
	return c.NotAfter.UTC().Format("Jan _2 15:04:05 2006 GMT")
}

// proves: the private key in the file makes a signature that the key the certificate is
// about accepts. So it is that key, and not something with its fingerprint: a certificate
// where a key should be, or a key file with another key's public half pasted in, would both
// pass for it if all that was compared were the public halves.
func proves(keyFile string, c *x509.Certificate) bool {
	k, err := readKey(keyFile)
	if err != nil || c == nil {
		return false
	}
	pub, ok := c.PublicKey.(*ecdsa.PublicKey)
	if !ok {
		return false
	}
	n := make([]byte, 32)
	if _, err := rand.Read(n); err != nil {
		return false
	}
	h := sha256.Sum256(n)
	sig, err := ecdsa.SignASN1(rand.Reader, k, h[:])
	return err == nil && ecdsa.VerifyASN1(pub, h[:], sig)
}

// trusted: a certificate authority that this machine believes stands behind the first
// certificate in the chain (by way of the others in it), now
func trusted(chain string) bool {
	data, err := os.ReadFile(chain)
	if err != nil {
		return false
	}
	var certs []*x509.Certificate
	for _, b := range pemBlocks(data, "CERTIFICATE") {
		c, err := x509.ParseCertificate(b.Bytes)
		if err != nil {
			return false
		}
		certs = append(certs, c)
	}
	roots, err := rootPool()
	if err != nil || len(certs) == 0 {
		return false
	}
	inter := x509.NewCertPool()
	for _, c := range certs {
		inter.AddCert(c)
	}
	_, err = certs[0].Verify(x509.VerifyOptions{Roots: roots, Intermediates: inter})
	return err == nil
}

// came: the certificate is for the key, and one the world believes (or, from Let's
// Encrypt's test server, that nobody does)
func came(key, chain string, staging bool) bool {
	c, err := firstCert(chain)
	return err == nil && proves(key, c) && (staging || trusted(chain))
}

// keyNew: a new key (the kind the image signs with: ECDSA on P-256) and a request for a
// certificate for it and these names, into dir; the names as the request has them. Both
// are made here: only the request goes to the machine.
func keyNew(dir string, names []string) (string, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return "", err
	}
	der, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		return "", err
	}
	if err := put(filepath.Join(dir, "server.key"), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), true); err != nil {
		return "", err
	}
	req := &x509.CertificateRequest{}
	if len(names[0]) <= 64 { // (a common name has 64 characters at most; the names that count are the others)
		req.Subject = pkix.Name{CommonName: names[0]}
	}
	var said []string
	for _, n := range names {
		if a, err := netip.ParseAddr(n); err == nil {
			req.IPAddresses = append(req.IPAddresses, a.AsSlice())
			said = append(said, "IP:"+n)
		} else {
			req.DNSNames = append(req.DNSNames, n)
			said = append(said, "DNS:"+n)
		}
	}
	csr, err := x509.CreateCertificateRequest(rand.Reader, req, k)
	if err != nil {
		return "", err
	}
	return strings.Join(said, ","), put(filepath.Join(dir, "csr.pem"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csr}), true)
}

// up: wait until the server at host answers a fetch for name (verified, but for --staging,
// whose certificates nobody believes), and say under which of its other names it does too
func up(m *machine, host, name string, staging bool, sans []string) bool {
	how := "a verified fetch"
	if staging {
		how = "a fetch that does not check the certificate"
	}
	roots, _ := rootPool() // (nil: the system's)
	fetch := func(n string) bool {
		ctx, cancel := context.WithTimeout(m.e.Context(), 4*time.Second)
		defer cancel()
		tr := &http.Transport{
			DisableKeepAlives: true,
			TLSClientConfig:   &tls.Config{InsecureSkipVerify: staging, RootCAs: roots},
			DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, network, net.JoinHostPort(host, httpsPort))
			},
		}
		defer tr.CloseIdleConnections()
		req, err := http.NewRequestWithContext(ctx, "GET", "https://"+urlHost(n)+"/", nil)
		if err != nil {
			return false
		}
		resp, err := tr.RoundTrip(req)
		if err != nil {
			return false
		}
		io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
		resp.Body.Close()
		return true
	}
	for i := 0; i < 60; i++ {
		if m.sleep(2*time.Second) != nil {
			return false
		}
		if fetch(name) {
			m.say("k15 is up: https://%s/ (%s from %s)", urlHost(name), how, host)
			for _, n := range sans {
				if fetch(n) {
					m.say("          https://%s/ too", urlHost(n))
				} else {
					m.say("k15: but not as https://%s/: the certificate is not for that name", urlHost(n))
				}
			}
			return true
		}
	}
	return false
}

// ---- k15-arm's tools/hz.sh deploy and wait: the image on a Hetzner Cloud ARM64 server
// that runs Debian, which it replaces by kexec (a reset of the server brings Debian back)

// HZ: hz.sh deploy, then wait
type HZ struct {
	Build
	Host string        // the server
	Key  string        // the ssh key ("": ~/.ssh/hetzner, if there is one)
	SSH  string        // the ssh program ("ssh")
	Wait time.Duration // how long the image may take to answer (90 s)
	port string        // (443; tests say another)
}

func (h *HZ) ssh(e Env, command string, in io.Reader) error {
	args := []string{"-o", "BatchMode=yes", "-o", "ConnectTimeout=10", "-o", "StrictHostKeyChecking=accept-new"}
	key := h.Key
	if key == "" {
		if home, err := os.UserHomeDir(); err == nil {
			if _, err := os.Stat(filepath.Join(home, ".ssh", "hetzner")); err == nil {
				key = filepath.Join(home, ".ssh", "hetzner")
			}
		}
	}
	if key != "" {
		args = append(args, "-i", key)
	}
	cmd := exec.Command(orDefault(h.SSH, "ssh"), append(args, "root@"+h.Host, command)...)
	w := &lineWriter{log: e.Log}
	cmd.Stdin, cmd.Stdout, cmd.Stderr = in, w, w
	err := e.Exec(cmd)
	w.Flush()
	if e.Context().Err() != nil {
		return errStop
	}
	return err
}

// Run: the image made (make PLAT=hz), copied to the server, loaded and started with kexec;
// then until it answers there
func (h *HZ) Run(e Env) error {
	if err := h.Build.ARM(e, "hz", false); err != nil {
		return err
	}
	if err := h.Send(e); err != nil {
		return err
	}
	return h.WaitServes(e)
}

// Send: the image to the server, loaded and started there with kexec
func (h *HZ) Send(e Env) error {
	img := filepath.Join(h.Out, "kernel8.img")
	f, err := os.Open(img)
	if err != nil {
		return err
	}
	defer f.Close()
	// (the image holds the private key: for root's eyes only there too)
	e.Log("copying " + img + " to root@" + h.Host + ":/root/k15.img")
	if err := h.ssh(e, "umask 077; cat > /root/k15.img.new && mv /root/k15.img.new /root/k15.img", f); err != nil {
		return fmt.Errorf("the image could not be copied to %s: %v", h.Host, err)
	}
	if err := h.ssh(e, `command -v kexec >/dev/null || { apt-get update -q >/dev/null; DEBIAN_FRONTEND=noninteractive apt-get install -y -q kexec-tools >/dev/null; }
        kexec -i -l /root/k15.img || exit 1
        nohup sh -c "sleep 1; kexec -e" </dev/null >/dev/null 2>&1 &`, nil); err != nil {
		return fmt.Errorf("kexec on %s: %v", h.Host, err)
	}
	e.Log("deployed: " + img + " to " + h.Host)
	return nil
}

// WaitServes: until port 443 of the server answers TLS with the image's own certificate.
// (hz.sh's wait takes any TCP connection for k15; but kexec comes a second after Send
// returns, and until then whatever the old system has on port 443 would answer.)
func (h *HZ) WaitServes(e Env) error {
	leaf, err := firstCert(filepath.Join(h.Cert, "server.pem"))
	if err != nil {
		return err
	}
	name, err := os.ReadFile(filepath.Join(h.Out, "name"))
	if err != nil {
		return err
	}
	return waitServes(e, h.Host, orDefault(h.port, "443"), string(name), leaf, cmp.Or(h.Wait, 90*time.Second))
}

func waitServes(e Env, host, port, name string, leaf *x509.Certificate, limit time.Duration) error {
	addr := net.JoinHostPort(host, port)
	end := time.Now().Add(limit)
	pause := func(d time.Duration) error {
		select {
		case <-time.After(d):
			return nil
		case <-e.Context().Done():
			return errStop
		}
	}
	// (the old system's last second: nothing said in it counts)
	if err := pause(2 * time.Second); err != nil {
		return err
	}
	other := false
	for {
		ctx, cancel := context.WithTimeout(e.Context(), 4*time.Second)
		d := tls.Dialer{Config: &tls.Config{ServerName: name, InsecureSkipVerify: true}} // (compared below, byte for byte)
		c, err := d.DialContext(ctx, "tcp", addr)
		cancel()
		if err == nil {
			peer := c.(*tls.Conn).ConnectionState().PeerCertificates
			c.Close()
			if len(peer) > 0 && bytes.Equal(peer[0].Raw, leaf.Raw) {
				e.Log(addr + " answers with the image's certificate: k15 runs there")
				return nil
			}
			if !other {
				e.Log(addr + " answers, with another certificate than the image's: waiting on")
				other = true
			}
		}
		if e.Context().Err() != nil {
			return errStop
		}
		if time.Now().Add(2 * time.Second).After(end) {
			return fmt.Errorf("%s does not answer with the image's certificate (a reset of the server brings its Debian back: then deploy again)", addr)
		}
		if err := pause(2 * time.Second); err != nil {
			return err
		}
	}
}

// ParseDays: --days
func ParseDays(s string) (int, error) {
	n, err := strconv.Atoi(s)
	if err != nil || n < 0 || n > 3650 {
		return 0, fmt.Errorf("--days %s?", s)
	}
	return n, nil
}
