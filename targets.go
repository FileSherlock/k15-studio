package main

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/FileSherlock/k15-studio/internal/k15"
)

// Form is what the page sends to start a job.
type Form struct {
	Target     string   `json:"target"` // x86, arm, rpi4
	Action     string   `json:"action"` // build, publish (x86), deploy (arm)
	Site       string   `json:"site"`
	Name       string   `json:"name"`
	SANs       []string `json:"sans"`
	Fixed      bool     `json:"fixed"` // an address built in (IP); else DHCP
	IP         string   `json:"ip"`
	IP6        string   `json:"ip6"`
	Port80     string   `json:"port80"` // redirect, page
	HSTS       string   `json:"hsts"`
	Cache      string   `json:"cache"`   // seconds; "" for 600
	NoCache    bool     `json:"noCache"` // no Cache-Control header at all
	Headers    []string `json:"headers"`
	NoCompress bool     `json:"noCompress"`
	CertMode   string   `json:"certMode"` // private, own
	CertDir    string   `json:"certDir"`

	// x86 publish
	Host         string `json:"host"`
	Provider     string `json:"provider"` // hetzner, linode, ready, custom
	HcloudServer string `json:"hcloudServer"`
	HcloudKey    string `json:"hcloudKey"`
	LinodeID     string `json:"linodeId"`
	LinodeHelper string `json:"linodeHelper"`
	LinodeK15    string `json:"linodeK15"`
	Rescue       string `json:"rescue"`
	Boot         string `json:"boot"`
	Disk         string `json:"disk"`
	First        bool   `json:"first"`
	Email        string `json:"email"`
	Staging      bool   `json:"staging"`

	// arm deploy
	SSHKey string `json:"sshKey"`

	// rpi4
	Firmware    string `json:"firmware"` // download, folder
	FirmwareDir string `json:"firmwareDir"`

	Check bool `json:"check"` // only say what is wrong, if anything: start nothing
}

type formErrors map[string]string

var (
	dnsLabel   = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$`)
	digits     = regexp.MustCompile(`^[0-9]{1,10}$`)
	token      = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$`) // (not an option: no "-" first)
	diskDev    = regexp.MustCompile(`^/dev/[A-Za-z0-9/_-]{1,64}$`)
	email      = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._%+-]*@[A-Za-z0-9][A-Za-z0-9.-]*$`)
	headerLine = regexp.MustCompile("^[!#$%&'*+.^_`|~0-9A-Za-z-]+:[^\\x00-\\x1f\\x7f]*$")
)

func isIP(s string) bool {
	a, err := netip.ParseAddr(s)
	return err == nil && a.Zone() == ""
}

func isIPv4(s string) bool {
	a, err := netip.ParseAddr(s)
	return err == nil && a.Is4()
}

func isIPv6(s string) bool {
	a, err := netip.ParseAddr(s)
	return err == nil && a.Is6() && !a.Is4In6() && a.Zone() == ""
}

// validName: a DNS name (no wildcard, no trailing dot) or an IP address
func validName(s string) bool {
	if isIP(s) {
		return true
	}
	if s == "" || len(s) > 253 {
		return false
	}
	labels := strings.Split(s, ".")
	for _, l := range labels {
		if !dnsLabel.MatchString(l) {
			return false
		}
	}
	// a last label of digits only is no name, and no address either
	return strings.Trim(labels[len(labels)-1], "0123456789") != ""
}

func noControl(s string) bool {
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return false
		}
	}
	return true
}

// slug: a name as part of a folder's name
func slug(name string) string {
	return strings.ToLower(strings.NewReplacer(":", "_", "/", "_").Replace(name))
}

// cleanList: the non-empty, trimmed lines of a list, without repeats
func cleanList(in []string) []string {
	var out []string
	seen := map[string]bool{}
	for _, s := range in {
		for _, part := range strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ' ' || r == '\n' || r == '\t' }) {
			if !seen[part] {
				seen[part] = true
				out = append(out, part)
			}
		}
	}
	return out
}

// the program that starts a host's rescue system: it runs on this machine
var providerTools = map[string]struct{ cmd, hint string }{
	"hetzner": {"hcloud", "https://github.com/hetznercloud/cli"},
	"linode":  {"linode-cli", "pipx install linode-cli (https://github.com/linode/linode-cli)"},
}

var lookPath = exec.LookPath // (a test sets it)

// providerLacks: what a host needs on this machine and is not here ("": nothing)
func providerLacks(provider string) string {
	t, ok := providerTools[provider]
	if !ok {
		return ""
	}
	if _, err := lookPath(t.cmd); err != nil {
		return "This needs the " + t.cmd + " command, which is not on this machine: " + t.hint
	}
	return ""
}

// plan checks a form and makes the job it asks for.
func (st *Studio) plan(f *Form) (*Job, formErrors) {
	errs := formErrors{}
	switch f.Target {
	case "x86":
		if f.Action != "build" && f.Action != "publish" {
			errs["action"] = "Choose what to do."
		}
	case "arm":
		if f.Action != "build" && f.Action != "deploy" {
			errs["action"] = "Choose what to do."
		}
	case "rpi4":
		f.Action = "build"
	default:
		errs["target"] = "Choose a system."
		return nil, errs
	}
	// the site
	site := ""
	if f.Site == "" {
		errs["site"] = "Choose the folder of your site."
	} else if real, err := filepath.EvalSymlinks(absPath(f.Site)); err != nil || !isDir(real) {
		errs["site"] = "That folder is not there."
	} else {
		site = real
	}

	// names and addresses
	f.Name = strings.TrimSpace(f.Name)
	if !validName(f.Name) {
		errs["name"] = "A domain name (example.org) or an IP address."
	}
	sans := []string{}
	for _, s := range cleanList(f.SANs) {
		if !validName(s) {
			errs["sans"] = "Not a name: " + s
		} else if s != f.Name {
			sans = append(sans, s)
		}
	}
	ip := ""
	if f.Fixed {
		ip = strings.TrimSpace(f.IP)
		if !isIPv4(ip) {
			errs["ip"] = "An IPv4 address, such as 192.168.1.50."
		}
	}
	ip6 := strings.TrimSpace(f.IP6)
	if ip6 != "" && !isIPv6(ip6) {
		errs["ip6"] = "An IPv6 address, or nothing."
	}

	// how the site is served
	p80 := "redirect"
	if f.Port80 == "page" {
		p80 = "page"
	}
	hsts := strings.TrimSpace(f.HSTS)
	if hsts != "" && !digits.MatchString(hsts) {
		errs["hsts"] = "Seconds, or nothing."
	}
	cache := orDefault(strings.TrimSpace(f.Cache), "600")
	if f.NoCache {
		cache = ""
	} else if !digits.MatchString(cache) {
		errs["cache"] = "Seconds, or nothing (600)."
	}
	var headers []string
	for _, h := range f.Headers {
		for _, line := range strings.Split(h, "\n") {
			line = strings.TrimSpace(line)
			if line == "" {
				continue
			}
			if !headerLine.MatchString(line) || strings.Contains(line, ";;") {
				errs["headers"] = "One header a line, as Name: value: " + line
			}
			headers = append(headers, line)
		}
	}

	// the certificate, where it is made here
	cert := ""
	var notes []string
	needCert := f.Action == "build" || f.Action == "deploy"
	if needCert {
		switch f.CertMode {
		case "own":
			d, err := filepath.EvalSymlinks(absPath(f.CertDir))
			if f.CertDir == "" || err != nil || !isFile(filepath.Join(d, "server.key")) || !isFile(filepath.Join(d, "server.pem")) {
				errs["certDir"] = "A folder with server.key (ECDSA P-256) and server.pem (the chain)."
			} else if notes, err = k15.CheckCert(d, append([]string{f.Name}, sans...)); err != nil {
				errs["certDir"] = "This certificate cannot be used: " + err.Error() + "."
			} else {
				cert = d
			}
		default:
			key := slug(f.Name)
			if len(sans) > 0 {
				s := append([]string(nil), sans...)
				sort.Strings(s)
				h := sha256.Sum256([]byte(strings.Join(s, " ")))
				key += "+" + hex.EncodeToString(h[:4])
			}
			cert = filepath.Join(st.data, "certs", key)
		}
	}

	// where it goes
	host := strings.TrimSpace(f.Host)
	pub := &k15.Publish{Host: host, Days: 30}
	sshKey := ""
	switch {
	case f.Target == "x86" && f.Action == "publish":
		if !validName(host) {
			errs["host"] = "The server's IP address (or a name that points at it)."
		}
		if msg := providerLacks(f.Provider); msg != "" {
			errs["provider"] = msg
		}
		switch f.Provider {
		case "hetzner":
			if !token.MatchString(f.HcloudServer) {
				errs["hcloudServer"] = "The server's name in Hetzner Cloud."
			}
			if !token.MatchString(f.HcloudKey) {
				errs["hcloudKey"] = "The name of your SSH key in Hetzner Cloud (hcloud ssh-key list)."
			}
			// (names that cannot pass for options: no "-" first; and "--" before the server's)
			pub.Rescue = fmt.Sprintf("hcloud server enable-rescue --ssh-key=%s -- %s && hcloud server reset -- %s",
				f.HcloudKey, f.HcloudServer, f.HcloudServer)
		case "linode":
			for k, v := range map[string]string{"linodeId": f.LinodeID, "linodeHelper": f.LinodeHelper, "linodeK15": f.LinodeK15} {
				if !digits.MatchString(v) {
					errs[k] = "A number."
				}
			}
			pub.Disk = "/dev/sdb"
			pub.Rescue = fmt.Sprintf("linode-cli linodes reboot %s --config_id %s", f.LinodeID, f.LinodeHelper)
			pub.Boot = fmt.Sprintf("linode-cli linodes reboot %s --config_id %s", f.LinodeID, f.LinodeK15)
		case "ready":
		case "custom":
			for k, v := range map[string]string{"rescue": f.Rescue, "boot": f.Boot} {
				if !noControl(v) || len(v) > 2000 {
					errs[k] = "One line."
				}
			}
			pub.Rescue, pub.Boot = strings.TrimSpace(f.Rescue), strings.TrimSpace(f.Boot)
			if d := strings.TrimSpace(f.Disk); d != "" {
				if !diskDev.MatchString(d) {
					errs["disk"] = "A device, such as /dev/sdb."
				}
				pub.Disk = d
			}
		default:
			errs["provider"] = "Choose your host."
		}
		pub.First, pub.Staging = f.First, f.Staging
		if e := strings.TrimSpace(f.Email); e != "" {
			if !email.MatchString(e) {
				errs["email"] = "An e-mail address, or nothing."
			}
			pub.Email = e
		}
	case f.Target == "arm" && f.Action == "deploy":
		if !validName(host) {
			errs["host"] = "The server's address (or a name that points at it)."
		}
		if k := strings.TrimSpace(f.SSHKey); k != "" {
			p := absPath(k)
			if !isFile(p) {
				errs["sshKey"] = "That file is not there."
			} else {
				sshKey = p
			}
		}
	}

	// the Raspberry Pi's firmware
	fwDir := ""
	if f.Target == "rpi4" {
		switch f.Firmware {
		case "folder":
			fwDir = absPath(f.FirmwareDir)
			if f.FirmwareDir == "" || !isDir(fwDir) {
				errs["firmwareDir"] = "A folder with start4.elf, fixup4.dat and bcm2711-rpi-4-b.dtb."
			} else if missing := missingFirmware(fwDir); len(missing) > 0 {
				errs["firmwareDir"] = "It has no " + strings.Join(missing, ", ") + "."
			}
		default:
			fwDir = ""
		}
	}

	if len(errs) > 0 {
		return nil, errs
	}

	// what every image is made of
	b := k15.Build{Cert: cert, OwnCert: f.CertMode == "own", Site: site, Name: f.Name, SANs: sans, IP: ip, IP6: ip6,
		Pack: k15.PackOptions{P80: p80, HSTS: hsts, Cache: cache, Headers: k15.Headers(headers), Compress: !f.NoCompress}}
	s := slug(f.Name)
	where := "on the address it gets by DHCP"
	if ip != "" {
		where = "on " + ip
	}
	privateNote := func(out string) []Result {
		ca := filepath.Join(out, "ca.pem")
		if fi, err := os.Stat(ca); err == nil && fi.Size() > 0 {
			return []Result{{Kind: "file", Label: "Certificate authority to trust", path: ca, Name: "k15-" + s + "-ca.pem",
				Text: "The certificate is a private one: browsers and curl need this to trust it (curl --cacert k15-" + s + "-ca.pem https://" + urlHost(f.Name) + "/)."}}
		}
		return nil
	}
	// the steps of an ARM image (k15-arm's make PLAT=...: the system for it is built into this
	// program, and the site goes behind it), and of its disk (x86's: below)
	armSteps := func(b *k15.Build, plat string) []Step {
		return []Step{
			{Title: "Prepare " + b.Out, Func: func(j *Job) error { return b.Prepare() }},
			{Title: "The certificate and the site (gen, pack)", Func: func(j *Job) error {
				if err := b.ArmGen(j); err != nil {
					return err
				}
				return b.ArmPack(j)
			}},
			{Title: "The image: the " + plat + " system, and behind it the site, the chain and the key (mkimage)", Func: func(j *Job) error {
				if err := b.ArmImage(j, plat); err != nil {
					return err
				}
				return b.Seal()
			}},
		}
	}

	j := newJob()
	j.Notes = notes
	switch {
	case f.Target == "x86" && f.Action == "build":
		b := &b
		b.Out = filepath.Join(st.data, "builds", "x86-64-"+s)
		j.what = b
		j.Title = "Disk image for " + f.Name + " (x86-64)"
		j.Steps = []Step{
			{Title: "Prepare " + b.Out, Func: func(j *Job) error { return b.Prepare() }},
			{Title: "The certificate (gen)", Func: func(j *Job) error { return b.Gen(j, b.Out) }},
			{Title: "Pack the site (pack)", Func: func(j *Job) error { return b.PackSite(j, b.Out) }},
			{Title: "The image: the x86 system, and behind it the chain, the key and the site (mkimage, made)", Func: func(j *Job) error { return b.ImageX86(j) }},
			{Title: "Make the disk a BIOS or UEFI starts (mkdisk)", Func: func(j *Job) error { return b.DiskX86(j) }},
			{Title: "What was made", Func: func(j *Job) error { return b.FinishX86(j) }},
		}
		j.results = func() []Result {
			r := []Result{
				{Kind: "file", Label: "Disk image", path: filepath.Join(b.Out, "disk.img"), Name: "k15-" + s + "-x86-64.img", Secret: true,
					Text: "Write it over a whole disk: a BIOS or UEFI firmware (Secure Boot off) starts it. It serves https://" + urlHost(f.Name) + "/ " + where + "."},
				{Kind: "file", Label: "The system alone", path: filepath.Join(b.Out, "os.bin"), Name: "k15-" + s + "-x86-64.bin", Secret: true,
					Text: "For GRUB or another multiboot loader."},
			}
			return append(r, privateNote(b.Out)...)
		}
	case f.Target == "x86" && f.Action == "publish":
		pub.Build = b
		pub.Cert = ""
		j.what = pub
		j.Title = "Publish " + f.Name + " on " + host
		j.Warning = "Stopping now can leave the server in its rescue system, or with a disk that no longer identifies it: the next publish then needs \"first time\"."
		j.Steps = []Step{{Title: "Publish: certificate, image, disk, start (as k15 publish does)", Func: func(j *Job) error { return pub.Run(j) }}}
		j.results = func() []Result {
			return []Result{{Kind: "link", Label: "Your site", URL: "https://" + urlHost(f.Name) + "/",
				Text: "Nothing of it is kept here: the key and certificate live at the end of the server's disk. Run the same publish again to renew the certificate (it does nothing to it while it has more than 30 days left)."}}
		}
	case f.Target == "arm" && f.Action == "build":
		b := &b
		b.Out = filepath.Join(st.data, "builds", "arm64-"+s)
		j.what = b
		j.Title = "Disk image for " + f.Name + " (ARM64 server)"
		j.Steps = append(armSteps(b, "hz"),
			Step{Title: "Make the disk UEFI starts it from (efidisk)", Func: func(j *Job) error { return b.ArmDisk(j) }})
		j.results = func() []Result {
			r := []Result{
				{Kind: "file", Label: "Disk image", path: filepath.Join(b.Out, "disk.img"), Name: "k15-" + s + "-arm64.img", Secret: true,
					Text: "Write it over the server's disk: its UEFI firmware (Secure Boot off) starts it. It serves https://" + urlHost(f.Name) + "/ " + where + "."},
				{Kind: "file", Label: "The image alone", path: filepath.Join(b.Out, "kernel8.img"), Name: "k15-" + s + "-arm64-kernel.img", Secret: true,
					Text: "To start from Linux with kexec, or as an EFI application."},
			}
			return append(r, privateNote(b.Out)...)
		}
	case f.Target == "arm" && f.Action == "deploy":
		h := &k15.HZ{Build: b, Host: host, Key: sshKey}
		h.Out = filepath.Join(st.data, "builds", "arm64-"+s)
		j.what = h
		j.Title = "Start " + f.Name + " on " + host + " (ARM64)"
		j.Warning = "Stopping now can leave the server between Debian and k15: a reset of the server brings Debian back."
		j.Steps = append(armSteps(&h.Build, "hz"),
			Step{Title: "Copy it to the server and start it there with kexec (as hz.sh deploy does)", Func: func(j *Job) error { return h.Send(j) }},
			Step{Title: "Wait for it to answer with its certificate", Func: func(j *Job) error { return h.WaitServes(j) }})
		j.results = func() []Result {
			r := []Result{{Kind: "link", Label: "Your site", URL: "https://" + urlHost(f.Name) + "/",
				Text: "k15 runs in place of the server's Debian until the server is reset (hcloud server reset NAME brings Debian back)."}}
			return append(r, privateNote(h.Out)...)
		}
	case f.Target == "rpi4":
		b := &b
		b.Out = filepath.Join(st.data, "builds", "rpi4-"+s)
		j.what = b
		j.Title = "SD card for " + f.Name + " (Raspberry Pi 4)"
		var fw map[string][]byte
		j.Steps = []Step{
			{Title: "Get the Raspberry Pi firmware", Func: func(j *Job) error {
				var err error
				if fwDir == "" {
					fw, err = st.downloadFirmware(j.Context(), j.log)
				} else {
					fw, err = readFirmware(fwDir, j.log)
				}
				return err
			}},
		}
		j.Steps = append(j.Steps, armSteps(b, "rpi4")...)
		j.Steps = append(j.Steps, Step{Title: "Make the SD card image", Func: func(j *Job) error {
			out := b.Out
			kernel, err := os.ReadFile(filepath.Join(out, "kernel8.img"))
			if err != nil {
				return err
			}
			files := []sdFile{
				{"config.txt", []byte(piConfig)},
				{"start4.elf", fw["start4.elf"]},
				{"fixup4.dat", fw["fixup4.dat"]},
				{"bcm2711-rpi-4-b.dtb", fw["bcm2711-rpi-4-b.dtb"]},
				{"kernel8.img", kernel},
			}
			size, err := writeSDCard(filepath.Join(out, "sdcard.img"), files)
			if err == nil {
				j.log(fmt.Sprintf("%s: %d MiB, a FAT32 partition with config.txt, the firmware and kernel8.img", filepath.Join(out, "sdcard.img"), size>>20))
			}
			return err
		}})
		j.results = func() []Result {
			r := []Result{
				{Kind: "file", Label: "SD card image", path: filepath.Join(b.Out, "sdcard.img"), Name: "k15-" + s + "-rpi4.img", Secret: true,
					Text: "Write it with Raspberry Pi Imager: Choose OS, then Use custom, and this file. The Pi serves https://" + urlHost(f.Name) + "/ " + where + ". (k15 has not yet run on a real Pi 4.)"},
				{Kind: "file", Label: "The image alone", path: filepath.Join(b.Out, "kernel8.img"), Name: "k15-" + s + "-rpi4-kernel8.img", Secret: true,
					Text: "kernel8.img, for a card you make yourself."},
			}
			return append(r, privateNote(b.Out)...)
		}
	}
	return j, nil
}

const piConfig = "# k15 for the Raspberry Pi 4 (made by k15-studio)\narm_64bit=1\nkernel=kernel8.img\nenable_uart=1\n"

func orDefault(s, d string) string {
	if s == "" {
		return d
	}
	return s
}

// urlHost: a name as it stands in a URL ([...] around an IPv6 address)
func urlHost(name string) string {
	if isIPv6(name) {
		return "[" + name + "]"
	}
	return name
}
