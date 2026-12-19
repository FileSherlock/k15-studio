package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"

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
	HcloudArm    string `json:"hcloudArm"` // arm deploy: the Hetzner server picked, if one is ("": an address typed)
	Rescue       string `json:"rescue"`
	Boot         string `json:"boot"`
	Disk         string `json:"disk"`
	First        bool   `json:"first"`
	Email        string `json:"email"`
	Staging      bool   `json:"staging"`

	SSHKey string `json:"sshKey"` // x86 publish, arm deploy

	// rpi4
	Card        string `json:"card"`     // the card to write ("": the image is saved as a file)
	CardKey     string `json:"cardKey"`  // which card it was, as the list said (see Card.Key)
	Firmware    string `json:"firmware"` // download, folder
	FirmwareDir string `json:"firmwareDir"`
	Mon         bool   `json:"mon"`   // monitoring: the system that says on port 80 what the Pi is doing (port 80 then redirects)
	Boost       bool   `json:"boost"` // 1.8 GHz: config.txt says arm_boost=1 too (as it comes: 1.5 GHz)

	Check bool            `json:"check"` // only say what is wrong, if anything: start nothing
	Kept  json.RawMessage `json:"form"`  // the form as the page keeps it: kept with a site that was published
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

// where each host's API tokens are made, for the page and its errors
var tokenWhere = map[string]string{
	"hetzner": "Make one in the Hetzner console: your project, Security, API tokens, with Read & Write.",
	"linode":  "Make one in Linode's Cloud Manager: your profile, API Tokens, with Read/Write for Linodes.",
}

// noToken: what is said where a host's API token is needed and there is none
func noToken(host string) string {
	name := map[string]string{"hetzner": "Hetzner", "linode": "Linode"}[host]
	return "k15-studio needs an API token of your " + name + " account to start the server's rescue system. " + tokenWhere[host]
}

// certName: a name Let's Encrypt gives a certificate for (as publish asks for it: not for an
// IP address, nor for a name without a dot)
func certName(s string) bool { return !isIP(s) && strings.Contains(s, ".") }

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
		if f.Action == "publish" {
			errs["name"] = "Your domain name, such as example.org."
		}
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
	mon := f.Mon && f.Target == "rpi4" // (the numbers take the end of the redirect: no page on port 80 then)
	p80 := "redirect"
	if f.Port80 == "page" && !mon {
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
	if k := strings.TrimSpace(f.SSHKey); k != "" && (f.Action == "publish" || f.Action == "deploy") {
		sshKey = absPath(k)
		if !isFile(sshKey) {
			errs["sshKey"] = "That file is not there."
		} else if strings.HasSuffix(sshKey, ".pub") {
			errs["sshKey"] = "That is the public half: choose the file beside it, without .pub."
		}
	}
	switch {
	case f.Target == "x86" && f.Action == "publish":
		if errs["name"] == "" && !certName(f.Name) {
			errs["name"] = "Let's Encrypt gives certificates for domain names, such as example.org."
		}
		for _, s := range sans {
			if errs["sans"] == "" && !certName(s) {
				errs["sans"] = "Let's Encrypt gives certificates for domain names, not for " + s + "."
			}
		}
		pub.Key = sshKey
		if !validName(host) {
			errs["host"] = "The server's IP address (or a name that points at it)."
			switch f.Provider { // (the page has it from the server that is picked)
			case "hetzner":
				delete(errs, "host")
				errs["hcloudServer"] = "Choose your server."
			case "linode":
				delete(errs, "host")
				errs["linodeId"] = "Choose your Linode."
			}
		}
		switch f.Provider {
		case "hetzner":
			if !token.MatchString(f.HcloudServer) {
				errs["hcloudServer"] = "Choose your server."
			}
			if !token.MatchString(f.HcloudKey) {
				errs["hcloudKey"] = "Choose the SSH key that this machine has."
			}
			// (the token is read now, and stays in these functions: nothing else has it)
			t := st.tokenFor("hetzner")
			if t.Token == "" {
				errs["hetznerToken"] = noToken("hetzner")
			}
			api, server, key := newHetznerAPI(t.Token), f.HcloudServer, f.HcloudKey
			pub.Rescue = k15.Command{Text: "Hetzner, by its API: the rescue system for " + server + " with the key " + key + ", then a reset",
				Func: func(ctx context.Context, log func(string)) error { return api.Rescue(ctx, server, key, log) }}
			// (the rescue system lasts one start: the next is from the disk)
			pub.Undo = k15.Command{Text: "Hetzner, by its API: a reset of " + server,
				Func: func(ctx context.Context, log func(string)) error { return api.ResetByName(ctx, server, log) }}
		case "linode":
			for k, v := range map[string]string{"linodeId": f.LinodeID, "linodeHelper": f.LinodeHelper, "linodeK15": f.LinodeK15} {
				if !digits.MatchString(v) {
					errs[k] = "A number."
				}
			}
			if errs["linodeK15"] == "" && f.LinodeHelper == f.LinodeK15 {
				errs["linodeK15"] = "Not the helper's configuration: the one that starts k15's disk."
			}
			t := st.tokenFor("linode")
			if t.Token == "" {
				errs["linodeToken"] = noToken("linode")
			}
			pub.Disk = "/dev/sdb"
			api := newLinodeAPI(t.Token)
			id, _ := strconv.ParseInt(f.LinodeID, 10, 64)
			reboot := func(config, what string) k15.Command {
				c, _ := strconv.ParseInt(config, 10, 64)
				return k15.Command{Text: fmt.Sprintf("Linode, by its API: a reboot of %d into its configuration %d (%s)", id, c, what),
					Func: func(ctx context.Context, log func(string)) error { return api.RebootInto(ctx, id, c, log) }}
			}
			pub.Rescue, pub.Boot = reboot(f.LinodeHelper, "helper"), reboot(f.LinodeK15, "k15")
		case "ready":
		case "custom":
			for k, v := range map[string]string{"rescue": f.Rescue, "boot": f.Boot} {
				if !noControl(v) || len(v) > 2000 {
					errs[k] = "One line."
				}
			}
			pub.Rescue.Shell, pub.Boot.Shell = strings.TrimSpace(f.Rescue), strings.TrimSpace(f.Boot)
		default:
			errs["provider"] = "Choose your host."
		}
		if d := strings.TrimSpace(f.Disk); d != "" && f.Provider != "linode" {
			if !diskDev.MatchString(d) {
				errs["disk"] = "A device, such as /dev/sdb."
			}
			pub.Disk = d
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
			if f.HcloudArm != "" {
				delete(errs, "host")
				errs["hcloudArm"] = "Choose your server."
			}
		}
		if f.HcloudArm != "" && !token.MatchString(f.HcloudArm) {
			errs["hcloudArm"] = "Choose your server."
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
	var card *Card
	if f.Target == "rpi4" && f.Card != "" {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		c, err := findCard(ctx, f.Card, f.CardKey)
		cancel()
		switch {
		case !cardID.MatchString(f.Card):
			errs["card"] = "Choose the card."
		case err != nil:
			errs["card"] = err.Error()
		case c.Locked:
			errs["card"] = "The card is locked: slide the little switch on its side up, away from LOCK, and put it in again."
		default:
			card = &c
		}
	}

	if len(errs) > 0 {
		return nil, errs
	}

	// what every image is made of
	b := k15.Build{Cert: cert, OwnCert: f.CertMode == "own", Site: site, Name: f.Name, SANs: sans, IP: ip, IP6: ip6,
		Pack: k15.PackOptions{P80: p80, HSTS: hsts, Cache: cache, Headers: k15.Headers(headers), Compress: !f.NoCompress, Mon: mon}}
	s := slug(f.Name)
	where := "on the address it gets by DHCP"
	if ip != "" {
		where = "on " + ip
	}
	privateNote := func(out string) []Result {
		ca := filepath.Join(out, "ca.pem")
		if fi, err := os.Stat(ca); err == nil && fi.Size() > 0 {
			return []Result{{Kind: "file", Label: "Certificate for your browsers", path: ca, Name: "k15-" + s + "-ca.pem",
				Text: "The site has a private certificate: each browser warns of it until you add this file to its certificate authorities.",
				How:  caHow("k15-"+s+"-ca.pem", urlHost(f.Name))}}
		}
		return nil
	}
	prepare := func(j *Job, b *k15.Build) error {
		j.log("in " + b.Out)
		return b.Prepare()
	}
	// the steps of an ARM image (k15-arm's make PLAT=...: the system for it is built into this
	// program, and the site goes behind it), and of its disk (x86's: below)
	armSteps := func(b *k15.Build, plat string) []Step {
		return []Step{
			{Title: "Get ready", Func: func(j *Job) error { return prepare(j, b) }},
			{Title: "Pack your site and its certificate", Func: func(j *Job) error {
				if err := b.ArmGen(j); err != nil {
					return err
				}
				return b.ArmPack(j)
			}},
			{Title: "Make the image", Func: func(j *Job) error {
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
			{Title: "Get ready", Func: func(j *Job) error { return prepare(j, b) }},
			{Title: "Get the certificate", Func: func(j *Job) error { return b.Gen(j, b.Out) }},
			{Title: "Pack your site", Func: func(j *Job) error { return b.PackSite(j, b.Out) }},
			{Title: "Make the image", Func: func(j *Job) error { return b.ImageX86(j) }},
			{Title: "Make a disk of it", Func: func(j *Job) error { return b.DiskX86(j) }},
			{Title: "Finish", Func: func(j *Job) error { return b.FinishX86(j) }},
		}
		j.results = func() []Result {
			img := "k15-" + s + "-x86-64.img"
			how := []How{{Text: "On a cloud server, “Publish to my server” does all of this. By hand: start the server's rescue system, and write the image over its disk from this machine (lsblk there shows the disk's name; everything on it is gone), then restart the server:",
				Code: "ssh root@SERVER 'dd of=/dev/sda bs=1M conv=fsync' < " + img}}
			if ip == "" { // (QEMU's own network hands out an address; a fixed one would not be reached)
				try := []How{{Text: "To try it on this machine, with QEMU (Ctrl-C ends it). The site is then on port 8443 here:",
					Code: "qemu-system-x86_64 -machine q35 -cpu max -m 2G -nodefaults -display none -drive file=" + img + ",format=raw,if=none,id=d0 -device virtio-scsi-pci -device scsi-hd,drive=d0 -netdev user,id=n0,hostfwd=tcp:127.0.0.1:8443-:443 -device virtio-net-pci,netdev=n0"}}
				if !isIP(f.Name) { // (asked by its name, which the certificate is for)
					ca := ""
					if len(privateNote(b.Out)) > 0 {
						ca = "--cacert k15-" + s + "-ca.pem "
					}
					try = append(try, How{Text: "Then, in another terminal:",
						Code: "curl " + ca + "--resolve " + f.Name + ":8443:127.0.0.1 https://" + f.Name + ":8443/"})
				}
				how = append(try, how...)
			}
			r := []Result{
				{Kind: "file", Label: "Disk image", path: filepath.Join(b.Out, "disk.img"), Name: img, Secret: true, How: how,
					Text: "Write it over a whole disk: a BIOS or UEFI firmware (Secure Boot off) starts it. It serves https://" + urlHost(f.Name) + "/ " + where + "."},
				{Kind: "file", Label: "The system alone", path: filepath.Join(b.Out, "os.bin"), Name: "k15-" + s + "-x86-64.bin", Secret: true, Extra: true,
					Text: "For GRUB or another multiboot loader."},
			}
			return append(r, privateNote(b.Out)...)
		}
	case f.Target == "x86" && f.Action == "publish":
		pub.Build = b
		pub.Cert, pub.OwnCert = "", false
		j.what = pub
		j.words = pageWords
		j.Title = "Publish " + f.Name + " on " + host
		j.Warning = "Stopping now can leave the server in its rescue system, or with a disk that no longer identifies it: the next publish then asks whether it is a new server."
		pub.Phase = func(n int) { j.at(n) }
		j.Steps = []Step{k15.PhasePack: {Title: "Look at the server, and pack your site", Func: func(j *Job) error {
			if err := pub.Run(j); err != nil {
				return err
			}
			if err := st.keepPublished(f.Name, &Published{Name: f.Name, Host: host, When: time.Now(), Until: pub.Until,
				Staging: pub.Staging, Form: readForm(f.Kept)}); err != nil {
				j.log("note: what was published could not be kept for the list of your sites: " + err.Error())
			}
			return nil
		}},
			k15.PhaseRescue: {Title: "Start the server's rescue system"},
			k15.PhaseCert:   {Title: "Get the certificate"},
			k15.PhaseWrite:  {Title: "Write the image to the server's disk"},
			k15.PhaseUp:     {Title: "Wait for your site to answer"},
		}
		j.results = func() []Result {
			return []Result{{Kind: "link", Label: "Your site", URL: "https://" + urlHost(f.Name) + "/", Remind: f.Name,
				Text: certText(pub) + "It does not renew itself: open k15-studio in the month before, and press Renew beside the site. (Its key and certificate are on the server alone: nothing of them is kept here.)"}}
		}
	case f.Target == "arm" && f.Action == "build":
		b := &b
		b.Out = filepath.Join(st.data, "builds", "arm64-"+s)
		j.what = b
		j.Title = "Disk image for " + f.Name + " (ARM64 server)"
		j.Steps = append(armSteps(b, "hz"),
			Step{Title: "Make a disk of it", Func: func(j *Job) error { return b.ArmDisk(j) }})
		j.results = func() []Result {
			r := []Result{
				{Kind: "file", Label: "Disk image", path: filepath.Join(b.Out, "disk.img"), Name: "k15-" + s + "-arm64.img", Secret: true,
					Text: "Write it over the server's disk: its UEFI firmware (Secure Boot off) starts it. It serves https://" + urlHost(f.Name) + "/ " + where + ".",
					How: []How{{Text: "Start the server's rescue system, and write the image over its disk from this machine (lsblk there shows the disk's name; everything on it is gone), then restart the server. k15-arm has started such a disk in QEMU, not yet on a real server:",
						Code: "ssh root@SERVER 'dd of=/dev/sda bs=1M conv=fsync' < k15-" + s + "-arm64.img"}}},
				{Kind: "file", Label: "The image alone", path: filepath.Join(b.Out, "kernel8.img"), Name: "k15-" + s + "-arm64-kernel.img", Secret: true, Extra: true,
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
			Step{Title: "Copy it to the server and start it", Func: func(j *Job) error { return h.Send(j) }},
			Step{Title: "Wait for your site to answer", Func: func(j *Job) error { return h.WaitServes(j) }})
		j.results = func() []Result {
			back := "a reset of the server brings Debian back: at Hetzner, in the console, the server's Power, Reset"
			if f.HcloudArm != "" {
				back = "a reset of " + f.HcloudArm + " brings Debian back: in the Hetzner console, its Power, Reset"
			}
			r := []Result{{Kind: "link", Label: "Your site", URL: "https://" + urlHost(f.Name) + "/",
				Text: "k15 runs in place of the server's Debian until the server is reset (" + back + ")."}}
			return append(r, privateNote(h.Out)...)
		}
	case f.Target == "rpi4":
		b := &b
		b.Out = filepath.Join(st.data, "builds", "rpi4-"+s)
		j.what = b
		j.card = card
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
		img := filepath.Join(b.Out, "sdcard.img")
		j.Steps = append(j.Steps, Step{Title: "Make the SD card image", Func: func(j *Job) error {
			kernel, err := os.ReadFile(filepath.Join(b.Out, "kernel8.img"))
			if err != nil {
				return err
			}
			files := []sdFile{
				{"config.txt", []byte(piConfig(f.Boost))},
				{"start4.elf", fw["start4.elf"]},
				{"fixup4.dat", fw["fixup4.dat"]},
				{"bcm2711-rpi-4-b.dtb", fw["bcm2711-rpi-4-b.dtb"]},
				{"kernel8.img", kernel},
			}
			size, err := writeSDCard(img, files)
			if err == nil {
				j.log(fmt.Sprintf("%s: %d MiB, a FAT32 partition with config.txt (the Pi's clock: %s), the firmware and kernel8.img",
					img, size>>20, map[bool]string{false: "1.5 GHz, force_turbo=1", true: "1.8 GHz, force_turbo=1 and arm_boost=1"}[f.Boost]))
			}
			return err
		}})
		if card != nil {
			j.Title = "Write the card for " + f.Name + " (Raspberry Pi 4)"
			j.Warning = "The card is then half written: it does not start the Pi until it is written again."
			j.Steps = append(j.Steps, Step{Title: "Write the card (your system may ask for your password)", Func: func(j *Job) error {
				j.log("onto " + cardWords(*card))
				if err := writeCard(j.Context(), *card, img, j.log); err != nil {
					return err
				}
				if err := st.keepPi(f.Name, &PiSite{Name: f.Name, Addr: ip, DHCP: ip == "", When: time.Now(), Build: b.Out,
					Form: readForm(f.Kept)}, nil); err != nil {
					j.log("note: the Pi could not be kept for the list of your sites: " + err.Error())
				}
				return nil
			}})
		}
		j.results = func() []Result {
			var r []Result
			image := Result{Kind: "file", Label: "SD card image", path: img, Name: "k15-" + s + "-rpi4.img", Secret: true,
				Text: "Write it with Raspberry Pi Imager: Choose OS, then Use custom, and this file. The Pi serves https://" + urlHost(f.Name) + "/ " + where + "." + piNote(ip6, mon)}
			if card != nil {
				// (by DHCP its address is known only once it has one: it is looked for on the network)
				r = append(r, Result{Kind: "pi", Label: "Now the Pi", URL: "https://" + urlHost(f.Name) + "/", Find: ip,
					Text: "Take the card out, and put it into the Pi (underneath, the slot at the end without ports). Connect the Pi to your router with a network cable, then plug in its power. It serves https://" + urlHost(f.Name) + "/ " + where + "." + piNote(ip6, mon)})
				image.Extra = true
				image.Label = "The card's image, as a file"
				image.Text = "The same, for another card: write it with Raspberry Pi Imager (Choose OS, Use custom), or make another card here."
			}
			r = append(r, image,
				Result{Kind: "file", Label: "The image alone", path: filepath.Join(b.Out, "kernel8.img"), Name: "k15-" + s + "-rpi4-kernel8.img", Secret: true, Extra: true,
					Text: "kernel8.img, for a card you make yourself."})
			return append(r, privateNote(b.Out)...)
		}
	}
	return j, nil
}

// caHow: how a private CA's certificate gets into the browsers of the system this runs on
// (Firefox keeps its own everywhere), and how to ask the site without one
func caHow(file, host string) []How {
	how := []How{{Text: "Firefox: Settings, Privacy & Security, Certificates, View Certificates, Authorities, Import. Tick “Trust this CA to identify websites”."}}
	switch runtime.GOOS {
	case "darwin":
		how = append(how, How{Text: "Safari and Chrome: open the file (it goes into Keychain Access). Open the certificate there, and under Trust choose Always Trust."})
	case "windows":
		how = append(how, How{Text: "Edge and Chrome: put it among the Trusted Root Certification Authorities:", Code: "certutil -user -addstore Root " + file})
	default:
		how = append(how, How{Text: "Chrome and Chromium: Settings, Privacy and security, Security, Manage certificates. Import it among the authorities (newer versions: Custom, Installed by you)."})
	}
	return append(how, How{Text: "Without a browser:", Code: "curl --cacert " + file + " https://" + host + "/"})
}

// piConfig: the card's config.txt. force_turbo=1: the Pi's clock stays at 1.5 GHz, the clock
// k15 is measured at (k15-arm's docs/status.md): without it the firmware lowers it a minute
// after the start, to about a third, and nothing in k15 asks for it back. boost: arm_boost=1
// too, 1.8 GHz, a tenth more and about 8 degrees warmer under load.
func piConfig(boost bool) string {
	s := "# k15 for the Raspberry Pi 4 (made by k15-studio)\narm_64bit=1\nkernel=kernel8.img\nenable_uart=1\nforce_turbo=1\n"
	if boost {
		s += "arm_boost=1\n"
	}
	return s
}

func orDefault(s, d string) string {
	if s == "" {
		return d
	}
	return s
}

// piNote: what a Pi 4 has not yet been seen to do (k15-arm's docs/status.md): its address
// from DHCP or built in, and the site over TLS 1.3, it has; IPv6 not yet. And, with
// monitoring, who can read its numbers.
func piNote(ip6 string, mon bool) string {
	s := ""
	if mon {
		s = " With monitoring: anyone who reaches its port 80 can read how busy and how warm it is."
	}
	if ip6 == "" {
		return s
	}
	return s + " (k15 has run on a Pi 4 over IPv4; IPv6 has not been tried there yet.)"
}

// urlHost: a name as it stands in a URL ([...] around an IPv6 address)
func urlHost(name string) string {
	if isIPv6(name) {
		return "[" + name + "]"
	}
	return name
}
