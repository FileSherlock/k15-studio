package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/FileSherlock/k15-studio/internal/k15"
)

// What is looked at before a publish is started, while the server still does what it did:
// once it is in its rescue system, every mistake costs its site a few minutes.

// An Ask is something the user has to say yes to (a tick) before a publish is started
type Ask struct {
	ID       string `json:"id"` // first: the form's field of that name; dns
	Text     string `json:"text"`
	Label    string `json:"label"`
	Optional bool   `json:"optional,omitempty"` // (it can be left unticked)
}

type findings struct {
	mu    sync.Mutex
	errs  formErrors
	notes []string
	asks  []Ask
}

func (r *findings) err(field, msg string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.errs[field] == "" {
		r.errs[field] = msg
	}
}

func (r *findings) note(msg string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.notes = append(r.notes, msg)
}

func (r *findings) ask(a Ask) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.asks = append(r.asks, a)
}

// (tests set these)
var (
	lookupIP = func(ctx context.Context, name string) ([]netip.Addr, error) {
		return net.DefaultResolver.LookupNetIP(ctx, "ip", name)
	}
	liveCert = k15.LiveCert
)

// precheck: whether a publish that plan has no objection to can work
func (st *Studio) precheck(ctx context.Context, f *Form, p *k15.Publish) *findings {
	ctx, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	r := &findings{errs: formErrors{}}
	addrs, err := addresses(ctx, p.Host)
	if err != nil {
		r.err("host", "No address is found for "+p.Host+": give the server's IP address.")
		return r
	}
	var wg sync.WaitGroup
	for _, check := range []func(){
		func() { checkDNS(ctx, r, p, addrs) },
		func() { st.checkLive(ctx, r, p) },
		func() { st.checkAccess(ctx, r, f, p, addrs) },
	} {
		wg.Go(check)
	}
	wg.Wait()
	if p.Staging {
		r.note("It gets a test certificate, which browsers warn of.")
	}
	slices.SortFunc(r.asks, func(a, b Ask) int { return strings.Compare(a.ID, b.ID) })
	return r
}

// addresses: of an IP address, itself; of a name, what DNS says
func addresses(ctx context.Context, name string) ([]netip.Addr, error) {
	if a, err := netip.ParseAddr(name); err == nil {
		return []netip.Addr{a.Unmap()}, nil
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	l, err := lookupIP(ctx, name)
	for i := range l {
		l[i] = l[i].Unmap()
	}
	if err == nil && len(l) == 0 {
		err = &net.DNSError{Err: "no address", Name: name, IsNotFound: true}
	}
	return l, err
}

func join(l []netip.Addr) string {
	var s []string
	for _, a := range l {
		s = append(s, a.String())
	}
	return strings.Join(s, ", ")
}

// checkDNS: Let's Encrypt asks for the site at the address DNS has for each name: that has
// to be the server's
func checkDNS(ctx context.Context, r *findings, p *k15.Publish, server []netip.Addr) {
	own := slices.Clone(server)
	for _, s := range []string{p.IP, p.IP6} {
		if a, err := netip.ParseAddr(s); err == nil {
			own = append(own, a)
		}
	}
	var wrong []string
	for i, n := range append([]string{p.Name}, p.SANs...) {
		field := "name"
		if i > 0 {
			field = "sans"
		}
		l, err := addresses(ctx, n)
		var de *net.DNSError
		if errors.As(err, &de) && de.IsNotFound {
			r.err(field, n+" has no address in DNS yet. Where you manage the domain, add an A record for it with the server's address ("+join(server)+"), wait a few minutes, and try again.")
			continue
		}
		if err != nil {
			r.note("Whether " + n + " points at the server could not be looked up (" + err.Error() + ").")
			continue
		}
		var other []netip.Addr
		for _, a := range l {
			if !slices.Contains(own, a) {
				other = append(other, a)
			}
		}
		switch {
		case len(other) == len(l):
			wrong = append(wrong, n+" points at "+join(l))
		case len(other) > 0 && p.IP6 == "" && !slices.ContainsFunc(other, netip.Addr.Is4):
			r.note(n + " has an IPv6 address in DNS too (" + join(other) + "), but the form names none for the server: who comes over IPv6 will not reach it. Give the server's IPv6 address, or remove the AAAA record.")
		case len(other) > 0:
			r.note(n + " points at another address too (" + join(other) + "): Let's Encrypt, and visitors, may be sent there.")
		}
	}
	if len(wrong) > 0 {
		r.ask(Ask{ID: "dns", Label: "Publish all the same",
			Text: strings.Join(wrong, "; ") + ", not at this server (" + join(server) + "). Let's Encrypt will most likely give no certificate then, and the server is without its site for some minutes for nothing. Correct the domain's DNS record first."})
	}
}

// checkLive: a server proves that it is the one published to before with the key of the
// certificate its site shows. Where none is shown, the user has to say that it is a new one
func (st *Studio) checkLive(ctx context.Context, r *findings, p *k15.Publish) {
	_, err := liveCert(ctx, p.Host, p.Name)
	if err != nil && ctx.Err() == nil { // (a moment's silence is no reason to ask)
		select {
		case <-time.After(time.Second):
		case <-ctx.Done():
		}
		_, err = liveCert(ctx, p.Host, p.Name)
	}
	s := st.publishedSite(p.Name)
	if s != nil && s.Host != p.Host {
		s = nil
	}
	if err == nil {
		if s != nil { // (published there before, and up: there is nothing to ask)
			return
		}
		r.ask(Ask{ID: "first", Optional: true, Label: "k15 has not run on this server before",
			Text: "A site with a valid certificate answers there. Tick this only if it is another web server's, which k15 is to replace: the server is then not asked to prove that it is the one you published to before."})
		return
	}
	a := Ask{ID: "first", Label: "This is a new server: set it up",
		Text: "No site with a valid certificate for " + p.Name + " answers at " + p.Host + ". That is as it should be if k15 has never run there. If your site should be running there, cancel, and look at the server first: nothing would show that it is yours."}
	if s != nil {
		a.Label = "I know that this is my server: publish"
		a.Text = "You published " + p.Name + " here on " + day(s.When) + ", but no site with a valid certificate answers there now, so the server cannot prove that it is the same one. Is it down, or does the address belong to somebody else now?"
		if s.Staging {
			a.Text = "The last publish gave " + p.Name + " a test certificate, and with that the server cannot prove that it is the same one."
		}
	}
	r.ask(a)
}

// checkAccess: the host's API takes the token and shows this server, and its rescue system
// gets a key that ssh here has
func (st *Studio) checkAccess(ctx context.Context, r *findings, f *Form, p *k15.Publish, server []netip.Addr) {
	hetznerKey := ""
	switch f.Provider {
	case "hetzner":
		api := newHetznerAPI(st.tokenFor("hetzner").Token)
		var wg sync.WaitGroup
		wg.Go(func() { checkHetznerServer(ctx, r, api, f.HcloudServer, server) })
		wg.Go(func() {
			k, err := api.Key(ctx, f.HcloudKey)
			if err != nil {
				r.err(apiField(err, "hetznerToken", "hcloudKey"), err.Error())
				return
			}
			hetznerKey = keyBlob(k.PublicKey)
		})
		wg.Wait()
	case "linode":
		checkLinode(ctx, r, newLinodeAPI(st.tokenFor("linode").Token), f, server)
	}
	keys, known, locked := sshKeys(ctx, p.Host, p.Key)
	switch {
	case !known:
	case p.Key != "" && locked:
		r.err("sshKey", "ssh cannot use this key as it is. If it has a passphrase, run this first: ssh-add "+p.Key)
	case hetznerKey != "" && !slices.Contains(keys, hetznerKey):
		r.err("sshKey", "The server would get the key “"+f.HcloudKey+"” from Hetzner, which ssh here does not have. Choose that key's file. (If it has a passphrase, run ssh-add with it first.)")
	case len(keys) == 0:
		r.note("No SSH key was found on this machine. Choose its file in the form, or, if it has a passphrase, run ssh-add first: without one the server's rescue system cannot be reached.")
	}
}

// apiField: the form's field an API's error is said at: a token that is refused is the
// token's
func apiField(err error, tokenField, field string) string {
	if s := apiStatus(err); s == http.StatusUnauthorized || s == http.StatusForbidden {
		return tokenField
	}
	return field
}

func checkHetznerServer(ctx context.Context, r *findings, api *hetznerAPI, name string, server []netip.Addr) {
	s, err := api.Server(ctx, name)
	if err != nil {
		r.err(apiField(err, "hetznerToken", "hcloudServer"), err.Error())
		return
	}
	if s.ServerType.Architecture == "arm" {
		r.err("hcloudServer", name+" is an ARM server: choose “ARM64 server” at the top.")
		return
	}
	if slices.ContainsFunc(server, s.Has) {
		return
	}
	has := orDefault(s.PublicNet.IPv4.IP, s.PublicNet.IPv6.IP)
	if has != "" { // (it is the one that would be reset)
		r.err("hcloudServer", name+" has the address "+has+" at Hetzner, not "+join(server)+": is it another server?")
	}
}

// checkLinode: the Linode is the one at that address, and has the two configurations named
// (the one that starts the helper's Linux, which is rebooted into first)
func checkLinode(ctx context.Context, r *findings, api *linodeAPI, f *Form, server []netip.Addr) {
	id, _ := strconv.ParseInt(f.LinodeID, 10, 64)
	var in *linodeInstance
	var configs []linodeConfig
	var ierr, cerr error
	var wg sync.WaitGroup
	wg.Go(func() { in, ierr = api.Instance(ctx, id) })
	wg.Go(func() { configs, cerr = api.Configs(ctx, id) })
	wg.Wait()
	for _, err := range []error{ierr, cerr} {
		if err != nil {
			r.err(apiField(err, "linodeToken", "linodeId"), err.Error())
			return
		}
	}
	if !slices.ContainsFunc(server, in.Has) {
		r.err("linodeId", in.Label+" has the address "+orDefault(strings.Join(in.IPv4, ", "), in.IP6())+" at Linode, not "+join(server)+": is it another Linode?")
		return
	}
	for field, want := range map[string]string{"linodeHelper": f.LinodeHelper, "linodeK15": f.LinodeK15} {
		if !slices.ContainsFunc(configs, func(c linodeConfig) bool { return strconv.FormatInt(c.ID, 10) == want }) {
			r.err(field, in.Label+" has no configuration "+want+". The one-time setup gives it two, helper and k15: see k15's docs/server.md, under Linode.")
		}
	}
}

func tool(ctx context.Context, env []string, name string, args ...string) ([]byte, string, error) {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Env = append(os.Environ(), env...)
	var out, said bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &said
	cmd.WaitDelay = time.Second
	err := cmd.Run()
	return out.Bytes(), said.String(), err
}

// keyBlob: of a public key's line (type, key, comment), the key
func keyBlob(line string) string {
	if f := strings.Fields(line); len(f) > 1 {
		return f[1]
	}
	return ""
}

// sshKeys: the keys ssh can use for this host without asking for anything (as publish runs
// it): the agent's, and those in files without a passphrase. known: ssh said which those are.
// locked: the file given is not among them
func sshKeys(ctx context.Context, host, file string) (keys []string, known, locked bool) {
	args := []string{"-G"}
	if file != "" {
		args = append(args, "-i", file)
	}
	conf, _, err := tool(ctx, nil, "ssh", append(args, "root@"+host)...)
	if err != nil {
		return nil, false, false
	}
	var files, env []string
	for _, l := range strings.Split(string(conf), "\n") {
		k, v, _ := strings.Cut(strings.TrimSpace(l), " ")
		v = strings.Trim(v, `"`)
		switch k {
		case "identityfile":
			files = append(files, absPath(v))
		case "identityagent":
			if v != "SSH_AUTH_SOCK" && v != "none" && !strings.HasPrefix(v, "$") {
				env = []string{"SSH_AUTH_SOCK=" + absPath(v)}
			}
		case "pkcs11provider":
			if v != "none" {
				return nil, false, false // (a card's: not looked at)
			}
		}
	}
	agent, _, _ := tool(ctx, env, "ssh-add", "-L")
	for _, l := range strings.Split(string(agent), "\n") {
		if b := keyBlob(l); b != "" && !strings.HasPrefix(l, "The agent") {
			keys = append(keys, b)
		}
	}
	if file != "" && !slices.Contains(files, file) {
		files = append(files, file)
	}
	for _, p := range files {
		if !isFile(p) {
			continue
		}
		// (-P "": with a passphrase it fails, and does not ask)
		if pub, _, err := tool(ctx, nil, "ssh-keygen", "-y", "-P", "", "-f", p); err == nil {
			keys = append(keys, keyBlob(string(pub)))
		} else if p == file {
			pub, _ := os.ReadFile(p + ".pub")
			b := keyBlob(string(pub))
			locked = b == "" || !slices.Contains(keys, b)
		}
	}
	return keys, true, locked
}

// ---- what was published, for the page to say when a certificate ends ------------------

// Published: a site's last publish that worked
type Published struct {
	Name    string          `json:"name"`
	Host    string          `json:"host"`
	When    time.Time       `json:"when"`
	Until   time.Time       `json:"until"` // when its certificate ends
	Staging bool            `json:"staging,omitempty"`
	Form    json.RawMessage `json:"form"` // what the form said, to publish it again (see readForm)
}

func day(t time.Time) string { return t.Local().Format("2 January 2006") }

func (st *Studio) publishedPath() string { return filepath.Join(st.data, "published.json") }

func (st *Studio) loadPublished() []Published {
	var l []Published
	if b, err := os.ReadFile(st.publishedPath()); err == nil {
		json.Unmarshal(b, &l)
	}
	return l
}

func (st *Studio) publishedSite(name string) *Published {
	for _, p := range st.loadPublished() {
		if strings.EqualFold(p.Name, name) {
			return &p
		}
	}
	return nil
}

// keepPublished puts p in the place of what was said of that site before (nil: nothing)
func (st *Studio) keepPublished(name string, p *Published) error {
	st.mu.Lock()
	defer st.mu.Unlock()
	l := slices.DeleteFunc(st.loadPublished(), func(o Published) bool { return strings.EqualFold(o.Name, name) })
	if p != nil {
		l = append(l, *p)
	}
	slices.SortFunc(l, func(a, b Published) int { return a.Until.Compare(b.Until) })
	b, err := json.MarshalIndent(l, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(st.publishedPath(), append(b, '\n'), 0o600)
}

// pageWords: what the k15 tool calls its options, as the page calls them
var pageWords = strings.NewReplacer(
	" (and the disk is then k15's alone; --grub puts k15 beside that Linux)", " (everything on that disk is then written over)",
	"Say how it gets there: --rescue 'COMMAND'", "Choose its host in the form, or start its rescue system yourself",
	"with --disk", "in the form (More settings, The server's disk)",
	"(--first, if you know that it is the machine all the same)", "(If you know that it is yours all the same: remove the site from the list of your sites, if it is there, publish again, and tick “k15 has not run on this server before”)",
	"the next time: --first", "the next time, say that it is a new server",
	"--first, if this is its first image", "say that it is a new server, if this is its first image",
	"--staging", "a test certificate",
).Replace

func certText(p *k15.Publish) string {
	if p.Until.IsZero() {
		return ""
	}
	return fmt.Sprintf("Its certificate is good until %s. ", day(p.Until))
}
