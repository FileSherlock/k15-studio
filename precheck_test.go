//go:build unix

package main

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/FileSherlock/k15-studio/internal/k15"
)

// publishing: a studio, a form to publish with, and a world in which that works: DNS, the
// site that answers now, a Hetzner project with web1 and the key me (and a Linode account:
// fakeHosts), tokens for both, and a home with that key
func publishing(t *testing.T) (st *Studio, f Form, dns map[string][]string, live *error, home string) {
	t.Helper()
	for _, p := range []string{"ssh", "ssh-keygen", "sh"} {
		if _, err := exec.LookPath(p); err != nil {
			t.Skip("no " + p)
		}
	}
	st, site := testStudio(t)
	home = t.TempDir()
	key := filepath.Join(home, "key")
	if out, err := exec.Command("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", key).CombinedOutput(); err != nil {
		t.Fatalf("ssh-keygen: %s", out)
	}
	pub, _ := os.ReadFile(key + ".pub")
	fakeHosts(t, string(pub))
	for _, h := range tokenHosts {
		st.setToken(h, testToken)
	}
	bin := filepath.Join(home, "bin")
	os.Mkdir(bin, 0o700)
	t.Setenv("PATH", bin+":"+os.Getenv("PATH"))
	t.Setenv("SSH_AUTH_SOCK", filepath.Join(home, "none"))

	dns = map[string][]string{"example.org": {"203.0.113.7"}}
	var gone error
	live = &gone
	wasIP, wasLive := lookupIP, liveCert
	lookupIP = func(_ context.Context, n string) (l []netip.Addr, err error) {
		for _, a := range dns[n] {
			l = append(l, netip.MustParseAddr(a))
		}
		if l == nil {
			err = &net.DNSError{Err: "no such host", Name: n, IsNotFound: true}
		}
		return l, err
	}
	liveCert = func(context.Context, string, string) (*x509.Certificate, error) { return nil, *live }
	t.Cleanup(func() { lookupIP, liveCert = wasIP, wasLive })
	f = Form{Target: "x86", Action: "publish", Site: site, Name: "example.org", Host: "203.0.113.7",
		Provider: "hetzner", HcloudServer: "web1", HcloudKey: "me", SSHKey: key}
	return st, f, dns, live, home
}

func check(t *testing.T, st *Studio, f Form) *findings {
	t.Helper()
	j, errs := st.plan(&f)
	if errs != nil {
		t.Fatal(errs)
	}
	return st.precheck(context.Background(), &f, j.what.(*k15.Publish))
}

func TestPrecheck(t *testing.T) {
	st, good, dns, live, home := publishing(t)
	r := check(t, st, good)
	if len(r.errs) != 0 || len(r.notes) != 0 || len(r.asks) != 1 || !r.asks[0].Optional {
		t.Fatalf("a publish that works: %v %v %+v", r.errs, r.notes, r.asks)
	}
	locked := filepath.Join(home, "locked")
	exec.Command("ssh-keygen", "-q", "-t", "ed25519", "-N", "a passphrase", "-f", locked).Run()

	for what, c := range map[string]struct {
		change      func(*Form)
		field, want string
	}{
		"a name not in DNS":         {func(f *Form) { f.Name = "new.example.org" }, "name", "no address in DNS"},
		"a further name not in DNS": {func(f *Form) { f.SANs = []string{"www.example.org"} }, "sans", "no address in DNS"},
		"another server":            {func(f *Form) { f.HcloudServer = "web2" }, "hcloudServer", "203.0.113.8"},
		"an ARM server":             {func(f *Form) { f.HcloudServer = "arm1" }, "hcloudServer", "ARM"},
		"no such server":            {func(f *Form) { f.HcloudServer = "nope" }, "hcloudServer", "no server called “nope”"},
		"no such key there":         {func(f *Form) { f.HcloudKey = "nope" }, "hcloudKey", "no SSH key called “nope”"},
		"a key that is not here":    {func(f *Form) { f.HcloudKey = "other" }, "sshKey", "does not have"},
		"a key with a passphrase":   {func(f *Form) { f.Provider, f.SSHKey = "ready", locked }, "sshKey", "ssh-add"},
		"a server with no address":  {func(f *Form) { f.Host = "nowhere.example.org" }, "host", "IP address"},
	} {
		f := good
		c.change(&f)
		if r := check(t, st, f); !strings.Contains(r.errs[c.field], c.want) {
			t.Errorf("%s: %v", what, r.errs)
		}
	}

	// DNS that leads elsewhere: asked about, or noted where it leads here too
	ids := func(r *findings) (l []string) {
		for _, a := range r.asks {
			if !a.Optional {
				l = append(l, a.ID)
			}
		}
		return l
	}
	dns["example.org"] = []string{"198.51.100.1"}
	if r := check(t, st, good); !slices.Equal(ids(r), []string{"dns"}) || !strings.Contains(r.asks[0].Text, "198.51.100.1") {
		t.Errorf("DNS elsewhere: %+v", r.asks)
	}
	dns["example.org"] = []string{"203.0.113.7", "2001:db8:7::1"}
	if r := check(t, st, good); len(ids(r)) != 0 || len(r.notes) != 1 || !strings.Contains(r.notes[0], "AAAA") {
		t.Errorf("an IPv6 address the form does not name: %v %v", ids(r), r.notes)
	}
	f := good
	f.IP6 = "2001:db8:7::1"
	if r := check(t, st, f); len(ids(r)) != 0 || len(r.notes) != 0 {
		t.Errorf("an IPv6 address the form names: %v %v", ids(r), r.notes)
	}

	// no site there: whether it is a new server is asked, and said otherwise where it was
	// published to before; with the site up there, nothing is asked
	*live = errors.New("nothing there")
	if r := check(t, st, good); !slices.Equal(ids(r), []string{"first"}) || !strings.Contains(r.asks[0].Label, "new server") {
		t.Errorf("a new server: %+v", r.asks)
	}
	st.keepPublished("example.org", &Published{Name: "example.org", Host: good.Host, When: time.Now()})
	if r := check(t, st, good); !slices.Equal(ids(r), []string{"first"}) || !strings.Contains(r.asks[0].Text, "You published") {
		t.Errorf("a server published to before: %+v", r.asks)
	}
	*live = nil
	if r := check(t, st, good); len(r.asks) != 0 {
		t.Errorf("a server published to before, with its site up: %+v", r.asks)
	}
}

// the page's check says what is wrong and asks; it starts nothing
func TestPrecheckAPI(t *testing.T) {
	st, f, _, live, _ := publishing(t)
	*live = errors.New("nothing there")
	f.Check = true
	code, r := call(t, st, "POST", "/api/run", f)
	if code != 200 || len(r["asks"].([]any)) != 1 || st.current != nil {
		t.Errorf("%d %v", code, r)
	}
	f.HcloudServer = "web2"
	if code, r := call(t, st, "POST", "/api/run", f); code != 400 || r["errors"].(map[string]any)["hcloudServer"] == nil || st.current != nil {
		t.Errorf("another server: %d %v", code, r)
	}
}

// what the form offers of a Hetzner project: the servers with their addresses, and which of
// its keys is here; where the token is from, and nothing without one
func TestListHetzner(t *testing.T) {
	st, f, _, _, _ := publishing(t)
	code, r := call(t, st, "GET", "/api/hetzner?key="+f.SSHKey, nil)
	b, _ := json.Marshal(r)
	want := `{"keys":[{"here":false,"name":"other"},{"here":true,"name":"me"}],` +
		`"servers":[{"arm":false,"ip":"203.0.113.7","ip6":"2001:db8:7::1","name":"web1"},{"arm":true,"ip":"203.0.113.9","ip6":"","name":"arm1"},{"arm":false,"ip":"203.0.113.8","ip6":"","name":"web2"}],` +
		`"token":{"from":"` + fromPage + `","kept":true}}`
	if code != 200 || string(b) != want {
		t.Errorf("%d\n got %s\nwant %s", code, b, want)
	}
	st.setToken("hetzner", "another-token-0123456789")
	if _, r := call(t, st, "GET", "/api/hetzner", nil); !strings.Contains(r["error"].(string), "does not accept this API token") {
		t.Errorf("a wrong token: %v", r)
	}
	st.forgetToken("hetzner")
	if _, r := call(t, st, "GET", "/api/hetzner", nil); r["error"] != nil || len(r["servers"].([]any)) != 0 || r["token"].(map[string]any)["from"] != "" {
		t.Errorf("no token: %v", r)
	}
	// (no address is typed for these: what is missing is the server)
	f.Host, f.HcloudServer = "", ""
	if _, errs := st.plan(&f); errs["host"] != "" || errs["hcloudServer"] == "" {
		t.Errorf("no server picked: %v", errs)
	}
}

// a publish to Linode: the Linode at that address, with the two configurations
func TestPrecheckLinode(t *testing.T) {
	st, good, dns, _, _ := publishing(t)
	dns["example.org"] = []string{"198.51.100.4"}
	good.Provider, good.Host, good.LinodeID, good.LinodeHelper, good.LinodeK15 = "linode", "198.51.100.4", "11", "21", "22"
	if r := check(t, st, good); len(r.errs) != 0 || len(r.notes) != 0 {
		t.Fatalf("a publish that works: %v %v", r.errs, r.notes)
	}
	for what, c := range map[string]struct {
		change      func(*Form)
		field, want string
	}{
		"another Linode":        {func(f *Form) { f.LinodeID = "12" }, "linodeId", "198.51.100.5 at Linode, not 198.51.100.4"},
		"no such Linode":        {func(f *Form) { f.LinodeID = "13" }, "linodeId", "no Linode with the ID 13"},
		"no such configuration": {func(f *Form) { f.LinodeK15 = "31" }, "linodeK15", "no configuration 31"},
		"a wrong token":         {func(f *Form) { st.setToken("linode", "another-token-0123456789") }, "linodeToken", "does not accept this API token"},
	} {
		f := good
		c.change(&f)
		if r := check(t, st, f); !strings.Contains(r.errs[c.field], c.want) {
			t.Errorf("%s: %v", what, r.errs)
		}
		st.setToken("linode", testToken)
	}
	f := good
	f.Host = ""
	if _, errs := st.plan(&f); errs["host"] != "" || errs["linodeId"] == "" {
		t.Errorf("no Linode picked: %v", errs)
	}
}

// a publish says how far it is, and stays there when it fails, in the page's words
func TestPublishSteps(t *testing.T) {
	st, f, _, _, _ := publishing(t)
	f.Host, f.Provider, f.Rescue, f.First = "127.0.0.1", "custom", "exit 3", true
	j, errs := st.plan(&f)
	if errs != nil {
		t.Fatal(errs)
	}
	if ssh := filepath.Join(strings.SplitN(os.Getenv("PATH"), ":", 2)[0], "ssh"); os.WriteFile(ssh, []byte("#!/bin/sh\nexit 255\n"), 0o700) != nil {
		t.Fatal("no ssh of the test's")
	}
	j.state, j.started = "running", time.Now()
	j.run()
	if v := j.view(0); v.State != "failed" || v.Step != k15.PhaseRescue || len(v.Steps) != k15.PhaseUp+1 || v.Error != "that did not work: exit 3" {
		t.Errorf("%s at step %d of %d: %s\n%s", v.State, v.Step, len(v.Steps), v.Error, strings.Join(v.Lines, "\n"))
	}
	if st.publishedSite(f.Name) != nil {
		t.Error("a publish that failed is in the list")
	}
}

// Quit: not while something runs, unless asked to stop it
func TestQuit(t *testing.T) {
	st, _ := testStudio(t)
	j := newJob()
	j.ID, j.state, j.Title, j.Warning = "1", "running", "Publish x", "Stopping now is bad."
	st.current = j
	if code, r := call(t, st, "POST", "/api/quit", map[string]any{}); code != 409 || r["error"] != "Publish x is still running. Stopping now is bad." || len(st.quit) != 0 {
		t.Errorf("while a job runs: %d %v", code, r)
	}
	for range 2 {
		if code, _ := call(t, st, "POST", "/api/quit", map[string]any{"stop": true}); code != 200 || len(st.quit) != 1 {
			t.Errorf("asked to stop it: %d", code)
		}
	}
}

// the list of sites: one entry for a name, the one that ends first at the top, the form
// without what is not kept, and gone when asked
func TestPublishedList(t *testing.T) {
	st, _ := testStudio(t)
	now := time.Now()
	for _, p := range []Published{
		{Name: "a.test", Host: "192.0.2.1", Until: now.AddDate(0, 3, 0)},
		{Name: "b.test", Host: "192.0.2.2", Until: now.AddDate(0, 1, 0)},
		{Name: "a.test", Host: "192.0.2.3", Until: now.AddDate(0, 2, 0)},
	} {
		p.Form = readForm([]byte(`{"name":"` + p.Name + `","rescue":"s3cret","first":true}`))
		if err := st.keepPublished(p.Name, &p); err != nil {
			t.Fatal(err)
		}
	}
	b, _ := os.ReadFile(st.publishedPath())
	if fi, _ := os.Stat(st.publishedPath()); fi.Mode().Perm() != 0o600 || strings.Contains(string(b), "s3cret") || strings.Contains(string(b), "first") {
		t.Errorf("%v: %s", fi.Mode().Perm(), b)
	}
	_, r := call(t, st, "GET", "/api/state", nil)
	l := r["published"].([]any)
	if len(l) != 2 || l[0].(map[string]any)["name"] != "b.test" || l[1].(map[string]any)["host"] != "192.0.2.3" {
		t.Errorf("%v", l)
	}
	call(t, st, "POST", "/api/published/forget", map[string]string{"name": "b.test"})
	if l := st.loadPublished(); len(l) != 1 || l[0].Name != "a.test" {
		t.Errorf("after one was removed: %v", l)
	}
}

// a publish that fails says so in the page's words, not in the k15 tool's options
func TestPageWords(t *testing.T) {
	b, err := os.ReadFile("internal/k15/publish.go")
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, l := range strings.Split(string(b), "\n") {
		if !strings.Contains(l, "m.die(") && !strings.Contains(l, "m.say(") && !strings.Contains(l, "how = ") {
			continue
		}
		n++
		if s := pageWords(l); strings.Contains(s, "--") {
			t.Errorf("an option is left: %s", strings.TrimSpace(s))
		}
	}
	if n < 20 {
		t.Errorf("%d messages looked at", n)
	}
}
