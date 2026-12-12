package main

import (
	"context"
	"encoding/json"
	"os"
	"runtime"
	"strings"
	"testing"

	"github.com/FileSherlock/k15-studio/internal/k15"
)

// a publish to Hetzner or Linode: what its host's API is asked, and the token nowhere but there
func TestPlanHosts(t *testing.T) {
	st, site := testStudio(t)
	f := fakeHosts(t, "ssh-ed25519 AAAAme me")
	for _, h := range tokenHosts {
		st.setToken(h, testToken)
	}
	var log []string
	say := func(l string) { log = append(log, l) }
	kept := []byte(`{"provider":"hetzner","hcloudServer":"web1","hetznerToken":"` + testToken + `"}`)
	j, errs := st.plan(&Form{Target: "x86", Action: "publish", Site: site, Name: "example.org", Host: "203.0.113.7",
		Provider: "hetzner", HcloudServer: "web1", HcloudKey: "me", Kept: kept})
	if errs != nil {
		t.Fatal(errs)
	}
	p := j.what.(*k15.Publish)
	if err := p.Rescue.Func(context.Background(), say); err != nil {
		t.Fatal(err)
	}
	if err := p.Undo.Func(context.Background(), say); err != nil {
		t.Fatal(err)
	}
	want := strings.Join([]string{"GET /v1/servers ", "GET /v1/ssh_keys ",
		`POST /v1/servers/1/actions/enable_rescue {"ssh_keys":[7],"type":"linux64"}`, "POST /v1/servers/1/actions/reset ",
		"GET /v1/servers ", "POST /v1/servers/1/actions/reset "}, "\n")
	if f.said() != want {
		t.Errorf("Hetzner was asked:\n%s\nnot:\n%s", f.said(), want)
	}
	f.asked = nil
	lj, errs := st.plan(&Form{Target: "x86", Action: "publish", Site: site, Name: "example.org", Host: "198.51.100.4",
		Provider: "linode", LinodeID: "11", LinodeHelper: "21", LinodeK15: "22"})
	if errs != nil {
		t.Fatal(errs)
	}
	lp := lj.what.(*k15.Publish)
	lp.Rescue.Func(context.Background(), say)
	lp.Boot.Func(context.Background(), say)
	if want := "POST /v4/linode/instances/11/reboot {\"config_id\":21}\nPOST /v4/linode/instances/11/reboot {\"config_id\":22}"; f.said() != want {
		t.Errorf("Linode was asked:\n%s\nnot:\n%s", f.said(), want)
	}
	if len(log) != 5 || log[0] != "Hetzner: enabling the rescue system of web1, with the key me" || log[4] != "Linode: rebooting 11 into its configuration 22" {
		t.Errorf("the log: %q", log)
	}
	// what the job says, logs and keeps: no token
	for _, job := range []*Job{j, lj} {
		job.log("putting it into its rescue system: " + job.what.(*k15.Publish).Rescue.String())
		b, _ := json.Marshal(job.view(0))
		all := string(b) + strings.Join(log, "\n") + string(readForm(kept))
		if strings.Contains(all, testToken) {
			t.Errorf("the token is in what the job says: %s", all)
		}
	}
	if !strings.Contains(p.Rescue.String(), "web1") || strings.Contains(p.Rescue.String(), testToken) {
		t.Errorf("%q", p.Rescue.String())
	}

	// a Linode's configurations: two, not the same one
	_, errs = st.plan(&Form{Target: "x86", Action: "publish", Site: site, Name: "example.org", Host: "198.51.100.4",
		Provider: "linode", LinodeID: "11", LinodeHelper: "21", LinodeK15: "21"})
	if errs["linodeK15"] == "" {
		t.Errorf("the same configuration twice: %v", errs)
	}
}

func readFile(p string) []byte { b, _ := os.ReadFile(p); return b }

// the token given in the page: kept once its host takes it, never said back, forgotten
func TestTokenAPI(t *testing.T) {
	st, _ := testStudio(t)
	fakeHosts(t, "")
	body := func(r map[string]any) string { b, _ := json.Marshal(r); return string(b) }
	for host, bad := range map[string]string{"hetzner": "wrong-token-0123456789", "linode": "wrong-token-0123456789"} {
		code, r := call(t, st, "POST", "/api/token", map[string]string{"host": host, "token": bad})
		if code != 400 || !strings.Contains(body(r), "does not accept this API token") || strings.Contains(body(r), bad) {
			t.Errorf("%s, a wrong token: %d %v", host, code, r)
		}
		if st.tokenFor(host).Token != "" || strings.Contains(string(readFile(st.tokensPath())), bad) {
			t.Errorf("%s: a wrong token was kept", host)
		}
		if code, r := call(t, st, "POST", "/api/token", map[string]string{"host": host, "token": "not a token"}); code != 400 || !strings.Contains(body(r), "not an API token") {
			t.Errorf("%s, not a token: %d %v", host, code, r)
		}
		code, r = call(t, st, "POST", "/api/token", map[string]string{"host": host, "token": " " + testToken + " "})
		if code != 200 || strings.Contains(body(r), testToken) || r["token"].(map[string]any)["from"] != fromPage || r["token"].(map[string]any)["kept"] != true {
			t.Errorf("%s, a good token: %d %v", host, code, r)
		}
		if got := st.tokenFor(host).Token; got != testToken {
			t.Errorf("%s: kept %q", host, got)
		}
	}
	if fi, err := os.Stat(st.tokensPath()); err != nil || runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600 {
		t.Errorf("tokens.json: %v", err)
	}
	for _, path := range []string{"/api/state", "/api/hetzner", "/api/linode"} {
		if _, r := call(t, st, "GET", path, nil); strings.Contains(body(r), testToken) || !strings.Contains(body(r), fromPage) {
			t.Errorf("%s: %s", path, body(r))
		}
	}
	if code, _ := call(t, st, "POST", "/api/token", map[string]string{"host": "other", "token": testToken}); code != 400 {
		t.Errorf("another host: %d", code)
	}
	code, r := call(t, st, "POST", "/api/token", map[string]string{"host": "hetzner", "token": ""})
	if code != 200 || r["token"].(map[string]any)["from"] != "" || st.tokenFor("hetzner").Token != "" || st.tokenFor("linode").Token != testToken {
		t.Errorf("forgotten: %d %v", code, r)
	}
	// (one from the environment is used from there, and not kept)
	t.Setenv("HCLOUD_TOKEN", testToken)
	if _, r := call(t, st, "GET", "/api/hetzner", nil); len(r["servers"].([]any)) != 3 || r["token"].(map[string]any)["kept"] != false {
		t.Errorf("from the environment: %v", r)
	}
	if b, _ := os.ReadFile(st.tokensPath()); strings.Contains(string(b), "hetzner") {
		t.Errorf("tokens.json: %s", b)
	}
}

// the page's list of Linodes, with the configurations found by their labels
func TestListLinode(t *testing.T) {
	st, _ := testStudio(t)
	fakeHosts(t, "")
	if code, r := call(t, st, "GET", "/api/linode", nil); code != 200 || r["error"] != nil || len(r["servers"].([]any)) != 0 || r["token"].(map[string]any)["from"] != "" {
		t.Errorf("no token: %d %v", code, r)
	}
	st.setToken("linode", testToken)
	_, r := call(t, st, "GET", "/api/linode", nil)
	b, _ := json.Marshal(r["servers"])
	want := `[{"configs":[{"id":21,"label":"helper"},{"id":22,"label":"k15"}],"helper":21,"id":11,"ip":"198.51.100.4","ip6":"2001:db8::4","k15":22,"label":"k15-a"},` +
		`{"configs":[{"id":31,"label":"My Debian"}],"id":12,"ip":"198.51.100.5","ip6":"2001:db8::5","label":"other"}]`
	if string(b) != want {
		t.Errorf("\n got %s\nwant %s", b, want)
	}
}

// ARM, started on a server picked from the Hetzner project (or one whose address is typed)
func TestDeployPicked(t *testing.T) {
	st, site := testStudio(t)
	j, errs := st.plan(&Form{Target: "arm", Action: "deploy", Site: site, Name: "example.org", Host: "203.0.113.9", HcloudArm: "arm1", CertMode: "private"})
	if errs != nil {
		t.Fatal(errs)
	}
	if h := j.what.(*k15.HZ); h.Host != "203.0.113.9" {
		t.Errorf("hz: %+v", h)
	}
	if r := j.results(); !strings.Contains(r[0].Text, "a reset of arm1 brings Debian back: in the Hetzner console") || strings.Contains(r[0].Text, "hcloud") {
		t.Errorf("%q", r[0].Text)
	}
	j, _ = st.plan(&Form{Target: "arm", Action: "deploy", Site: site, Name: "example.org", Host: "2001:db8::9", CertMode: "private"})
	if r := j.results(); !strings.Contains(r[0].Text, "a reset of the server brings Debian back") {
		t.Errorf("%q", r[0].Text)
	}
	if _, errs := st.plan(&Form{Target: "arm", Action: "deploy", Site: site, Name: "example.org", HcloudArm: "arm1", CertMode: "private"}); errs["hcloudArm"] == "" || errs["host"] != "" {
		t.Errorf("no address with it: %v", errs)
	}
	if _, errs := st.plan(&Form{Target: "arm", Action: "deploy", Site: site, Name: "example.org", Host: "203.0.113.9", HcloudArm: "-x", CertMode: "private"}); errs["hcloudArm"] == "" {
		t.Errorf("a name that is none: %v", errs)
	}
}
