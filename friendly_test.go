package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/FileSherlock/k15-studio/internal/k15"
)

// call: a request of the page's, with its session; what the answer's JSON says
func call(t *testing.T, st *Studio, method, path string, body any) (int, map[string]any) {
	t.Helper()
	st.host, st.session = "127.0.0.1:4444", "s"
	b, _ := json.Marshal(body)
	r := httptest.NewRequest(method, "http://127.0.0.1:4444"+path, bytes.NewReader(b))
	r.Host = st.host
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Authorization", "Bearer s")
	w := httptest.NewRecorder()
	st.handler().ServeHTTP(w, r)
	out := map[string]any{}
	json.Unmarshal(w.Body.Bytes(), &out)
	return w.Code, out
}

// Enter in the terminal: a new link each time, and the one before no longer works
func TestLinkOnEnter(t *testing.T) {
	st, _ := testStudio(t)
	st.host = "127.0.0.1:4444"
	st.newLink()
	first := st.linkToken
	var out bytes.Buffer
	st.linkOnEnter(strings.NewReader("\n"), &out)
	if st.linkToken == first || !strings.Contains(out.String(), "http://127.0.0.1:4444/#t="+st.linkToken) {
		t.Fatalf("after Enter: %s", out.String())
	}
	if code, _ := call(t, st, "POST", "/api/session", map[string]string{"token": first}); code != 403 {
		t.Errorf("the link before: %d", code)
	}
	if code, _ := call(t, st, "POST", "/api/session", map[string]string{"token": st.linkToken}); code != 200 {
		t.Errorf("the new link: %d", code)
	}
}

// what the form said is kept, but not the commands (tokens), and nothing that is no field
func TestFormKept(t *testing.T) {
	st, _ := testStudio(t)
	form := map[string]any{"site": "/a b", "rescue": "curl -H 'Token: s3cret'", "boot": "s3cret", "first": true, "staging": true, "name": 7,
		"target": `x"]`, "provider": "custom", "other": "s3cret", "actionFor": map[string]any{"x86": "build", "arm": `"]`, "z": "s3cret"}}
	want := `{"actionFor":{"x86":"build"},"provider":"custom","site":"/a b","staging":true}`
	if code, _ := call(t, st, "POST", "/api/form", form); code != 200 {
		t.Fatal(code)
	}
	if b, _ := os.ReadFile(st.formPath()); string(b) != want {
		t.Errorf("kept: %s", b)
	}
	// one that an older version kept: cleaned at the start
	b, _ := json.Marshal(form)
	os.WriteFile(st.formPath(), b, 0o600)
	st.loadSettings()
	if b, _ := os.ReadFile(st.formPath()); string(b) != want {
		t.Errorf("after the start: %s", b)
	}
	for _, bad := range []string{"", "null", "[1]", "{"} {
		if got := string(readForm([]byte(bad))); got != `{"actionFor":{}}` {
			t.Errorf("%q: %s", bad, got)
		}
	}
}

// a host whose API needs a token, and has none: said at the token's field; the others need
// none. Setup shows no host's command: nothing of theirs is needed
func TestProviderToken(t *testing.T) {
	st, site := testStudio(t)
	f := Form{Target: "x86", Action: "publish", Site: site, Name: "example.org", Host: "203.0.113.7",
		HcloudServer: "web1", HcloudKey: "me", LinodeID: "1", LinodeHelper: "2", LinodeK15: "3"}
	for provider, field := range map[string]string{"hetzner": "hetznerToken", "linode": "linodeToken", "ready": "", "custom": ""} {
		f.Provider = provider
		_, errs := st.plan(&f)
		if field == "" && errs != nil || field != "" && (len(errs) != 1 || !strings.Contains(errs[field], "needs an API token") || !strings.Contains(errs[field], tokenWhere[provider])) {
			t.Errorf("%s: %v", provider, errs)
		}
	}
	for _, c := range st.checks() {
		if c.ID != "ssh" && !strings.HasSuffix(c.ID, "sys") {
			t.Errorf("Setup: %+v", c)
		}
	}
	page, _ := webFS.ReadFile("web/app.js")
	html, _ := webFS.ReadFile("web/index.html")
	for _, cmd := range []string{"hcloud ", "linode-cli", "Not found on this machine"} {
		if strings.Contains(string(page)+string(html), cmd) {
			t.Errorf("the page still speaks of %q", cmd)
		}
	}
}

// a certificate of the user's is looked at before anything starts
func TestOwnCertChecked(t *testing.T) {
	st, site := testStudio(t)
	plan := func(dir, name string) (*Job, formErrors) {
		return st.plan(&Form{Target: "arm", Action: "build", Site: site, Name: name, CertMode: "own", CertDir: dir})
	}
	good := ownCert(t, "own.test")
	os.Chmod(filepath.Join(good, "server.key"), 0o600)
	if j, errs := plan(good, "own.test"); errs != nil || len(j.Notes) != 0 {
		t.Fatalf("a good one: %v", errs)
	}
	j, errs := plan(good, "other.test")
	if errs != nil || len(j.Notes) != 1 || !strings.Contains(j.Notes[0], "not for other.test") || !strings.Contains(j.Notes[0], "is for own.test") {
		t.Fatalf("for another name: %v", errs)
	}
	if v := j.view(0); len(v.Notes) != 1 {
		t.Errorf("the page is not told: %+v", v)
	}
	os.Chmod(filepath.Join(good, "server.key"), 0o644)
	if j, _ := plan(good, "own.test"); runtime.GOOS != "windows" && len(j.Notes) != 1 {
		t.Errorf("a key for all to read: %v", j.Notes)
	}

	ec, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	p384, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	rsaKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	for what, c := range map[string]struct {
		key  any
		want string
	}{"another's key": {ec, "does not match"}, "P-384": {p384, "P-256"}, "RSA": {rsaKey, "P-256"}} {
		dir := ownCert(t, "own.test")
		der, _ := x509.MarshalPKCS8PrivateKey(c.key)
		os.WriteFile(filepath.Join(dir, "server.key"), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600)
		if _, errs := plan(dir, "own.test"); !strings.Contains(errs["certDir"], c.want) {
			t.Errorf("%s: %v", what, errs)
		}
	}
	dir := ownCert(t, "own.test")
	os.WriteFile(filepath.Join(dir, "server.pem"), []byte("nothing"), 0o600)
	if _, errs := plan(dir, "own.test"); !strings.Contains(errs["certDir"], "no certificate") {
		t.Errorf("no certificate: %v", errs)
	}
}

func TestNoCacheHeader(t *testing.T) {
	st, site := testStudio(t)
	for _, c := range []struct {
		cache string
		none  bool
		want  string
	}{{"", false, "600"}, {"60", false, "60"}, {"", true, ""}, {"60", true, ""}, {"x", true, ""}} {
		j, errs := st.plan(&Form{Target: "x86", Action: "build", Site: site, Name: "example.org", Cache: c.cache, NoCache: c.none})
		if errs != nil {
			t.Fatal(errs)
		}
		if got := j.what.(*k15.Build).Pack.Cache; got != c.want {
			t.Errorf("%+v: %q", c, got)
		}
	}
}

// saving asks before it makes a folder, and before it leaves an older image beside the new
func TestSave(t *testing.T) {
	st, _ := testStudio(t)
	src := filepath.Join(t.TempDir(), "sdcard.img")
	os.WriteFile(src, []byte("new"), 0o600)
	j := newJob()
	j.ID, j.state, j.out = "1", "ok", []Result{{Kind: "file", Name: "a.img", path: src}}
	st.jobs["1"] = j
	dir := filepath.Join(t.TempDir(), "x", "y")
	save := func(more map[string]any) (int, map[string]any) {
		in := map[string]any{"job": "1", "result": 0, "dir": dir}
		for k, v := range more {
			in[k] = v
		}
		return call(t, st, "POST", "/api/save", in)
	}
	content := func(name string) string { b, _ := os.ReadFile(filepath.Join(dir, name)); return string(b) }

	if code, r := save(nil); code != 409 || r["ask"] != "create" || r["path"] != dir || isDir(dir) {
		t.Fatalf("no folder: %d %v", code, r)
	}
	if code, r := save(map[string]any{"create": true}); code != 200 || content("a.img") != "new" {
		t.Fatalf("the folder made: %d %v", code, r)
	}
	os.WriteFile(filepath.Join(dir, "a.img"), []byte("old"), 0o644)
	if code, r := save(nil); code != 409 || r["ask"] != "replace" || content("a.img") != "old" || content("a-1.img") != "" {
		t.Fatalf("a file there: %d %v", code, r)
	}
	if code, r := save(map[string]any{"exists": "keep"}); code != 200 || content("a.img") != "old" || content("a-1.img") != "new" {
		t.Fatalf("both kept: %d %v", code, r)
	}
	if code, r := save(map[string]any{"exists": "replace"}); code != 200 || content("a.img") != "new" {
		t.Fatalf("replaced: %d %v", code, r)
	}
	if fi, _ := os.Stat(filepath.Join(dir, "a.img")); runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600 {
		t.Errorf("the one replaced is %v", fi.Mode().Perm())
	}
	if ents, _ := os.ReadDir(dir); len(ents) != 2 {
		t.Errorf("left behind: %v", ents)
	}
	// a link of that name is not written through, nor taken away
	os.Remove(filepath.Join(dir, "a.img"))
	os.Symlink(src, filepath.Join(dir, "a.img"))
	if code, _ := save(map[string]any{"exists": "replace"}); runtime.GOOS != "windows" && code != 400 {
		t.Errorf("a link replaced: %d", code)
	}
	dir = src
	if code, _ := save(map[string]any{"create": true}); code != 400 {
		t.Errorf("a file as the folder: %d", code)
	}
}

func TestBrowseSays(t *testing.T) {
	st, site := testStudio(t)
	if code, r := call(t, st, "GET", "/api/browse?path="+strings.ReplaceAll(site, " ", "%20")+"/no/such", nil); code != 200 || r["path"] != site || !strings.Contains(r["note"].(string), "is not there") {
		t.Errorf("a folder that is not there: %d %v", code, r)
	}
	if runtime.GOOS == "windows" || os.Getuid() == 0 {
		return
	}
	shut := filepath.Join(t.TempDir(), "shut")
	os.Mkdir(shut, 0)
	if code, r := call(t, st, "GET", "/api/browse?path="+shut, nil); code != 403 || !strings.Contains(r["error"].(string), "permission") {
		t.Errorf("a folder that is shut: %d %v", code, r)
	}
}
