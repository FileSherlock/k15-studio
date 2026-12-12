package main

import (
	"encoding/json"
	"errors"
	"mime"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/FileSherlock/k15-studio/internal/k15"
)

// a studio, and a site
func testStudio(t *testing.T) (*Studio, string) {
	t.Helper()
	root := t.TempDir()
	touch := func(p string) {
		os.MkdirAll(filepath.Dir(p), 0o700)
		if err := os.WriteFile(p, []byte("x"), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	site := filepath.Join(root, "my site")
	touch(filepath.Join(site, "index.html"))
	data, err := dataDir(filepath.Join(root, "data"))
	if err != nil {
		t.Fatal(err)
	}
	// (no test reads this machine's hcloud or linode-cli settings, or asks the real hosts:
	// those that ask a host set up a fake one, startAPI)
	emptyHome(t)
	was := apiTransport
	apiTransport = noNetwork{}
	t.Cleanup(func() { apiTransport = was })
	return newStudio(data), site
}

type noNetwork struct{}

func (noNetwork) RoundTrip(r *http.Request) (*http.Response, error) {
	return nil, errors.New("a test asked " + r.URL.Host + ", which is not a fake")
}

func TestPlanRefuses(t *testing.T) {
	st, site := testStudio(t)
	good := func() Form {
		return Form{Target: "x86", Action: "build", Site: site, Name: "example.org", CertMode: "private"}
	}
	if _, errs := st.plan(ptr(good())); errs != nil {
		t.Fatalf("a good form: %v", errs)
	}
	for field, change := range map[string]func(*Form){
		"name":    func(f *Form) { f.Name = "exa mple.org" },
		"sans":    func(f *Form) { f.SANs = []string{"*.example.org"} },
		"ip":      func(f *Form) { f.Fixed, f.IP = true, "10.0.0.256" },
		"ip6":     func(f *Form) { f.IP6 = "fe80::1%eth0" },
		"hsts":    func(f *Form) { f.HSTS = "1y" },
		"headers": func(f *Form) { f.Headers = []string{"X-A: b;;X-C: d"} },
		"site":    func(f *Form) { f.Site = "/no/such/folder" },
		"certDir": func(f *Form) { f.CertMode, f.CertDir = "own", site },
		"cache":   func(f *Form) { f.Cache = "10m" },
		"action":  func(f *Form) { f.Action = "deploy" },
		"host":    func(f *Form) { f.Action, f.Host, f.Provider = "publish", "a;b", "ready" },
		"hcloudServer": func(f *Form) {
			f.Action, f.Host, f.Provider, f.HcloudServer, f.HcloudKey = "publish", "203.0.113.7", "hetzner", "x y", "k"
		},
		"disk":   func(f *Form) { f.Action, f.Host, f.Provider, f.Disk = "publish", "203.0.113.7", "custom", "sda; rm" },
		"rescue": func(f *Form) { f.Action, f.Host, f.Provider, f.Rescue = "publish", "203.0.113.7", "custom", "a\nb" },
		// (no certificate of Let's Encrypt's for these)
		"name ":  func(f *Form) { f.Action, f.Host, f.Provider, f.Name = "publish", "203.0.113.7", "ready", "203.0.113.7" },
		"name  ": func(f *Form) { f.Action, f.Host, f.Provider, f.Name = "publish", "203.0.113.7", "ready", "server" },
		"sans ": func(f *Form) {
			f.Action, f.Host, f.Provider, f.SANs = "publish", "203.0.113.7", "ready", []string{"2001:db8::1"}
		},
		"sshKey": func(f *Form) {
			f.Action, f.Host, f.Provider, f.SSHKey = "publish", "203.0.113.7", "ready", "/no/such/key"
		},
		"email": func(f *Form) { f.Action, f.Host, f.Provider, f.Email = "publish", "203.0.113.7", "ready", "a@b;c" },
		"host ": func(f *Form) { f.Target, f.Action, f.Host = "arm", "deploy", "-oProxyCommand=x" },
		// (what could pass for an option where it is given to a program)
		"hcloudKey": func(f *Form) {
			f.Action, f.Host, f.Provider, f.HcloudServer, f.HcloudKey = "publish", "203.0.113.7", "hetzner", "web1", "-x"
		},
		"hcloudServer ": func(f *Form) {
			f.Action, f.Host, f.Provider, f.HcloudServer, f.HcloudKey = "publish", "203.0.113.7", "hetzner", "--poll-interval=1", "k"
		},
		"email ": func(f *Form) {
			f.Action, f.Host, f.Provider, f.Email = "publish", "203.0.113.7", "ready", "-x@example.org"
		},
	} {
		f := good()
		change(&f)
		if _, errs := st.plan(&f); errs[strings.TrimSpace(field)] == "" {
			t.Errorf("%s: not refused (%v)", field, errs)
		}
	}
	// no checkout and no assembler for any of them: their systems are built in
	for _, f := range []Form{{Target: "arm", Action: "build", Site: site, Name: "example.org", CertMode: "private"},
		{Target: "rpi4", Site: site, Name: "example.org", CertMode: "private"}} {
		if _, errs := st.plan(&f); errs != nil {
			t.Errorf("%s: %v", f.Target, errs)
		}
	}
}

func ptr[T any](v T) *T { return &v }

func TestPlanJobs(t *testing.T) {
	st, site := testStudio(t)

	// x86, an image: every option as the k15 tool has it; the site's path as it is (a blank)
	j, errs := st.plan(&Form{Target: "x86", Action: "build", Site: site, Name: "example.org",
		SANs: []string{"www.example.org, example.org"}, Fixed: true, IP: "192.0.2.5", IP6: "2001:db8::5",
		Port80: "page", HSTS: "31536000", Headers: []string{"X-A: 'b' $c\n\nX-D: e"}, NoCompress: true, CertMode: "private"})
	if errs != nil {
		t.Fatal(errs)
	}
	b := j.what.(*k15.Build)
	want := k15.Build{Out: b.Out, Cert: b.Cert, Site: site, Name: "example.org", SANs: []string{"www.example.org"},
		IP: "192.0.2.5", IP6: "2001:db8::5",
		Pack: k15.PackOptions{P80: "page", HSTS: "31536000", Cache: "600", Headers: "X-A: 'b' $c;;X-D: e;;", Compress: false}}
	if !reflect.DeepEqual(*b, want) {
		t.Errorf("the build:\n got %+v\nwant %+v", *b, want)
	}
	if !strings.HasPrefix(b.Out, filepath.Join(st.data, "builds")) || !strings.HasPrefix(b.Cert, filepath.Join(st.data, "certs")) {
		t.Errorf("where it is made: %s %s", b.Out, b.Cert)
	}
	if len(j.Steps) != 6 {
		t.Errorf("%d steps", len(j.Steps))
	}

	// x86, publish to Hetzner: nothing kept here (what the API is asked: TestPlanHosts)
	st.setToken("hetzner", testToken)
	st.setToken("linode", testToken)
	j, errs = st.plan(&Form{Target: "x86", Action: "publish", Site: site, Name: "example.org", Host: "203.0.113.7",
		Provider: "hetzner", HcloudServer: "web1", HcloudKey: "me", First: true, Email: "a@example.org", Staging: true})
	if errs != nil {
		t.Fatal(errs)
	}
	p := j.what.(*k15.Publish)
	if p.Host != "203.0.113.7" || p.Name != "example.org" || p.Rescue.String() != "Hetzner, by its API: the rescue system for web1 with the key me, then a reset" ||
		!p.Boot.None() || p.Undo.String() != "Hetzner, by its API: a reset of web1" || !p.First || p.Email != "a@example.org" || !p.Staging || p.Out != "" || p.Cert != "" || p.Pack.Cache != "600" || !p.Pack.Compress {
		t.Errorf("publish: %+v", p)
	}
	j, _ = st.plan(&Form{Target: "x86", Action: "publish", Site: site, Name: "example.org", Host: "203.0.113.7",
		Provider: "linode", LinodeID: "1", LinodeHelper: "2", LinodeK15: "3"})
	if p := j.what.(*k15.Publish); p.Disk != "/dev/sdb" || p.Rescue.String() != "Linode, by its API: a reboot of 1 into its configuration 2 (helper)" || p.Boot.String() != "Linode, by its API: a reboot of 1 into its configuration 3 (k15)" || !p.Undo.None() {
		t.Errorf("publish to Linode: %+v", p)
	}

	// ARM, an image
	j, errs = st.plan(&Form{Target: "arm", Action: "build", Site: site, Name: "example.org", SANs: []string{"www.example.org"},
		HSTS: "60", Headers: []string{"X-A: b", "X-C: d"}, CertMode: "private"})
	if errs != nil {
		t.Fatal(errs)
	}
	if b := j.what.(*k15.Build); b.IP != "" || b.Pack.Headers != "X-A: b;;X-C: d;;" || b.Pack.P80 != "redirect" || !b.Pack.Compress ||
		!strings.Contains(b.Out, "arm64-") || len(j.Steps) != 4 {
		t.Errorf("ARM: %+v", b)
	}

	// ARM, started on a server (an IPv6 address will do: no scp)
	j, errs = st.plan(&Form{Target: "arm", Action: "deploy", Site: site, Name: "example.org", Host: "2001:db8::9", CertMode: "private"})
	if errs != nil {
		t.Fatal(errs)
	}
	if h := j.what.(*k15.HZ); h.Host != "2001:db8::9" || h.Name != "example.org" || h.Key != "" || len(j.Steps) != 5 {
		t.Errorf("hz: %+v", h)
	}

	// the Pi
	j, errs = st.plan(&Form{Target: "rpi4", Site: site, Name: "2001:db8::7", CertMode: "private", Firmware: "download"})
	if errs != nil {
		t.Fatal(errs)
	}
	if b := j.what.(*k15.Build); !strings.Contains(b.Out, "rpi4-2001_db8__7") || len(j.Steps) != 5 {
		t.Errorf("the Pi: %+v", b)
	}
}

func TestSession(t *testing.T) {
	st, _ := testStudio(t)
	st.host = "127.0.0.1:4444"
	st.linkToken = "abc123"
	h := st.handler()
	do := func(method, path, body string, hdr map[string]string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, "http://127.0.0.1:4444"+path, strings.NewReader(body))
		r.Host = "127.0.0.1:4444"
		if body != "" {
			r.Header.Set("Content-Type", "application/json")
		}
		for k, v := range hdr {
			if k == "Host" {
				r.Host = v
			} else {
				r.Header.Set(k, v)
			}
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}

	if w := do("GET", "/", "", nil); w.Code != 200 || !strings.Contains(w.Header().Get("Content-Security-Policy"), "default-src 'self'") {
		t.Errorf("the page: %d", w.Code)
	}
	// (what the machine says .js and .css are, Windows' registry, must not matter)
	for ext, good := range map[string]string{".js": mime.TypeByExtension(".js"), ".css": mime.TypeByExtension(".css"), ".html": mime.TypeByExtension(".html")} {
		mime.AddExtensionType(ext, "text/plain")
		defer mime.AddExtensionType(ext, good)
	}
	for path, want := range map[string]string{"/": "text/html; charset=utf-8", "/app.js": "text/javascript; charset=utf-8", "/style.css": "text/css; charset=utf-8"} {
		if w := do("GET", path, "", nil); w.Code != 200 || w.Header().Get("Content-Type") != want {
			t.Errorf("%s: %d, %q", path, w.Code, w.Header().Get("Content-Type"))
		}
	}
	if ents, _ := webFS.ReadDir("web"); len(ents) != len(webTypes) {
		t.Errorf("%d files of the page, %d types of them", len(ents), len(webTypes))
	}
	if w := do("GET", "/", "", map[string]string{"Host": "evil.example:4444"}); w.Code != http.StatusMisdirectedRequest {
		t.Errorf("another host name: %d", w.Code)
	}
	if w := do("GET", "/api/state", "", nil); w.Code != 401 {
		t.Errorf("no session: %d", w.Code)
	}
	if w := do("POST", "/api/session", `{"token":"wrong"}`, nil); w.Code != 403 {
		t.Errorf("a wrong token: %d", w.Code)
	}
	if w := do("POST", "/api/session", `{"token":"abc123"}`, map[string]string{"Origin": "http://evil.example"}); w.Code != 403 {
		t.Errorf("from another origin: %d", w.Code)
	}
	w := do("POST", "/api/session", `{"token":"abc123"}`, nil)
	var s struct{ Session string }
	json.Unmarshal(w.Body.Bytes(), &s)
	if w.Code != 200 || len(s.Session) != 64 {
		t.Fatalf("the token: %d %s", w.Code, w.Body)
	}
	if w := do("POST", "/api/session", `{"token":"abc123"}`, nil); w.Code != 403 {
		t.Errorf("the token a second time: %d", w.Code)
	}
	auth := map[string]string{"Authorization": "Bearer " + s.Session}
	if w := do("GET", "/api/state", "", auth); w.Code != 200 {
		t.Errorf("with the session: %d", w.Code)
	}
	if w := do("GET", "/api/state", "", map[string]string{"Authorization": "Bearer " + strings.Repeat("0", 64)}); w.Code != 401 {
		t.Errorf("another session: %d", w.Code)
	}
	r := httptest.NewRequest("POST", "http://127.0.0.1:4444/api/run", strings.NewReader("target=x86"))
	r.Host = "127.0.0.1:4444"
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.Header.Set("Authorization", "Bearer "+s.Session)
	w2 := httptest.NewRecorder()
	h.ServeHTTP(w2, r)
	if w2.Code != http.StatusUnsupportedMediaType {
		t.Errorf("a form post: %d", w2.Code)
	}
	// a check starts nothing
	if w := do("POST", "/api/run", `{"target":"x86","action":"build","site":"/","name":"example.org","check":true}`, auth); w.Code != 200 || st.current != nil {
		t.Errorf("a check: %d %s", w.Code, w.Body)
	}
	// only what was saved is shown in a file manager
	if w := do("POST", "/api/reveal", `{"path":"/etc/passwd"}`, auth); w.Code != 403 {
		t.Errorf("reveal: %d", w.Code)
	}

	// a job that has ended is not shown again once the page is done with it (Back); one
	// that runs is
	j := newJob()
	j.ID, j.state = "j1", "running"
	st.mu.Lock()
	st.jobs[j.ID], st.current = j, j
	st.mu.Unlock()
	if w := do("POST", "/api/job/close", `{"id":"j1"}`, auth); w.Code != http.StatusConflict || st.current != j {
		t.Errorf("a running job closed: %d", w.Code)
	}
	j.mu.Lock()
	j.state = "ok"
	j.mu.Unlock()
	if w := do("POST", "/api/job/close", `{"id":"j1"}`, auth); w.Code != 200 || st.current != nil {
		t.Errorf("an ended job not closed: %d", w.Code)
	}
	if w := do("GET", "/api/state", "", auth); !strings.Contains(w.Body.String(), `"job":""`) {
		t.Errorf("the state after Back: %s", w.Body)
	}
}

// Setup: the systems built in are there, and an image needs nothing else (no checkout, no
// assembler); a publish or a deploy needs ssh
func TestChecks(t *testing.T) {
	st, _ := testStudio(t)
	ok := map[string]bool{}
	for _, c := range st.checks() {
		ok[c.ID] = c.OK
		if c.ID == "x86sys" || c.ID == "armsys" {
			t.Logf("%s: %s", c.Label, c.Detail)
		}
	}
	if !ok["x86sys"] || !ok["armsys"] {
		t.Errorf("the systems built in: %v", ok)
	}
	for what, ids := range needs {
		for _, id := range ids {
			if _, there := ok[id]; !there || id != "ssh" && !strings.HasSuffix(id, "sys") {
				t.Errorf("%s needs %s", what, id)
			}
		}
	}
}
