package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"
)

const testToken = "tok-0123456789abcdefghijklmnopqrstuvwxyz"

// fakeAPI: a TLS server in the place of Hetzner's and Linode's APIs; what it was asked, in order
type fakeAPI struct {
	mu    sync.Mutex
	asked []string
	t     *testing.T
}

func (f *fakeAPI) saw(s string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.asked = append(f.asked, s)
}

func (f *fakeAPI) said() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return strings.Join(f.asked, "\n")
}

func startAPI(t *testing.T, h func(f *fakeAPI, w http.ResponseWriter, r *http.Request, body string)) *fakeAPI {
	f := &fakeAPI{t: t}
	ts := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+testToken {
			w.WriteHeader(401)
			io.WriteString(w, `{"error":{"code":"unauthorized","message":"unable to authenticate"},"errors":[{"reason":"Invalid Token"}]}`)
			return
		}
		b, _ := io.ReadAll(r.Body)
		h(f, w, r, string(b))
	}))
	ts.Config.ErrorLog = log.New(io.Discard, "", 0) // (a request given up on is no news)
	ts.StartTLS()
	t.Cleanup(ts.Close)
	wh, wl, wt, we := hetznerBase, linodeBase, apiTransport, actionEvery
	hetznerBase, linodeBase, apiTransport, actionEvery = ts.URL+"/v1", ts.URL+"/v4", ts.Client().Transport, time.Millisecond
	t.Cleanup(func() { hetznerBase, linodeBase, apiTransport, actionEvery = wh, wl, wt, we })
	return f
}

func hidesToken(t *testing.T, err error) {
	t.Helper()
	if err != nil && strings.Contains(err.Error(), testToken) {
		t.Errorf("the token is in an error: %q", err)
	}
}

func TestHetznerList(t *testing.T) {
	startAPI(t, func(f *fakeAPI, w http.ResponseWriter, r *http.Request, _ string) {
		q := r.URL.Query()
		f.saw(r.URL.Path + "?" + r.URL.RawQuery)
		switch {
		case r.URL.Path == "/v1/servers" && q.Get("page") == "1":
			io.WriteString(w, `{"servers":[{"id":1,"name":"web1","public_net":{"ipv4":{"ip":"203.0.113.7"},"ipv6":{"ip":"2001:db8:1::/64"}},"private_net":[{"ip":"10.0.0.2"}],"server_type":{"architecture":"x86"}}],
				"meta":{"pagination":{"page":1,"per_page":50,"next_page":2,"last_page":2}}}`)
		case r.URL.Path == "/v1/servers" && q.Get("page") == "2":
			io.WriteString(w, `{"servers":[{"id":2,"name":"arm1","public_net":{"ipv4":null,"ipv6":{"ip":"2001:db8:2::/64"}},"private_net":[],"server_type":{"architecture":"arm"}}],
				"meta":{"pagination":{"page":2,"per_page":50,"next_page":null,"last_page":2}}}`)
		case r.URL.Path == "/v1/ssh_keys":
			io.WriteString(w, `{"ssh_keys":[{"id":7,"name":"me","public_key":"ssh-ed25519 AAAAkey me@here"}],"meta":{"pagination":{"page":1,"next_page":null}}}`)
		default:
			w.WriteHeader(404)
		}
	})
	a := newHetznerAPI(testToken)
	l, err := a.Servers(context.Background())
	if err != nil || len(l) != 2 || l[0].Name != "web1" || l[0].ID != 1 || l[0].IP6() != "2001:db8:1::1" || l[1].PublicNet.IPv4.IP != "" || l[1].ServerType.Architecture != "arm" {
		t.Fatalf("servers: %+v %v", l, err)
	}
	if !l[0].Has(netip.MustParseAddr("10.0.0.2")) || !l[0].Has(netip.MustParseAddr("2001:db8:1::99")) || l[0].Has(netip.MustParseAddr("203.0.113.8")) {
		t.Error("Has")
	}
	k, err := a.Key(context.Background(), "me")
	if err != nil || k.ID != 7 || keyBlob(k.PublicKey) != "AAAAkey" {
		t.Errorf("key: %+v %v", k, err)
	}
	p := a.project(context.Background(), "")
	if p.Error != "" || len(p.Servers) != 2 || !p.Servers[1].ARM || p.Servers[0].IP6 != "2001:db8:1::1" || len(p.Keys) != 1 {
		t.Errorf("project: %+v", p)
	}
}

func TestHetznerErrors(t *testing.T) {
	startAPI(t, func(f *fakeAPI, w http.ResponseWriter, r *http.Request, _ string) {
		switch r.URL.Query().Get("name") {
		case "readonly":
			w.WriteHeader(403)
			io.WriteString(w, `{"error":{"code":"forbidden","message":"insufficient permissions"}}`)
		case "maint":
			w.WriteHeader(403)
			io.WriteString(w, `{"error":{"code":"maintenance","message":"cannot perform operation due to maintenance"}}`)
		case "echo": // (a host that quotes the header back)
			w.WriteHeader(422)
			io.WriteString(w, `{"error":{"code":"invalid_input","message":"bad header Bearer `+testToken+`"}}`)
		case "busy":
			w.WriteHeader(429)
			io.WriteString(w, `{"error":{"code":"rate_limit_exceeded","message":"limit"}}`)
		case "broken":
			w.WriteHeader(502)
			io.WriteString(w, `<html>bad gateway</html>`)
		case "away":
			http.Redirect(w, r, "https://example.org/", http.StatusFound)
		default:
			io.WriteString(w, `{"servers":[],"meta":{"pagination":{"next_page":null}}}`)
		}
	})
	for name, want := range map[string]string{
		"readonly": "this token may only read, and it needs Read & Write",
		"maint":    "Hetzner says: cannot perform operation due to maintenance",
		"echo":     "Hetzner says: bad header Bearer …",
		"busy":     "too often",
		"broken":   "502 Bad Gateway",
		"away":     "302 Found",
		"nobody":   "Hetzner has no server called “nobody”",
	} {
		_, err := newHetznerAPI(testToken).Server(context.Background(), name)
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v, not %q", name, err, want)
		}
		hidesToken(t, err)
	}
	_, err := newHetznerAPI(testToken + "x").Servers(context.Background())
	if err == nil || !strings.HasPrefix(err.Error(), "Hetzner does not accept this API token") || apiStatus(err) != 401 {
		t.Errorf("a wrong token: %v", err)
	}
	if err := newHetznerAPI("").do(context.Background(), "GET", "/servers", nil, nil, nil); err == nil || apiStatus(err) != 401 {
		t.Errorf("no token: %v", err)
	}
	// (only https: a token is not sent in the clear)
	hetznerBase = strings.Replace(hetznerBase, "https:", "http:", 1)
	if err := newHetznerAPI(testToken).do(context.Background(), "GET", "/servers", nil, nil, nil); err == nil || !strings.Contains(err.Error(), "not one for https") {
		t.Errorf("http: %v", err)
	}
}

// a server whose actions are running the first time they are looked at, then end as end says
func rescueAPI(t *testing.T, end func(id string) string) *fakeAPI {
	return startAPI(t, func(f *fakeAPI, w http.ResponseWriter, r *http.Request, body string) {
		f.saw(r.Method + " " + r.URL.Path + " " + body)
		switch {
		case r.URL.Path == "/v1/servers":
			io.WriteString(w, `{"servers":[{"id":42,"name":"web1","public_net":{"ipv4":{"ip":"203.0.113.7"}},"server_type":{"architecture":"x86"}}],"meta":{"pagination":{"next_page":null}}}`)
		case r.URL.Path == "/v1/ssh_keys":
			io.WriteString(w, `{"ssh_keys":[{"id":7,"name":"me","public_key":"ssh-ed25519 AAAA"}],"meta":{"pagination":{"next_page":null}}}`)
		case r.URL.Path == "/v1/servers/42/actions/enable_rescue":
			w.WriteHeader(201)
			io.WriteString(w, `{"root_password":null,"action":{"id":100,"command":"enable_rescue","status":"running","error":null}}`)
		case r.URL.Path == "/v1/servers/42/actions/reset":
			w.WriteHeader(201)
			io.WriteString(w, `{"action":{"id":101,"command":"reset_server","status":"running","error":null}}`)
		case strings.HasPrefix(r.URL.Path, "/v1/actions/"):
			id := strings.TrimPrefix(r.URL.Path, "/v1/actions/")
			cmd := map[string]string{"100": "enable_rescue", "101": "reset_server"}[id]
			switch end(id) {
			case "running":
				fmt.Fprintf(w, `{"action":{"id":%s,"command":%q,"status":"running","error":null}}`, id, cmd)
			case "error":
				fmt.Fprintf(w, `{"action":{"id":%s,"command":%q,"status":"error","error":{"code":"action_failed","message":"server is locked"}}}`, id, cmd)
			default:
				fmt.Fprintf(w, `{"action":{"id":%s,"command":%q,"status":"success","error":null}}`, id, cmd)
			}
		default:
			w.WriteHeader(404)
			io.WriteString(w, `{"error":{"code":"not_found","message":"not found"}}`)
		}
	})
}

func TestHetznerRescue(t *testing.T) {
	looked := map[string]int{}
	var mu sync.Mutex
	f := rescueAPI(t, func(id string) string {
		mu.Lock()
		defer mu.Unlock()
		if looked[id]++; looked[id] < 2 {
			return "running"
		}
		return "success"
	})
	var log []string
	err := newHetznerAPI(testToken).Rescue(context.Background(), "web1", "me", func(l string) { log = append(log, l) })
	if err != nil {
		t.Fatal(err)
	}
	want := strings.Join([]string{
		"GET /v1/servers ", "GET /v1/ssh_keys ",
		`POST /v1/servers/42/actions/enable_rescue {"ssh_keys":[7],"type":"linux64"}`,
		"GET /v1/actions/100 ", "GET /v1/actions/100 ",
		"POST /v1/servers/42/actions/reset ",
		"GET /v1/actions/101 ", "GET /v1/actions/101 ",
	}, "\n")
	if f.said() != want {
		t.Errorf("asked:\n%s\nnot:\n%s", f.said(), want)
	}
	if strings.Join(log, "|") != "Hetzner: enabling the rescue system of web1, with the key me|Hetzner: resetting web1" {
		t.Errorf("log: %q", log)
	}
	f.asked = nil
	if err := newHetznerAPI(testToken).ResetByName(context.Background(), "web1", func(string) {}); err != nil || !strings.Contains(f.said(), "POST /v1/servers/42/actions/reset") || strings.Contains(f.said(), "enable_rescue") {
		t.Errorf("reset: %v\n%s", err, f.said())
	}
	// (no such key: nothing is started)
	f.asked = nil
	if err := newHetznerAPI(testToken).Rescue(context.Background(), "web1", "other", func(string) {}); err == nil || !strings.Contains(err.Error(), "no SSH key called “other”") || strings.Contains(f.said(), "POST") {
		t.Errorf("no key: %v\n%s", err, f.said())
	}
}

func TestHetznerActionFails(t *testing.T) {
	f := rescueAPI(t, func(id string) string { return "error" })
	err := newHetznerAPI(testToken).Rescue(context.Background(), "web1", "me", func(string) {})
	if err == nil || err.Error() != "Hetzner could not do it (enable_rescue: server is locked)." {
		t.Errorf("%v", err)
	}
	if strings.Contains(f.said(), "reset") {
		t.Error("reset after a rescue system that was not enabled")
	}
}

func TestHetznerWaitStopped(t *testing.T) {
	rescueAPI(t, func(id string) string { return "running" })
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(50*time.Millisecond, cancel)
	start := time.Now()
	err := newHetznerAPI(testToken).Rescue(ctx, "web1", "me", func(string) {})
	if !errors.Is(err, context.Canceled) || time.Since(start) > 5*time.Second {
		t.Errorf("cancelled: %v after %v", err, time.Since(start))
	}
	ctx, cancel = context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if err := newHetznerAPI(testToken).Rescue(ctx, "web1", "me", func(string) {}); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("deadline: %v", err)
	}
}

func TestLinode(t *testing.T) {
	f := startAPI(t, func(f *fakeAPI, w http.ResponseWriter, r *http.Request, body string) {
		q := r.URL.Query()
		f.saw(r.Method + " " + r.URL.Path + "?page=" + q.Get("page") + " " + body)
		switch {
		case r.URL.Path == "/v4/linode/instances" && q.Get("page") == "1":
			io.WriteString(w, `{"data":[{"id":11,"label":"k15-a","ipv4":["192.168.130.5","198.51.100.4"],"ipv6":"2001:db8::4/128"}],"page":1,"pages":2,"results":2}`)
		case r.URL.Path == "/v4/linode/instances" && q.Get("page") == "2":
			io.WriteString(w, `{"data":[{"id":12,"label":"other","ipv4":["198.51.100.5"],"ipv6":"2001:db8::5/128"}],"page":2,"pages":2,"results":2}`)
		case r.URL.Path == "/v4/linode/instances/11/configs":
			io.WriteString(w, `{"data":[{"id":21,"label":"helper"},{"id":22,"label":"k15"}],"page":1,"pages":1}`)
		case r.URL.Path == "/v4/linode/instances/12/configs":
			io.WriteString(w, `{"data":[{"id":31,"label":"My Debian"}],"page":1,"pages":1}`)
		case r.URL.Path == "/v4/linode/instances/11/reboot":
			io.WriteString(w, `{}`)
		case r.URL.Path == "/v4/linode/instances/12/reboot":
			w.WriteHeader(403)
			io.WriteString(w, `{"errors":[{"reason":"Unauthorized"}]}`)
		case r.URL.Path == "/v4/linode/instances/13/reboot":
			w.WriteHeader(400)
			io.WriteString(w, `{"errors":[{"reason":"Linode busy."},{"field":"config_id","reason":"Config not found"}]}`)
		default:
			w.WriteHeader(404)
			io.WriteString(w, `{"errors":[{"reason":"Not found"}]}`)
		}
	})
	a := newLinodeAPI(testToken)
	l, err := a.Instances(context.Background())
	if err != nil || len(l) != 2 || l[0].ID != 11 || l[1].Label != "other" || l[0].IP6() != "2001:db8::4" {
		t.Fatalf("instances: %+v %v", l, err)
	}
	p := a.project(context.Background())
	if p.Error != "" || len(p.Servers) != 2 || p.Servers[0].IP != "198.51.100.4" || p.Servers[0].Helper != 21 || p.Servers[0].K15 != 22 || p.Servers[1].Helper != 0 || len(p.Servers[1].Configs) != 1 {
		t.Errorf("project: %+v", p)
	}
	f.asked = nil
	var log []string
	if err := a.RebootInto(context.Background(), 11, 21, func(l string) { log = append(log, l) }); err != nil || f.said() != `POST /v4/linode/instances/11/reboot?page= {"config_id":21}` || len(log) != 1 {
		t.Errorf("reboot: %v %s %q", err, f.said(), log)
	}
	for id, want := range map[int64]string{
		12: "it needs Read/Write for Linodes",
		13: "Linode says: Linode busy.; config_id: Config not found",
		14: "Linode says: Not found",
	} {
		err := a.Reboot(context.Background(), id, 1)
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%d: %v, not %q", id, err, want)
		}
		hidesToken(t, err)
	}
	_, err = newLinodeAPI("wrong-token-0123456789").Instances(context.Background())
	if err == nil || !strings.HasPrefix(err.Error(), "Linode does not accept this API token") {
		t.Errorf("a wrong token: %v", err)
	}
	if p := newLinodeAPI("wrong-token-0123456789").project(context.Background()); !strings.HasPrefix(p.Error, "Linode does not accept") || p.Servers == nil {
		t.Errorf("project, a wrong token: %+v", p)
	}
}

// (what the page is sent of a project is JSON: no token in it either)
func TestProjectsHaveNoToken(t *testing.T) {
	startAPI(t, func(f *fakeAPI, w http.ResponseWriter, r *http.Request, _ string) {
		w.WriteHeader(500)
		io.WriteString(w, `{"error":{"code":"server_error","message":"`+testToken+`"},"errors":[{"reason":"`+testToken+`"}]}`)
	})
	b, _ := json.Marshal([]any{newHetznerAPI(testToken).project(context.Background(), ""), newLinodeAPI(testToken).project(context.Background())})
	if strings.Contains(string(b), testToken) || !strings.Contains(string(b), "says: …") {
		t.Errorf("%s", b)
	}
}

// fakeHosts: a Hetzner project with the servers web1, arm1 and web2 and the keys other and me
// (me: the public key given), and a Linode account with 11 (k15-a, set up for k15) and 12
// (other, not). Actions succeed at once
func fakeHosts(t *testing.T, me string) *fakeAPI {
	servers := []string{
		`{"id":1,"name":"web1","public_net":{"ipv4":{"ip":"203.0.113.7"},"ipv6":{"ip":"2001:db8:7::/64"}},"private_net":[],"server_type":{"architecture":"x86"}}`,
		`{"id":2,"name":"arm1","public_net":{"ipv4":{"ip":"203.0.113.9"},"ipv6":null},"private_net":[],"server_type":{"architecture":"arm"}}`,
		`{"id":3,"name":"web2","public_net":{"ipv4":{"ip":"203.0.113.8"},"ipv6":null},"private_net":[],"server_type":{"architecture":"x86"}}`,
	}
	mine, _ := json.Marshal(strings.TrimSpace(me))
	keys := []string{`{"id":8,"name":"other","public_key":"ssh-ed25519 AAAAother x"}`, `{"id":7,"name":"me","public_key":` + string(mine) + `}`}
	linodes := map[string]string{
		"11": `{"id":11,"label":"k15-a","ipv4":["192.168.130.5","198.51.100.4"],"ipv6":"2001:db8::4/128"}`,
		"12": `{"id":12,"label":"other","ipv4":["198.51.100.5"],"ipv6":"2001:db8::5/128"}`,
	}
	configs := map[string]string{"11": `[{"id":21,"label":"helper"},{"id":22,"label":"k15"}]`, "12": `[{"id":31,"label":"My Debian"}]`}
	named := func(l []string, name string) string {
		var out []string
		for _, s := range l {
			if name == "" || strings.Contains(s, `"name":"`+name+`"`) {
				out = append(out, s)
			}
		}
		return "[" + strings.Join(out, ",") + "]"
	}
	return startAPI(t, func(f *fakeAPI, w http.ResponseWriter, r *http.Request, body string) {
		f.saw(r.Method + " " + r.URL.Path + " " + body)
		path, name := r.URL.Path, r.URL.Query().Get("name")
		const none = `"meta":{"pagination":{"page":1,"next_page":null}}}`
		parts := strings.Split(strings.Trim(path, "/"), "/")
		switch {
		case path == "/v1/servers":
			io.WriteString(w, `{"servers":`+named(servers, name)+`,`+none)
		case path == "/v1/ssh_keys":
			io.WriteString(w, `{"ssh_keys":`+named(keys, name)+`,`+none)
		case strings.HasPrefix(path, "/v1/servers/") && len(parts) == 5:
			w.WriteHeader(201)
			fmt.Fprintf(w, `{"action":{"id":5,"command":%q,"status":"success","error":null}}`, parts[4])
		case path == "/v4/linode/instances":
			io.WriteString(w, `{"data":[`+linodes["11"]+`,`+linodes["12"]+`],"page":1,"pages":1}`)
		case len(parts) == 4 && parts[1] == "linode" && linodes[parts[3]] != "":
			io.WriteString(w, linodes[parts[3]])
		case len(parts) == 5 && parts[4] == "configs" && configs[parts[3]] != "":
			io.WriteString(w, `{"data":`+configs[parts[3]]+`,"page":1,"pages":1}`)
		case len(parts) == 5 && parts[4] == "reboot" && linodes[parts[3]] != "":
			io.WriteString(w, `{}`)
		case strings.HasPrefix(path, "/v4/"):
			w.WriteHeader(404)
			io.WriteString(w, `{"errors":[{"reason":"Not found"}]}`)
		default:
			w.WriteHeader(404)
			io.WriteString(w, `{"error":{"code":"not_found","message":"not found"}}`)
		}
	})
}
