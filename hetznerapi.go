package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"sync"
	"time"
)

// Hetzner Cloud's API (https://docs.hetzner.cloud/reference/cloud): what the page lists, and
// what puts a server into its rescue system: enable_rescue (for the next start, with the key
// ssh here has), then reset. The rescue system lasts one start: a reset alone starts the
// server from its disk again.

type hetznerAPI struct{ hostAPI }

func newHetznerAPI(token string) *hetznerAPI {
	return &hetznerAPI{hostAPI{name: "Hetzner", base: hetznerBase, token: token, words: func(status int, code string) string {
		switch {
		case status == http.StatusUnauthorized:
			return "Hetzner does not accept this API token: it may have been deleted, or be another project's. Make a new one in the Hetzner console (your project, Security, API tokens)."
		case status == http.StatusForbidden && (code == "forbidden" || code == ""):
			return "Hetzner does not let this API token do that: this token may only read, and it needs Read & Write. Make one with Read & Write in the Hetzner console (your project, Security, API tokens)."
		}
		return ""
	}}}
}

// hetznerAPIServer: of what Hetzner says of a server, what is used here
type hetznerAPIServer struct {
	ID        int64  `json:"id"`
	Name      string `json:"name"`
	PublicNet struct {
		IPv4 struct {
			IP string `json:"ip"`
		} `json:"ipv4"` // (null for a server without one)
		IPv6 struct {
			IP string `json:"ip"` // its network, 2001:db8:1::/64
		} `json:"ipv6"`
	} `json:"public_net"`
	PrivateNet []struct {
		IP string `json:"ip"`
	} `json:"private_net"`
	ServerType struct {
		Architecture string `json:"architecture"` // x86, arm
	} `json:"server_type"`
}

// IP6: the first address of its network, which is the server's by convention ("": none)
func (s *hetznerAPIServer) IP6() string {
	if n, err := netip.ParsePrefix(s.PublicNet.IPv6.IP); err == nil {
		return n.Masked().Addr().Next().String()
	}
	return ""
}

// Has: whether an address is the server's (its IPv4, its private ones, or in its IPv6 network)
func (s *hetznerAPIServer) Has(a netip.Addr) bool {
	if a.String() == s.PublicNet.IPv4.IP {
		return true
	}
	for _, n := range s.PrivateNet {
		if a.String() == n.IP {
			return true
		}
	}
	n, err := netip.ParsePrefix(s.PublicNet.IPv6.IP)
	return err == nil && n.Contains(a)
}

type hetznerAPIKey struct {
	ID        int64  `json:"id"`
	Name      string `json:"name"`
	PublicKey string `json:"public_key"`
}

type hetznerAction struct {
	ID      int64  `json:"id"`
	Command string `json:"command"`
	Status  string `json:"status"` // running, success, error
	Error   *struct {
		Code    string `json:"code"`
		Message string `json:"message"`
	} `json:"error"`
}

// hetznerList: every page of a list (key: the list's name in the answer)
func hetznerList[T any](ctx context.Context, a *hetznerAPI, path, key string, q url.Values) ([]T, error) {
	l := []T{}
	if q == nil {
		q = url.Values{}
	}
	for page, n := 1, 0; page > 0 && n < maxPages; n++ {
		q.Set("page", strconv.Itoa(page))
		q.Set("per_page", "50")
		var got map[string]json.RawMessage
		if err := a.do(ctx, "GET", path, q, nil, &got); err != nil {
			return nil, err
		}
		var items []T
		var meta struct {
			Pagination struct {
				NextPage int `json:"next_page"` // (null: the last page)
			} `json:"pagination"`
		}
		if err := json.Unmarshal(got[key], &items); err != nil {
			return nil, fmt.Errorf("Hetzner's API said something that is not understood here (%s)", err)
		}
		json.Unmarshal(got["meta"], &meta)
		l = append(l, items...)
		if meta.Pagination.NextPage <= page {
			break
		}
		page = meta.Pagination.NextPage
	}
	return l, nil
}

func (a *hetznerAPI) Servers(ctx context.Context) ([]hetznerAPIServer, error) {
	return hetznerList[hetznerAPIServer](ctx, a, "/servers", "servers", nil)
}

// Check: whether Hetzner takes the token (one short list)
func (a *hetznerAPI) Check(ctx context.Context) error {
	return a.do(ctx, "GET", "/servers", url.Values{"per_page": {"1"}}, nil, nil)
}

func (a *hetznerAPI) Keys(ctx context.Context) ([]hetznerAPIKey, error) {
	return hetznerList[hetznerAPIKey](ctx, a, "/ssh_keys", "ssh_keys", nil)
}

// Server: the server of that name in the token's project
func (a *hetznerAPI) Server(ctx context.Context, name string) (*hetznerAPIServer, error) {
	l, err := hetznerList[hetznerAPIServer](ctx, a, "/servers", "servers", url.Values{"name": {name}})
	if err != nil {
		return nil, err
	}
	for _, s := range l {
		if s.Name == name {
			return &s, nil
		}
	}
	return nil, &apiError{Status: http.StatusNotFound, Code: "not_found", Text: "Hetzner has no server called “" + name + "” in this token's project."}
}

// Key: the SSH key of that name in the token's project
func (a *hetznerAPI) Key(ctx context.Context, name string) (*hetznerAPIKey, error) {
	l, err := hetznerList[hetznerAPIKey](ctx, a, "/ssh_keys", "ssh_keys", url.Values{"name": {name}})
	if err != nil {
		return nil, err
	}
	for _, k := range l {
		if k.Name == name {
			return &k, nil
		}
	}
	return nil, &apiError{Status: http.StatusNotFound, Code: "not_found", Text: "Hetzner has no SSH key called “" + name + "” in this token's project."}
}

// action: an action on a server, as started (its root_password, which Hetzner gives where no
// key is, is not read)
func (a *hetznerAPI) action(ctx context.Context, server int64, what string, in any) (*hetznerAction, error) {
	var out struct {
		Action *hetznerAction `json:"action"`
	}
	if err := a.do(ctx, "POST", "/servers/"+strconv.FormatInt(server, 10)+"/actions/"+what, nil, in, &out); err != nil {
		return nil, err
	}
	if out.Action == nil {
		return nil, fmt.Errorf("Hetzner did not say whether it does %s", what)
	}
	return out.Action, nil
}

// EnableRescue: the server's next start is into Hetzner's Linux rescue system, which takes
// that key
func (a *hetznerAPI) EnableRescue(ctx context.Context, server, key int64) (*hetznerAction, error) {
	return a.action(ctx, server, "enable_rescue", map[string]any{"type": "linux64", "ssh_keys": []int64{key}})
}

// Reset: the server is started again at once, as by its reset button
func (a *hetznerAPI) Reset(ctx context.Context, server int64) (*hetznerAction, error) {
	return a.action(ctx, server, "reset", nil)
}

var actionEvery = 2 * time.Second // (tests: sooner)

// Wait: until the action is done (an error if it failed), for at most five minutes or the
// context's deadline
func (a *hetznerAPI) Wait(ctx context.Context, act *hetznerAction) error {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	for {
		switch act.Status {
		case "success":
			return nil
		case "error":
			msg := act.Command
			if act.Error != nil {
				msg += ": " + a.hide(act.Error.Message)
			}
			return &apiError{Status: http.StatusOK, Code: "action_failed", Text: "Hetzner could not do it (" + msg + ")."}
		}
		select {
		case <-time.After(actionEvery):
		case <-ctx.Done():
			return ctx.Err()
		}
		var out struct {
			Action *hetznerAction `json:"action"`
		}
		if err := a.do(ctx, "GET", "/actions/"+strconv.FormatInt(act.ID, 10), nil, nil, &out); err != nil {
			return err
		}
		if out.Action == nil {
			return fmt.Errorf("Hetzner did not say how %s went", act.Command)
		}
		act = out.Action
	}
}

// Rescue: the rescue system enabled for the server's next start, with the key, then a
// reset: when it returns, the server is starting its rescue system
func (a *hetznerAPI) Rescue(ctx context.Context, server, key string, log func(string)) error {
	s, err := a.Server(ctx, server)
	if err != nil {
		return err
	}
	k, err := a.Key(ctx, key)
	if err != nil {
		return err
	}
	log("Hetzner: enabling the rescue system of " + server + ", with the key " + key)
	act, err := a.EnableRescue(ctx, s.ID, k.ID)
	if err == nil {
		err = a.Wait(ctx, act)
	}
	if err != nil {
		return err
	}
	return a.reset(ctx, s, log)
}

// ResetByName: the server starts again (from its disk, where its rescue system was used once)
func (a *hetznerAPI) ResetByName(ctx context.Context, server string, log func(string)) error {
	s, err := a.Server(ctx, server)
	if err != nil {
		return err
	}
	return a.reset(ctx, s, log)
}

func (a *hetznerAPI) reset(ctx context.Context, s *hetznerAPIServer, log func(string)) error {
	log("Hetzner: resetting " + s.Name)
	act, err := a.Reset(ctx, s.ID)
	if err != nil {
		return err
	}
	return a.Wait(ctx, act)
}

// project: what the page offers of the token's project
func (a *hetznerAPI) project(ctx context.Context, keyFile string) hetznerProject {
	p := hetznerProject{Servers: []hetznerServer{}, Keys: []hetznerKey{}}
	var servers []hetznerAPIServer
	var keys []hetznerAPIKey
	var serr, kerr error
	var here []string
	var wg sync.WaitGroup
	wg.Go(func() { servers, serr = a.Servers(ctx) })
	wg.Go(func() { keys, kerr = a.Keys(ctx) })
	// (asked for an address that is nobody's: what ssh is told to do for every host)
	wg.Go(func() { here, _, _ = sshKeys(ctx, "192.0.2.1", keyFile) })
	wg.Wait()
	for _, err := range []error{serr, kerr} {
		if err != nil {
			p.Error = err.Error()
			return p
		}
	}
	for _, s := range servers {
		p.Servers = append(p.Servers, hetznerServer{Name: s.Name, IP: s.PublicNet.IPv4.IP, IP6: s.IP6(), ARM: s.ServerType.Architecture == "arm"})
	}
	for _, k := range keys {
		b := keyBlob(k.PublicKey)
		p.Keys = append(p.Keys, hetznerKey{Name: k.Name, Here: b != "" && slices.Contains(here, b)})
	}
	return p
}
