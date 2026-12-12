package main

import (
	"context"
	"net/http"
	"slices"
	"strings"
	"time"
)

// What the hosts' APIs show of the user's servers, for the form to offer: a server picked
// there needs no address typed, and the key is the one ssh here has. And the API token the
// page gives, which the program keeps; the page is told where a token is from, never the token.

type hetznerServer struct {
	Name string `json:"name"`
	IP   string `json:"ip"`
	IP6  string `json:"ip6"` // the first address of its network, which is the server's by convention
	ARM  bool   `json:"arm"`
}

type hetznerKey struct {
	Name string `json:"name"`
	Here bool   `json:"here"` // ssh on this machine can use it
}

type hetznerProject struct {
	Error   string          `json:"error,omitempty"`
	Token   tokenSource     `json:"token"`
	Servers []hetznerServer `json:"servers"`
	Keys    []hetznerKey    `json:"keys"`
}

func (st *Studio) apiHetzner(w http.ResponseWriter, r *http.Request) {
	t := st.tokenFor("hetzner")
	p := hetznerProject{Servers: []hetznerServer{}, Keys: []hetznerKey{}}
	if t.Token != "" {
		p = newHetznerAPI(t.Token).project(r.Context(), absPath(strings.TrimSpace(r.URL.Query().Get("key"))))
	}
	p.Token = st.tokenSource("hetzner")
	writeJSON(w, http.StatusOK, p)
}

func (st *Studio) apiLinode(w http.ResponseWriter, r *http.Request) {
	t := st.tokenFor("linode")
	p := linodeProject{Servers: []linodeServer{}}
	if t.Token != "" {
		p = newLinodeAPI(t.Token).project(r.Context())
	}
	p.Token = st.tokenSource("linode")
	writeJSON(w, http.StatusOK, p)
}

// apiToken keeps a token given in the page for a host, once the host has taken it, or
// forgets it (token ""). The answer says where the host's token is from now
func (st *Studio) apiToken(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Host  string `json:"host"`
		Token string `json:"token"`
	}
	if err := readJSON(r, &in); err != nil || !slices.Contains(tokenHosts, in.Host) {
		fail(w, http.StatusBadRequest, "bad request")
		return
	}
	field := in.Host + "Token"
	t := strings.TrimSpace(in.Token)
	if t != "" {
		if !validToken(t) {
			writeJSON(w, http.StatusBadRequest, map[string]any{"errors": map[string]string{field: errBadToken.Error()}})
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
		defer cancel()
		check := newHetznerAPI(t).Check
		if in.Host == "linode" {
			check = newLinodeAPI(t).Check
		}
		if err := check(ctx); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"errors": map[string]string{field: err.Error()}})
			return
		}
	}
	if err := st.setToken(in.Host, t); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"errors": map[string]string{field: err.Error()}})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "token": st.tokenSource(in.Host)})
}
