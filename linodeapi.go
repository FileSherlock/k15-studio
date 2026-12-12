package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
)

// Linode's API (https://techdocs.akamai.com/linode-api/reference/api): its instances, their
// configurations, and a reboot into one. A Linode set up for k15 (docs/server.md in k15) has
// two: "helper", a small Linux that serves as the rescue system, and "k15", Direct Disk.

type linodeAPI struct{ hostAPI }

func newLinodeAPI(token string) *linodeAPI {
	return &linodeAPI{hostAPI{name: "Linode", base: linodeBase, token: token, words: func(status int, _ string) string {
		switch status {
		case http.StatusUnauthorized:
			return "Linode does not accept this API token: it may have expired or been revoked. Make a new one in Cloud Manager (your profile, API Tokens), with Read/Write for Linodes."
		case http.StatusForbidden:
			return "Linode does not let this API token do that: it needs Read/Write for Linodes. Make one with that in Cloud Manager (your profile, API Tokens)."
		}
		return ""
	}}}
}

type linodeInstance struct {
	ID    int64    `json:"id"`
	Label string   `json:"label"`
	IPv4  []string `json:"ipv4"` // public and private
	IPv6  string   `json:"ipv6"` // its SLAAC address, 2001:db8::1/128
}

// IP6: its IPv6 address without the /128
func (l *linodeInstance) IP6() string {
	a, _, _ := strings.Cut(l.IPv6, "/")
	return a
}

type linodeConfig struct {
	ID    int64  `json:"id"`
	Label string `json:"label"`
}

// linodeList: every page of a list ({"data", "page", "pages"})
func linodeList[T any](ctx context.Context, a *linodeAPI, path string) ([]T, error) {
	l := []T{}
	for page := 1; page <= maxPages; page++ {
		var got struct {
			Data  json.RawMessage `json:"data"`
			Pages int             `json:"pages"`
		}
		q := url.Values{"page": {strconv.Itoa(page)}, "page_size": {"500"}}
		if err := a.do(ctx, "GET", path, q, nil, &got); err != nil {
			return nil, err
		}
		var items []T
		if err := json.Unmarshal(got.Data, &items); err != nil {
			return nil, fmt.Errorf("Linode's API said something that is not understood here (%s)", err)
		}
		l = append(l, items...)
		if page >= got.Pages {
			break
		}
	}
	return l, nil
}

func (a *linodeAPI) Instances(ctx context.Context) ([]linodeInstance, error) {
	return linodeList[linodeInstance](ctx, a, "/linode/instances")
}

// Check: whether Linode takes the token (one short list)
func (a *linodeAPI) Check(ctx context.Context) error {
	return a.do(ctx, "GET", "/linode/instances", url.Values{"page_size": {"25"}}, nil, nil)
}

// Instance: the Linode of that ID in the token's account
func (a *linodeAPI) Instance(ctx context.Context, id int64) (*linodeInstance, error) {
	var in linodeInstance
	err := a.do(ctx, "GET", "/linode/instances/"+strconv.FormatInt(id, 10), nil, nil, &in)
	if apiStatus(err) == http.StatusNotFound {
		return nil, &apiError{Status: http.StatusNotFound, Text: fmt.Sprintf("Linode has no Linode with the ID %d in this token's account.", id)}
	}
	if err != nil {
		return nil, err
	}
	return &in, nil
}

// Has: whether an address is the Linode's
func (l *linodeInstance) Has(a netip.Addr) bool {
	if a.String() == l.IP6() {
		return true
	}
	for _, ip := range l.IPv4 {
		if a.String() == ip {
			return true
		}
	}
	return false
}

func (a *linodeAPI) Configs(ctx context.Context, instance int64) ([]linodeConfig, error) {
	return linodeList[linodeConfig](ctx, a, "/linode/instances/"+strconv.FormatInt(instance, 10)+"/configs")
}

// Reboot: the instance is started again, into that configuration (Linode answers at once:
// the reboot takes its time)
func (a *linodeAPI) Reboot(ctx context.Context, instance, config int64) error {
	return a.do(ctx, "POST", "/linode/instances/"+strconv.FormatInt(instance, 10)+"/reboot", nil, map[string]int64{"config_id": config}, nil)
}

// RebootInto: a reboot into that configuration, with a line for the log
func (a *linodeAPI) RebootInto(ctx context.Context, instance, config int64, log func(string)) error {
	log(fmt.Sprintf("Linode: rebooting %d into its configuration %d", instance, config))
	return a.Reboot(ctx, instance, config)
}

// ---- what the page offers, so that no number is typed --------------------------------

type linodeServer struct {
	ID      int64          `json:"id"`
	Label   string         `json:"label"`
	IP      string         `json:"ip"`
	IP6     string         `json:"ip6"`
	Configs []linodeConfig `json:"configs"`
	Helper  int64          `json:"helper,omitempty"` // the configuration called helper, if there is one
	K15     int64          `json:"k15,omitempty"`    // and k15
}

type linodeProject struct {
	Error   string         `json:"error,omitempty"`
	Token   tokenSource    `json:"token"`
	Servers []linodeServer `json:"servers"`
}

func (a *linodeAPI) project(ctx context.Context) linodeProject {
	p := linodeProject{Servers: []linodeServer{}}
	l, err := a.Instances(ctx)
	if err != nil {
		p.Error = err.Error()
		return p
	}
	p.Servers = make([]linodeServer, len(l))
	errs := make([]error, len(l))
	var wg sync.WaitGroup
	limit := make(chan struct{}, 4)
	for i, in := range l {
		s := &p.Servers[i]
		*s = linodeServer{ID: in.ID, Label: in.Label, IP6: in.IP6(), Configs: []linodeConfig{}}
		for _, ip := range in.IPv4 {
			if s.IP == "" && !privateIPv4(ip) {
				s.IP = ip
			}
		}
		wg.Go(func() {
			limit <- struct{}{}
			defer func() { <-limit }()
			c, err := a.Configs(ctx, in.ID)
			if err != nil {
				errs[i] = err
				return
			}
			s.Configs = c
			for _, c := range c {
				switch strings.ToLower(c.Label) {
				case "helper":
					s.Helper = c.ID
				case "k15":
					s.K15 = c.ID
				}
			}
		})
	}
	wg.Wait()
	for _, err := range errs {
		if err != nil {
			p.Error = err.Error()
			break
		}
	}
	return p
}

// privateIPv4: an address of a private range (Linode's are in 192.168/16)
func privateIPv4(s string) bool {
	a, err := netip.ParseAddr(s)
	return err != nil || a.IsPrivate()
}
