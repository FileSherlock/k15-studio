package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// A host's HTTP API, asked with the user's API token: what the hcloud and linode-cli commands
// did before, without either on this machine. The token can destroy servers: it goes into the
// Authorization header of requests to the host's own address over TLS, and nowhere else (no
// error, log line or answer to the page has it).

// (tests set these: a TLS test server's address, and its client's transport)
var (
	hetznerBase  = "https://api.hetzner.cloud/v1"
	linodeBase   = "https://api.linode.com/v4"
	apiTransport http.RoundTripper
)

type hostAPI struct {
	name  string // Hetzner, Linode: who "says" an error
	base  string
	token string
	// words: what a refusal (401, 403) means for the user, "" for the host's own message
	words func(status int, code string) string
}

func (a *hostAPI) client() *http.Client {
	t := apiTransport
	if t == nil {
		d := http.DefaultTransport.(*http.Transport).Clone()
		d.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12}
		d.ResponseHeaderTimeout = 30 * time.Second
		t = d
	}
	return &http.Client{
		Transport: t,
		Timeout:   45 * time.Second,
		// (no redirect is followed: the API has none, and the token goes nowhere else)
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// apiError: what a host said when it did not do what it was asked. Its text is for the user
type apiError struct {
	Status int
	Code   string // Hetzner's code (not_found, locked, ...); "" from Linode
	Text   string
}

func (e *apiError) Error() string { return e.Text }

// apiStatus: the HTTP status of a host's refusal (0: not one)
func apiStatus(err error) int {
	var e *apiError
	if errors.As(err, &e) {
		return e.Status
	}
	return 0
}

// hide: s without the token in it (a host could quote a header back)
func (a *hostAPI) hide(s string) string {
	if a.token != "" {
		s = strings.ReplaceAll(s, a.token, "…")
	}
	return s
}

// do sends in (nil: no body) as JSON and reads the answer as JSON into out (nil: not read)
func (a *hostAPI) do(ctx context.Context, method, path string, query url.Values, in, out any) error {
	if a.token == "" {
		return &apiError{Status: http.StatusUnauthorized, Text: "There is no API token for " + a.name + " yet."}
	}
	u, err := url.Parse(a.base + path)
	if err != nil || u.Scheme != "https" {
		return fmt.Errorf("%s's API address is not one for https: %s", a.name, a.base)
	}
	if query != nil {
		u.RawQuery = query.Encode()
	}
	var body io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return err
		}
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, u.String(), body)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+a.token)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "k15-studio")
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := a.client().Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err // (the address is said here as the host's name)
		}
		return fmt.Errorf("%s's API could not be reached: %s", a.name, a.hide(err.Error()))
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	if err != nil {
		return fmt.Errorf("%s's API did not answer in full: %s", a.name, a.hide(err.Error()))
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return a.refusal(resp.StatusCode, b)
	}
	if out == nil {
		return nil
	}
	if err := json.Unmarshal(b, out); err != nil {
		return fmt.Errorf("%s's API said something that is not understood here (%s)", a.name, a.hide(err.Error()))
	}
	return nil
}

// refusal: an error answer (Hetzner: {"error":{"code","message"}}; Linode: {"errors":[{"reason"}]}),
// in words for the user
func (a *hostAPI) refusal(status int, b []byte) error {
	var said struct {
		Error *struct {
			Code    string `json:"code"`
			Message string `json:"message"`
		} `json:"error"`
		Errors []struct {
			Field  string `json:"field"`
			Reason string `json:"reason"`
		} `json:"errors"`
	}
	json.Unmarshal(b, &said) // (no JSON: the status alone)
	e := &apiError{Status: status}
	var msg []string
	if said.Error != nil {
		e.Code = said.Error.Code
		msg = append(msg, said.Error.Message)
	}
	for _, r := range said.Errors {
		if r.Field != "" {
			r.Reason = r.Field + ": " + r.Reason
		}
		msg = append(msg, r.Reason)
	}
	text := strings.TrimSpace(strings.Join(msg, "; "))
	text = strings.Map(func(r rune) rune { // (one line, for the page)
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, a.hide(text))
	text = text[:min(len(text), 300)]
	switch {
	case a.words != nil && a.words(status, e.Code) != "":
		e.Text = a.words(status, e.Code)
	case status == http.StatusTooManyRequests:
		e.Text = a.name + " is asked too often just now: try again in a minute."
	case text != "":
		e.Text = a.name + " says: " + text
	default:
		e.Text = fmt.Sprintf("%s's API answered %d %s", a.name, status, http.StatusText(status))
	}
	return e
}

// most pages a list is read in (a host that always has a next one is not followed forever)
const maxPages = 200
