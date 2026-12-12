package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
)

// The API token for a host, from the first place that has one: the one given in the page
// (kept in tokens.json in the data folder, for its owner alone), the environment, or the
// host's own command's configuration on this machine (who set up hcloud or linode-cli has
// nothing more to do). What the page is told is where it came from, never the token.

// hostToken: a token, and where it is from ("" for both: there is none)
type hostToken struct {
	Token string
	From  string // for the page, after "API token: "
}

const fromPage = "given in this page, and kept by k15-studio"

var tokenHosts = []string{"hetzner", "linode"}

var tokenMu sync.Mutex // (tokens.json is read and written whole)

func (st *Studio) tokensPath() string { return filepath.Join(st.data, "tokens.json") }

func (st *Studio) loadTokens() map[string]string {
	m := map[string]string{}
	if b, err := os.ReadFile(st.tokensPath()); err == nil {
		json.Unmarshal(b, &m) // (changed by hand into something else: none)
	}
	return m
}

// tokenFor: the token to use for a host (hetzner, linode)
func (st *Studio) tokenFor(host string) hostToken {
	tokenMu.Lock()
	t := strings.TrimSpace(st.loadTokens()[host])
	tokenMu.Unlock()
	if t != "" {
		return hostToken{t, fromPage}
	}
	switch host {
	case "hetzner":
		if t := strings.TrimSpace(os.Getenv("HCLOUD_TOKEN")); t != "" {
			return hostToken{t, "from the environment (HCLOUD_TOKEN)"}
		}
		return hcloudConfigToken()
	case "linode":
		for _, v := range []string{"LINODE_CLI_TOKEN", "LINODE_TOKEN"} {
			if t := strings.TrimSpace(os.Getenv(v)); t != "" {
				return hostToken{t, "from the environment (" + v + ")"}
			}
		}
		return linodeConfigToken()
	}
	return hostToken{}
}

// tokenSource: what the page is told of a host's token (never the token)
type tokenSource struct {
	From string `json:"from"` // "": there is none
	Kept bool   `json:"kept"` // in tokens.json: the page can forget it
}

func (st *Studio) tokenSource(host string) tokenSource {
	from := st.tokenFor(host).From
	return tokenSource{From: from, Kept: from == fromPage}
}

// tokenSources: for each host, where its token is from
func (st *Studio) tokenSources() map[string]tokenSource {
	m := map[string]tokenSource{}
	for _, h := range tokenHosts {
		m[h] = st.tokenSource(h)
	}
	return m
}

// validToken: what can be a host's API token (Hetzner's are 64 letters and digits, Linode's
// 64 hex digits): printable, without blanks
func validToken(t string) bool {
	if len(t) < 20 || len(t) > 200 {
		return false
	}
	for _, r := range t {
		if r <= ' ' || r >= 0x7f {
			return false
		}
	}
	return true
}

var errBadToken = errors.New("That is not an API token: copy it whole, without blanks.")

// setToken keeps a token given in the page for a host ("": forgets it)
func (st *Studio) setToken(host, t string) error {
	t = strings.TrimSpace(t)
	if t != "" && !validToken(t) {
		return errBadToken
	}
	tokenMu.Lock()
	defer tokenMu.Unlock()
	m := st.loadTokens()
	if t == "" {
		delete(m, host)
	} else {
		m[host] = t
	}
	if len(m) == 0 {
		if err := os.Remove(st.tokensPath()); err != nil && !errors.Is(err, os.ErrNotExist) {
			return errors.New("tokens.json could not be removed")
		}
		return nil
	}
	b, _ := json.MarshalIndent(m, "", "  ")
	// (written beside it, then put in its place: no moment where it is half there, or
	// readable by others; CreateTemp makes it 0600)
	f, err := os.CreateTemp(st.data, ".tokens-*.json")
	if err != nil {
		return errors.New("the token could not be kept in " + st.data)
	}
	_, err = f.Write(append(b, '\n'))
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Chmod(f.Name(), 0o600)
	}
	if err == nil {
		err = os.Rename(f.Name(), st.tokensPath())
	}
	if err != nil {
		os.Remove(f.Name())
		return errors.New("the token could not be kept in " + st.data)
	}
	return nil
}

func (st *Studio) forgetToken(host string) error { return st.setToken(host, "") }

// ---- hcloud's cli.toml -----------------------------------------------------------------

// hcloudConfigPath: where hcloud keeps its contexts (HCLOUD_CONFIG, or as hcloud has it:
// %APPDATA%\hcloud\cli.toml on Windows, ~/.config/hcloud/cli.toml elsewhere, macOS too)
func hcloudConfigPath() string {
	if p := os.Getenv("HCLOUD_CONFIG"); p != "" {
		return p
	}
	if runtime.GOOS == "windows" {
		if d := os.Getenv("APPDATA"); d != "" {
			return filepath.Join(d, "hcloud", "cli.toml")
		}
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return ""
	}
	return filepath.Join(home, ".config", "hcloud", "cli.toml")
}

func hcloudConfigToken() hostToken {
	p := hcloudConfigPath()
	if p == "" {
		return hostToken{}
	}
	b, err := os.ReadFile(p)
	if err != nil {
		return hostToken{}
	}
	active, contexts := parseHcloudConfig(string(b))
	if c := os.Getenv("HCLOUD_CONTEXT"); c != "" {
		active = c
	}
	if t := contexts[active]; active != "" && validToken(t) {
		return hostToken{t, "from hcloud's settings on this machine (context “" + active + "”)"}
	}
	return hostToken{}
}

// parseHcloudConfig: of hcloud's cli.toml, active_context and each context's token by its
// name. Only what hcloud writes is read: top-level keys, [[contexts]] tables of name and
// token, and tables of preferences, which are passed over
func parseHcloudConfig(s string) (active string, tokens map[string]string) {
	tokens = map[string]string{}
	table := ""
	name, tok := "", ""
	end := func() {
		if table == "[[contexts]]" && name != "" {
			tokens[name] = tok
		}
	}
	sc := bufio.NewScanner(strings.NewReader(s))
	for sc.Scan() {
		l := strings.TrimSpace(sc.Text())
		if l == "" || l[0] == '#' {
			continue
		}
		if l[0] == '[' {
			if strings.HasPrefix(l, "[[contexts]]") {
				end()
				table, name, tok = "[[contexts]]", "", ""
			} else if !strings.HasPrefix(l, "[contexts.") { // (a context's own table: its preferences)
				end()
				table = l
			}
			continue
		}
		k, v, ok := strings.Cut(l, "=")
		if !ok {
			continue
		}
		k, v = strings.TrimSpace(k), tomlString(strings.TrimSpace(v))
		switch {
		case table == "" && k == "active_context":
			active = v
		case table == "[[contexts]]" && k == "name":
			name = v
		case table == "[[contexts]]" && k == "token":
			tok = v
		}
	}
	end()
	return active, tokens
}

// tomlString: a TOML string's value, 'literal' or "basic" ("": not a string)
func tomlString(v string) string {
	if len(v) < 2 {
		return ""
	}
	switch v[0] {
	case '\'':
		if i := strings.IndexByte(v[1:], '\''); i >= 0 {
			return v[1 : 1+i]
		}
	case '"':
		var b strings.Builder
		for i := 1; i < len(v); i++ {
			switch c := v[i]; {
			case c == '"':
				return b.String()
			case c == '\\' && i+1 < len(v):
				i++
				switch v[i] {
				case 'n':
					b.WriteByte('\n')
				case 't':
					b.WriteByte('\t')
				default: // (\\ and \"; tokens have no others)
					b.WriteByte(v[i])
				}
			default:
				b.WriteByte(c)
			}
		}
	}
	return ""
}

// ---- linode-cli's configuration ----------------------------------------------------------

// linodeConfigPath: where linode-cli keeps its users, as linode-cli looks for it:
// LINODE_CLI_CONFIG, ~/.linode-cli if it is there, $XDG_CONFIG_HOME/linode-cli (~/.config)
func linodeConfigPath() string {
	if p := os.Getenv("LINODE_CLI_CONFIG"); p != "" {
		if strings.HasPrefix(p, "~") {
			if home, err := os.UserHomeDir(); err == nil {
				p = home + p[1:]
			}
		}
		return p
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return ""
	}
	if p := filepath.Join(home, ".linode-cli"); isFile(p) {
		return p
	}
	if d := os.Getenv("XDG_CONFIG_HOME"); d != "" {
		return filepath.Join(d, "linode-cli")
	}
	return filepath.Join(home, ".config", "linode-cli")
}

func linodeConfigToken() hostToken {
	p := linodeConfigPath()
	if p == "" {
		return hostToken{}
	}
	b, err := os.ReadFile(p)
	if err != nil {
		return hostToken{}
	}
	ini := parseINI(string(b))
	user := ini["DEFAULT"]["default-user"]
	t, ok := ini[user]["token"]
	if user == "" || !ok {
		t = ini["DEFAULT"]["token"] // (an older linode-cli's, or what every user has)
	}
	if !validToken(t) {
		return hostToken{}
	}
	if user != "" {
		return hostToken{t, "from linode-cli's settings on this machine (user “" + user + "”)"}
	}
	return hostToken{t, "from linode-cli's settings on this machine"}
}

// parseINI: of an INI file as Python's configparser writes it, each section's keys (key =
// value, or key: value; # and ; begin comments)
func parseINI(s string) map[string]map[string]string {
	m := map[string]map[string]string{}
	sec := ""
	sc := bufio.NewScanner(strings.NewReader(s))
	for sc.Scan() {
		l := strings.TrimSpace(sc.Text())
		if l == "" || l[0] == '#' || l[0] == ';' {
			continue
		}
		if l[0] == '[' && l[len(l)-1] == ']' {
			sec = strings.TrimSpace(l[1 : len(l)-1])
			continue
		}
		i := strings.IndexAny(l, "=:")
		if i <= 0 || sec == "" {
			continue
		}
		if m[sec] == nil {
			m[sec] = map[string]string{}
		}
		m[sec][strings.ToLower(strings.TrimSpace(l[:i]))] = strings.TrimSpace(l[i+1:])
	}
	return m
}
