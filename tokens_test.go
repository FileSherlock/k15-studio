package main

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

const (
	pageToken = "page-token-0123456789abcdef"
	envToken  = "env-token-0123456789abcdef"
	cliToken  = "cli-token-0123456789abcdef"
)

// a home with nothing of hcloud's or linode-cli's, and no token in the environment
func emptyHome(t *testing.T) string {
	home := t.TempDir()
	for _, v := range []string{"HCLOUD_TOKEN", "HCLOUD_CONFIG", "HCLOUD_CONTEXT", "LINODE_CLI_TOKEN", "LINODE_TOKEN", "LINODE_CLI_CONFIG", "XDG_CONFIG_HOME", "APPDATA"} {
		t.Setenv(v, "")
	}
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	return home
}

func write(t *testing.T, path, s string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(s), 0o600); err != nil {
		t.Fatal(err)
	}
}

func hcloudPath(home string) string {
	if runtime.GOOS == "windows" {
		return filepath.Join(home, "AppData", "hcloud", "cli.toml")
	}
	return filepath.Join(home, ".config", "hcloud", "cli.toml")
}

func TestTokenOrder(t *testing.T) {
	home := emptyHome(t)
	if runtime.GOOS == "windows" {
		t.Setenv("APPDATA", filepath.Join(home, "AppData"))
	}
	st := newStudio(t.TempDir())
	for _, h := range tokenHosts {
		if got := st.tokenFor(h); got != (hostToken{}) {
			t.Errorf("%s, nothing: %+v", h, got)
		}
	}
	// the hosts' commands' own configuration, as they write it
	write(t, hcloudPath(home), "active_context = 'work'\n\n[preferences]\n  debug = false\n\n[[contexts]]\n  name = 'play'\n  token = 'other-token-0123456789abcdef'\n\n[[contexts]]\n  name = 'work'\n  token = '"+cliToken+"'\n\n  [contexts.preferences]\n    default_ssh_keys = ['me']\n")
	write(t, filepath.Join(home, ".config", "linode-cli"), "[DEFAULT]\ndefault-user = me\n\n[me]\ntoken = "+cliToken+"\nregion = eu-central\n")
	want := map[string]hostToken{"hetzner": {cliToken, "from hcloud's settings on this machine (context “work”)"}, "linode": {cliToken, "from linode-cli's settings on this machine (user “me”)"}}
	for h, w := range want {
		if got := st.tokenFor(h); got != w {
			t.Errorf("%s, configuration: %+v", h, got)
		}
	}
	// the environment, before that
	t.Setenv("HCLOUD_TOKEN", envToken)
	t.Setenv("LINODE_TOKEN", envToken)
	if got := st.tokenFor("hetzner"); got != (hostToken{envToken, "from the environment (HCLOUD_TOKEN)"}) {
		t.Errorf("hetzner, env: %+v", got)
	}
	if got := st.tokenFor("linode"); got != (hostToken{envToken, "from the environment (LINODE_TOKEN)"}) {
		t.Errorf("linode, env: %+v", got)
	}
	t.Setenv("LINODE_CLI_TOKEN", envToken+"2")
	if got := st.tokenFor("linode"); got.From != "from the environment (LINODE_CLI_TOKEN)" {
		t.Errorf("linode, LINODE_CLI_TOKEN first: %+v", got)
	}
	// the one given in the page, before all
	for _, h := range tokenHosts {
		if err := st.setToken(h, "  "+pageToken+h+"\n"); err != nil {
			t.Fatal(err)
		}
		if got := st.tokenFor(h); got != (hostToken{pageToken + h, fromPage}) {
			t.Errorf("%s, given: %+v", h, got)
		}
	}
	if fi, err := os.Stat(st.tokensPath()); err != nil || runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600 {
		t.Errorf("tokens.json: %v %v", fi.Mode(), err)
	}
	if m := st.tokenSources(); m["hetzner"] != (tokenSource{fromPage, true}) || m["linode"] != (tokenSource{fromPage, true}) {
		t.Errorf("sources: %v", m)
	}
	if err := st.setToken("hetzner", "not a token"); err != errBadToken || strings.Contains(err.Error(), "not a token") {
		t.Errorf("a bad token: %v", err)
	}
	if err := st.forgetToken("hetzner"); err != nil || st.tokenSource("hetzner") != (tokenSource{"from the environment (HCLOUD_TOKEN)", false}) || st.tokenFor("linode").From != fromPage {
		t.Errorf("forget one: %v %+v", err, st.tokenFor("hetzner"))
	}
	st.forgetToken("linode")
	if _, err := os.Stat(st.tokensPath()); !os.IsNotExist(err) {
		t.Errorf("forget all: tokens.json is still there (%v)", err)
	}
	if leftover, _ := filepath.Glob(filepath.Join(st.data, ".tokens-*")); len(leftover) > 0 {
		t.Errorf("left: %v", leftover)
	}
	// a tokens.json changed by hand into something else: none from there
	write(t, st.tokensPath(), `["x"]`)
	if got := st.tokenFor("hetzner"); got.From != "from the environment (HCLOUD_TOKEN)" {
		t.Errorf("bad tokens.json: %+v", got)
	}
}

func TestHcloudConfig(t *testing.T) {
	home := emptyHome(t)
	p := filepath.Join(home, "elsewhere.toml")
	t.Setenv("HCLOUD_CONFIG", p)
	for name, c := range map[string]struct{ file, context, from string }{
		"basic strings":  {"active_context = \"a\"\n[[contexts]]\nname = \"a\"\ntoken = \"" + cliToken + "\" # comment\n", "", "from hcloud's settings on this machine (context “a”)"},
		"HCLOUD_CONTEXT": {"active_context = 'a'\n[[contexts]]\nname = 'a'\ntoken = 'x-token-0123456789abcdefgh'\n[[contexts]]\nname = 'b'\ntoken = '" + cliToken + "'\n", "b", "from hcloud's settings on this machine (context “b”)"},
		"no active":      {"[[contexts]]\nname = 'a'\ntoken = '" + cliToken + "'\n", "", ""},
		"no such":        {"active_context = 'z'\n[[contexts]]\nname = 'a'\ntoken = '" + cliToken + "'\n", "", ""},
		"malformed":      {"active_context = 'a\n[[contexts]\nname = a\ntoken = " + cliToken + "\n", "", ""},
		"not text":       {"\x00\x01\xff[[[[", "", ""},
		"empty token":    {"active_context = 'a'\n[[contexts]]\nname = 'a'\ntoken = ''\n", "", ""},
	} {
		write(t, p, c.file)
		t.Setenv("HCLOUD_CONTEXT", c.context)
		got := hcloudConfigToken()
		if got.From != c.from || c.from != "" && got.Token != cliToken || c.from == "" && got.Token != "" {
			t.Errorf("%s: %+v", name, got)
		}
	}
	os.Remove(p)
	if got := hcloudConfigToken(); got != (hostToken{}) {
		t.Errorf("no file: %+v", got)
	}
}

func TestLinodeConfig(t *testing.T) {
	home := emptyHome(t)
	xdg := filepath.Join(home, ".config", "linode-cli")
	for name, c := range map[string]struct{ file, from string }{
		"default-user":        {"[DEFAULT]\ndefault-user = me\n\n[me]\ntoken = " + cliToken + "\n", "from linode-cli's settings on this machine (user “me”)"},
		"key: value":          {"[DEFAULT]\ndefault-user: me\n[me]\ntoken: " + cliToken + "\n", "from linode-cli's settings on this machine (user “me”)"},
		"in DEFAULT":          {"[DEFAULT]\ntoken = " + cliToken + "\n", "from linode-cli's settings on this machine"},
		"another user's only": {"[DEFAULT]\ndefault-user = me\n[you]\ntoken = " + cliToken + "\n", ""},
		"malformed":           {"token = " + cliToken + "\n[DEFAULT\n", ""},
	} {
		write(t, xdg, c.file)
		got := linodeConfigToken()
		if got.From != c.from || c.from != "" && got.Token != cliToken || c.from == "" && got.Token != "" {
			t.Errorf("%s: %+v", name, got)
		}
	}
	// where linode-cli looks first: LINODE_CLI_CONFIG, then ~/.linode-cli, then XDG_CONFIG_HOME
	write(t, xdg, "[DEFAULT]\ndefault-user = xdg\n[xdg]\ntoken = "+cliToken+"\n")
	write(t, filepath.Join(home, "xdg", "linode-cli"), "[DEFAULT]\ndefault-user = own\n[own]\ntoken = "+cliToken+"\n")
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, "xdg"))
	if got := linodeConfigToken(); got.From != "from linode-cli's settings on this machine (user “own”)" {
		t.Errorf("XDG_CONFIG_HOME: %+v", got)
	}
	write(t, filepath.Join(home, ".linode-cli"), "[DEFAULT]\ndefault-user = legacy\n[legacy]\ntoken = "+cliToken+"\n")
	if got := linodeConfigToken(); got.From != "from linode-cli's settings on this machine (user “legacy”)" {
		t.Errorf("~/.linode-cli: %+v", got)
	}
	t.Setenv("LINODE_CLI_CONFIG", xdg)
	if got := linodeConfigToken(); got.From != "from linode-cli's settings on this machine (user “xdg”)" {
		t.Errorf("LINODE_CLI_CONFIG: %+v", got)
	}
	t.Setenv("LINODE_CLI_CONFIG", filepath.Join(home, "none"))
	if got := linodeConfigToken(); got != (hostToken{}) {
		t.Errorf("no file: %+v", got)
	}
}
