package main

import (
	"encoding/json"
	"path/filepath"
	"slices"
)

// What the form last said, kept in form.json for the next start. Only the fields named here
// are kept, each if it is what it should be: the file can have been changed by hand, or be an
// older version's. The commands of "my own commands" (rescue, boot) are not among them: people
// put API tokens into those. (A host's API token is not part of the form at all: see tokens.go.) Nor is it kept that a server was said to be a new one ("first"):
// that is said anew for each publish, or no later one would have the server prove itself.
var (
	keptText  = []string{"site", "name", "sans", "ip", "ip6", "host", "hcloudServer", "hcloudKey", "linodeId", "linodeHelper", "linodeK15", "hcloudArm", "disk", "email", "sshKey", "certDir", "firmwareDir", "hsts", "cache", "headers"}
	keptFlags = []string{"staging", "compress", "mon", "boost"}
	keptOneOf = map[string][]string{
		"target":    {"x86", "arm", "rpi4"},
		"fixed":     {"0", "1"},
		"provider":  {"hetzner", "linode", "ready", "custom"},
		"certMode":  {"private", "own"},
		"firmware":  {"download", "folder"},
		"port80":    {"redirect", "page"},
		"cacheMode": {"age", "none"},
	}
	keptActions = map[string][]string{"x86": {"publish", "build"}, "arm": {"deploy", "build"}}
)

func (st *Studio) formPath() string { return filepath.Join(st.data, "form.json") }

// readForm: of a form as JSON, what is kept, as JSON
func readForm(b []byte) []byte {
	var in map[string]any
	json.Unmarshal(b, &in) // (not an object: nothing is kept)
	out := map[string]any{}
	for _, k := range keptText {
		if s, ok := in[k].(string); ok {
			out[k] = s
		}
	}
	for _, k := range keptFlags {
		if v, ok := in[k].(bool); ok {
			out[k] = v
		}
	}
	for k, values := range keptOneOf {
		if s, ok := in[k].(string); ok && slices.Contains(values, s) {
			out[k] = s
		}
	}
	actions := map[string]string{}
	given, _ := in["actionFor"].(map[string]any)
	for target, values := range keptActions {
		if s, ok := given[target].(string); ok && slices.Contains(values, s) {
			actions[target] = s
		}
	}
	out["actionFor"] = actions
	clean, _ := json.Marshal(out)
	return clean
}
