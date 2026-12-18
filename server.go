package main

import (
	"bytes"
	"context"
	"crypto/subtle"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/FileSherlock/k15-studio/internal/k15"
)

//go:embed web
var webFS embed.FS

// webTypes: what the page's files are
var webTypes = map[string]string{
	"/": "text/html; charset=utf-8", "/app.js": "text/javascript; charset=utf-8", "/style.css": "text/css; charset=utf-8",
}

type Settings struct {
	SaveDir string `json:"saveDir"`
}

type Studio struct {
	data      string
	host      string // 127.0.0.1:port: no other Host is answered
	mu        sync.Mutex
	linkToken string // works once; "" once used
	session   string
	settings  Settings
	jobs      map[string]*Job
	current   *Job
	seq       int
	quit      chan struct{}   // the page's Quit
	saved     map[string]bool // files saved by the studio: only their folders are shown
}

func newStudio(data string) *Studio {
	return &Studio{data: data, jobs: map[string]*Job{}, saved: map[string]bool{}, quit: make(chan struct{}, 1)}
}

func (st *Studio) settingsPath() string { return filepath.Join(st.data, "settings.json") }

func (st *Studio) loadSettings() {
	if b, err := os.ReadFile(st.settingsPath()); err == nil {
		json.Unmarshal(b, &st.settings)
	}
	// (a form kept by a version before this one may hold commands: gone with the first start)
	if b, err := os.ReadFile(st.formPath()); err == nil {
		if clean := readForm(b); !bytes.Equal(b, clean) {
			os.WriteFile(st.formPath(), clean, 0o600)
		}
	}
}

func (st *Studio) saveSettings() error {
	b, _ := json.MarshalIndent(st.settings, "", "  ")
	return os.WriteFile(st.settingsPath(), append(b, '\n'), 0o600)
}

func (st *Studio) handler() http.Handler {
	mux := http.NewServeMux()
	web, _ := fs.Sub(webFS, "web")
	files := http.FileServer(http.FS(web))
	mux.HandleFunc("GET /", func(w http.ResponseWriter, r *http.Request) {
		// (said here: Go would ask Windows' registry, where any program may have changed what
		// .js is, and with nosniff the browser would not run it)
		if t := webTypes[r.URL.Path]; t != "" {
			w.Header().Set("Content-Type", t)
		}
		files.ServeHTTP(w, r)
	})
	mux.HandleFunc("POST /api/session", st.apiSession)
	mux.HandleFunc("GET /api/state", st.authed(st.apiState))
	mux.HandleFunc("POST /api/form", st.authed(st.apiForm))
	mux.HandleFunc("GET /api/browse", st.authed(st.apiBrowse))
	mux.HandleFunc("GET /api/site", st.authed(st.apiSite))
	mux.HandleFunc("GET /api/lanaddr", st.authed(st.apiLANAddr))
	mux.HandleFunc("GET /api/cards", st.authed(st.apiCards))
	mux.HandleFunc("GET /api/findpi", st.authed(st.apiFindPi))
	mux.HandleFunc("GET /api/status", st.authed(st.apiStatus))
	mux.HandleFunc("POST /api/pis/forget", st.authed(st.apiForgetPi))
	mux.HandleFunc("GET /api/hetzner", st.authed(st.apiHetzner))
	mux.HandleFunc("GET /api/linode", st.authed(st.apiLinode))
	mux.HandleFunc("POST /api/token", st.authed(st.apiToken))
	mux.HandleFunc("POST /api/quit", st.authed(st.apiQuit))
	mux.HandleFunc("POST /api/run", st.authed(st.apiRun))
	mux.HandleFunc("GET /api/job", st.authed(st.apiJob))
	mux.HandleFunc("POST /api/job/stop", st.authed(st.apiStop))
	mux.HandleFunc("POST /api/job/close", st.authed(st.apiClose))
	mux.HandleFunc("POST /api/save", st.authed(st.apiSave))
	mux.HandleFunc("POST /api/reveal", st.authed(st.apiReveal))
	mux.HandleFunc("POST /api/published/forget", st.authed(st.apiForget))
	mux.HandleFunc("POST /api/published/remind", st.authed(st.apiRemind))
	return st.guard(mux)
}

// guard: only this address, as a browser that typed it says it (not a name that a DNS
// rebinding made point here), and the page and its scripts from here only
func (st *Studio) guard(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Cache-Control", "no-store")
		if r.Host != st.host {
			http.Error(w, "not here", http.StatusMisdirectedRequest)
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			if o := r.Header.Get("Origin"); o != "" && o != "http://"+st.host {
				http.Error(w, "not from here", http.StatusForbidden)
				return
			}
			if ct := r.Header.Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
				http.Error(w, "JSON only", http.StatusUnsupportedMediaType)
				return
			}
			r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
		}
		next.ServeHTTP(w, r)
	})
}

func (st *Studio) authed(fn http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		got, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		st.mu.Lock()
		want := st.session
		st.mu.Unlock()
		if !ok || want == "" || subtle.ConstantTimeCompare([]byte(got), []byte(want)) != 1 {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "no session"})
			return
		}
		fn(w, r)
	}
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(v)
}

func readJSON(r *http.Request, v any) error {
	return json.NewDecoder(r.Body).Decode(v)
}

func fail(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]string{"error": msg})
}

// apiSession: the link's token, once, for a session
func (st *Studio) apiSession(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Token string `json:"token"`
	}
	if err := readJSON(r, &in); err != nil {
		fail(w, http.StatusBadRequest, "bad request")
		return
	}
	st.mu.Lock()
	defer st.mu.Unlock()
	if st.linkToken == "" || subtle.ConstantTimeCompare([]byte(in.Token), []byte(st.linkToken)) != 1 {
		fail(w, http.StatusForbidden, "This link does not work any more: each link works once. Press Enter in the terminal k15-studio runs in, and open the new link it prints.")
		return
	}
	st.linkToken = ""
	st.session = randHex(32)
	writeJSON(w, http.StatusOK, map[string]string{"session": st.session})
}

type Check struct {
	ID       string `json:"id"`
	Label    string `json:"label"`
	OK       bool   `json:"ok"`
	Optional bool   `json:"optional,omitempty"` // only some hosts need it
	Detail   string `json:"detail"`
	Hint     string `json:"hint,omitempty"`
}

// what each thing to do needs
var needs = map[string][]string{
	"x86/build":   {"x86sys"},
	"x86/publish": {"x86sys", "ssh"},
	"arm/build":   {"armsys"},
	"arm/deploy":  {"armsys", "ssh"},
	"rpi4/build":  {"armsys"},
}

func (st *Studio) checks() []Check {
	var c []Check
	add := func(id, label string, ok bool, detail, hint string) {
		c = append(c, Check{ID: id, Label: label, OK: ok, Detail: detail, Hint: hint})
	}
	// the systems, built into this program (no checkout, no assembler)
	if n, err := k15.X86Systems(); err != nil {
		add("x86sys", "k15 systems", false, err.Error(), "a k15-studio built from a whole checkout")
	} else {
		add("x86sys", "k15 systems", true, fmt.Sprintf("built in: %d, from k15 %s", n, k15.K15Commit), "")
	}
	if n, err := k15.ArmSystems(); err != nil {
		add("armsys", "k15-arm systems", false, err.Error(), "a k15-studio built from a whole checkout")
	} else {
		add("armsys", "k15-arm systems", true, fmt.Sprintf("built in: %d, from k15-arm %s", n, k15.ArmCommit), "")
	}
	tool := func(id, cmd, hint string, versionArgs ...string) {
		p, err := exec.LookPath(cmd)
		if err != nil {
			add(id, cmd, false, "not found", hint)
			return
		}
		detail := p
		if len(versionArgs) > 0 {
			if v := firstLine(run(2*time.Second, cmd, versionArgs...)); v != "" {
				detail = v
			}
		}
		add(id, cmd, true, detail, "")
	}
	tool("ssh", "ssh", sshHint())
	return c
}

// sshHint: where ssh comes from, on the system this runs on
func sshHint() string {
	switch runtime.GOOS {
	case "windows":
		return "Settings, System, Optional features: add “OpenSSH Client”"
	case "darwin":
		return "macOS comes with ssh, in /usr/bin: is that on your PATH?"
	}
	return "Install your system's OpenSSH client (Debian, Ubuntu: sudo apt install openssh-client; Fedora: sudo dnf install openssh-clients)"
}

func run(timeout time.Duration, name string, args ...string) string {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	out, _ := cmd.CombinedOutput()
	return strings.TrimSpace(string(out))
}

func firstLine(s string) string {
	l, _, _ := strings.Cut(s, "\n")
	return strings.TrimSpace(l)
}

func (st *Studio) saveDir() string {
	st.mu.Lock()
	d := st.settings.SaveDir
	st.mu.Unlock()
	if d != "" && isDir(d) {
		return d
	}
	home, _ := os.UserHomeDir()
	if dl := filepath.Join(home, "Downloads"); isDir(dl) {
		return dl
	}
	return home
}

func (st *Studio) apiState(w http.ResponseWriter, r *http.Request) {
	checks := st.checks()
	ok := map[string]bool{}
	for _, c := range checks {
		ok[c.ID] = c.OK
	}
	missing := map[string][]string{}
	for k, list := range needs {
		missing[k] = []string{}
		for _, id := range list {
			if !ok[id] {
				missing[k] = append(missing[k], id)
			}
		}
	}
	home, _ := os.UserHomeDir()
	st.mu.Lock()
	set := st.settings
	var job string
	if st.current != nil {
		job = st.current.ID
	}
	st.mu.Unlock()
	published := st.loadPublished()
	for i := range published { // (the file can have been changed by hand)
		published[i].Form = readForm(published[i].Form)
	}
	pis := st.loadPis()
	for i := range pis {
		pis[i].Form = readForm(pis[i].Form)
	}
	var form json.RawMessage
	if b, err := os.ReadFile(st.formPath()); err == nil {
		form = readForm(b)
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"settings": set, "data": st.data, "form": form, "home": home, "saveDir": st.saveDir(),
		"checks": checks, "missing": missing, "job": job, "published": published, "pis": pis, "tokens": st.tokenSources(),
		"firmware": map[string]any{"ready": st.firmwareReady(), "release": fwRelease, "commit": fwCommit},
	})
}

// apiForm keeps what the form last said (but what may hold a secret: see readForm), for the
// next start: the page's own storage is lost with the port, which is new every time
func (st *Studio) apiForm(w http.ResponseWriter, r *http.Request) {
	in, err := io.ReadAll(r.Body)
	if err != nil || !json.Valid(in) {
		fail(w, http.StatusBadRequest, "bad request")
		return
	}
	b := readForm(in)
	if len(b) > 64<<10 {
		fail(w, http.StatusRequestEntityTooLarge, "too much")
		return
	}
	if err := os.WriteFile(st.formPath(), b, 0o600); err != nil {
		fail(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

// apiBrowse: the folders (and, if asked, files) in a folder, for picking one
func (st *Studio) apiBrowse(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	p := q.Get("path")
	if p == "" {
		p, _ = os.UserHomeDir()
	}
	p = absPath(p)
	note := ""
	if _, err := os.Stat(p); errors.Is(err, fs.ErrNotExist) {
		note = p + " is not there: this is the nearest folder above it."
	}
	for !isDir(p) && filepath.Dir(p) != p {
		p = filepath.Dir(p)
	}
	ents, err := os.ReadDir(p)
	if errors.Is(err, fs.ErrPermission) {
		fail(w, http.StatusForbidden, "You may not look into "+p+" (permission denied).")
		return
	}
	if err != nil {
		fail(w, http.StatusBadRequest, p+" cannot be read: "+err.Error())
		return
	}
	type entry struct {
		Name string `json:"name"`
		Path string `json:"path"`
		Dir  bool   `json:"dir"`
	}
	var out []entry
	hidden := q.Get("hidden") == "1"
	withFiles := q.Get("files") == "1"
	for _, e := range ents {
		if !hidden && strings.HasPrefix(e.Name(), ".") {
			continue
		}
		full := filepath.Join(p, e.Name())
		dir := e.IsDir()
		if e.Type()&os.ModeSymlink != 0 {
			dir = isDir(full)
		}
		if dir || withFiles {
			out = append(out, entry{e.Name(), full, dir})
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Dir != out[j].Dir {
			return out[i].Dir
		}
		return strings.ToLower(out[i].Name) < strings.ToLower(out[j].Name)
	})
	parent := filepath.Dir(p)
	if parent == p {
		parent = ""
	}
	writeJSON(w, http.StatusOK, map[string]any{"path": p, "parent": parent, "entries": out, "note": note})
}

// apiSite: what a folder would make: how many files, how large, an index.html, a 404.html
func (st *Studio) apiSite(w http.ResponseWriter, r *http.Request) {
	p := absPath(r.URL.Query().Get("path"))
	real, err := filepath.EvalSymlinks(p)
	if err != nil || !isDir(real) {
		fail(w, http.StatusBadRequest, "That folder is not there.")
		return
	}
	s := siteSummary(r.Context(), real, 10*time.Second)
	writeJSON(w, http.StatusOK, map[string]any{
		"path": p, "files": s.files, "bytes": s.bytes, "more": s.more, "outside": s.outside,
		"index": isFile(filepath.Join(real, "index.html")), "notFound": isFile(filepath.Join(real, "404.html")),
		// (what is packed is a little more than the files: their headers, and the compressed
		// copies. Above the limit it cannot fit; near it, it may not)
		"limit": k15.MaxSite, "tooLarge": s.bytes > k15.MaxSite, "nearLimit": s.bytes > k15.MaxSite/10*9,
	})
}

type summary struct {
	files, bytes, outside int64
	more                  bool // not all of it was looked at (too many files, too long, or nobody waits)
}

// siteSummary: what of a folder is packed, as tools/pack.py walks it: hidden files and
// folders left out but .well-known; a link to a file followed (what it points at is packed,
// wherever that is: outside counts those that point out of the folder), a link to a folder
// not. It stops at 200,000 files, after the time given, and when ctx is done.
func siteSummary(ctx context.Context, root string, limit time.Duration) summary {
	var s summary
	end := time.Now().Add(limit)
	stop := errors.New("enough")
	n := 0
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if n++; n%256 == 0 && (ctx.Err() != nil || time.Now().After(end)) {
			return stop
		}
		if err != nil {
			return nil
		}
		name := d.Name()
		if path != root && strings.HasPrefix(name, ".") && name != ".well-known" {
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		switch t := d.Type(); {
		case t.IsRegular():
			if fi, err := d.Info(); err == nil {
				s.files++
				s.bytes += fi.Size()
			}
		case t&fs.ModeSymlink != 0:
			fi, err := os.Stat(path)
			if err != nil || !fi.Mode().IsRegular() {
				return nil
			}
			s.files++
			s.bytes += fi.Size()
			if target, err := filepath.EvalSymlinks(path); err != nil || !within(root, target) {
				s.outside++
			}
		}
		if s.files > 200000 {
			return stop
		}
		return nil
	})
	s.more = err == stop
	return s
}

// within: whether path is root or lies in it
func within(root, path string) bool {
	rel, err := filepath.Rel(root, path)
	return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

func (st *Studio) apiRun(w http.ResponseWriter, r *http.Request) {
	var f Form
	if err := readJSON(r, &f); err != nil {
		fail(w, http.StatusBadRequest, "bad request")
		return
	}
	st.mu.Lock()
	busy := st.current != nil && st.current.view(1<<30).State == "running"
	st.mu.Unlock()
	if busy {
		fail(w, http.StatusConflict, "Something is running: wait for it, or stop it.")
		return
	}
	j, errs := st.plan(&f)
	if errs != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"errors": errs})
		return
	}
	if f.Check {
		notes, asks := j.Notes, []Ask{}
		if p, ok := j.what.(*k15.Publish); ok {
			r := st.precheck(r.Context(), &f, p)
			if len(r.errs) > 0 {
				writeJSON(w, http.StatusBadRequest, map[string]any{"errors": r.errs})
				return
			}
			notes, asks = append(notes, r.notes...), append(asks, r.asks...)
		}
		if j.card != nil {
			notes = append(cardQuestion(*j.card), notes...)
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "title": j.Title, "notes": notes, "asks": asks})
		return
	}
	st.mu.Lock()
	if st.current != nil && st.current.view(1<<30).State == "running" {
		st.mu.Unlock()
		fail(w, http.StatusConflict, "Something is running: wait for it, or stop it.")
		return
	}
	st.seq++
	j.ID = strconv.Itoa(st.seq)
	j.state = "running"
	j.started = time.Now()
	st.jobs[j.ID] = j
	st.current = j
	st.mu.Unlock()
	go j.run()
	writeJSON(w, http.StatusOK, map[string]string{"job": j.ID})
}

func (st *Studio) job(id string) *Job {
	st.mu.Lock()
	defer st.mu.Unlock()
	return st.jobs[id]
}

func (st *Studio) apiJob(w http.ResponseWriter, r *http.Request) {
	j := st.job(r.URL.Query().Get("id"))
	if j == nil {
		fail(w, http.StatusNotFound, "no such job")
		return
	}
	since, _ := strconv.Atoi(r.URL.Query().Get("since"))
	writeJSON(w, http.StatusOK, j.view(since))
}

func (st *Studio) apiStop(w http.ResponseWriter, r *http.Request) {
	var in struct {
		ID string `json:"id"`
	}
	if err := readJSON(r, &in); err != nil {
		fail(w, http.StatusBadRequest, "bad request")
		return
	}
	j := st.job(in.ID)
	if j == nil {
		fail(w, http.StatusNotFound, "no such job")
		return
	}
	j.stop()
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

// apiClose: the page is done with a job that has ended (Back to the settings): it is not
// shown again when the page is loaded anew. (Its files stay where they were made.)
func (st *Studio) apiClose(w http.ResponseWriter, r *http.Request) {
	var in struct {
		ID string `json:"id"`
	}
	if err := readJSON(r, &in); err != nil {
		fail(w, http.StatusBadRequest, "bad request")
		return
	}
	st.mu.Lock()
	j := st.current
	st.mu.Unlock()
	if j == nil || j.ID != in.ID {
		writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
		return
	}
	if j.view(1<<30).State == "running" {
		fail(w, http.StatusConflict, "It is still running: stop it first.")
		return
	}
	st.mu.Lock()
	if st.current == j {
		st.current = nil
	}
	st.mu.Unlock()
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

// apiQuit: the program ends, as with Ctrl-C. While a job runs it does not, unless asked to
// stop that
func (st *Studio) apiQuit(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Stop bool `json:"stop"`
	}
	if err := readJSON(r, &in); err != nil {
		fail(w, http.StatusBadRequest, "bad request")
		return
	}
	st.mu.Lock()
	j := st.current
	st.mu.Unlock()
	if j != nil && j.view(1<<30).State == "running" && !in.Stop {
		writeJSON(w, http.StatusConflict, map[string]string{"error": strings.TrimSpace(j.Title + " is still running. " + j.Warning)})
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
	select {
	case st.quit <- struct{}{}:
	default: // (it is ending)
	}
}

// apiForget: a published site is no longer in the list (nothing is done to its server)
func (st *Studio) apiForget(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Name string `json:"name"`
	}
	if err := readJSON(r, &in); err != nil {
		fail(w, http.StatusBadRequest, "bad request")
		return
	}
	if err := st.keepPublished(in.Name, nil); err != nil {
		fail(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

// apiSave copies one of a job's files into a folder, for its owner's eyes only. Where the
// folder is not there, or has a file of that name (an older image: the wrong one is soon on
// the card), nothing is done and the answer says what to ask: "create" or "replace".
func (st *Studio) apiSave(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Job    string `json:"job"`
		Result int    `json:"result"`
		Dir    string `json:"dir"`
		Create bool   `json:"create"` // make the folder if it is not there
		Exists string `json:"exists"` // what to do with a file of that name: replace, keep (a new name), or ask
	}
	if err := readJSON(r, &in); err != nil {
		fail(w, http.StatusBadRequest, "bad request")
		return
	}
	j := st.job(in.Job)
	if j == nil {
		fail(w, http.StatusNotFound, "no such job")
		return
	}
	v := j.view(1 << 30)
	if v.State != "ok" || in.Result < 0 || in.Result >= len(v.Results) || v.Results[in.Result].Kind != "file" {
		fail(w, http.StatusBadRequest, "no such file")
		return
	}
	j.mu.Lock()
	res := j.out[in.Result]
	j.mu.Unlock()
	dir := absPath(strings.TrimSpace(in.Dir))
	if dir == "" {
		dir = st.saveDir()
	}
	ask := func(what, path, msg string) {
		writeJSON(w, http.StatusConflict, map[string]string{"ask": what, "path": path, "error": msg})
	}
	if fi, err := os.Stat(dir); err == nil && !fi.IsDir() {
		fail(w, http.StatusBadRequest, dir+" is a file, not a folder.")
		return
	} else if errors.Is(err, fs.ErrNotExist) && !in.Create {
		ask("create", dir, "There is no folder "+dir+".")
		return
	} else if errors.Is(err, fs.ErrNotExist) {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			fail(w, http.StatusBadRequest, "The folder could not be made: "+err.Error())
			return
		}
	} else if err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	dst := filepath.Join(dir, res.Name)
	var err error
	switch fi, serr := os.Lstat(dst); {
	case serr == nil && in.Exists == "replace" && !fi.Mode().IsRegular():
		fail(w, http.StatusBadRequest, dst+" is not a plain file: it is left as it is.")
		return
	case serr == nil && in.Exists == "replace":
		err = copyOver(res.path, dst)
	case serr == nil && in.Exists != "keep":
		ask("replace", dst, res.Name+" is in that folder already, from "+fi.ModTime().Format("2 January 2006, 15:04")+".")
		return
	default:
		dst, err = copyNew(res.path, dir, res.Name)
	}
	if err != nil {
		fail(w, http.StatusInternalServerError, err.Error())
		return
	}
	st.mu.Lock()
	st.saved[dst] = true
	if st.settings.SaveDir != dir {
		st.settings.SaveDir = dir
		st.saveSettings()
	}
	st.mu.Unlock()
	writeJSON(w, http.StatusOK, map[string]string{"path": dst, "dir": dir})
}

// copyOver puts a copy of src in the place of dst, whole or not at all
func copyOver(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	tmp, err := os.CreateTemp(filepath.Dir(dst), ".k15-studio-*.part") // (0600)
	if err != nil {
		return err
	}
	_, err = io.Copy(tmp, in)
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(tmp.Name(), dst)
	}
	if err != nil {
		os.Remove(tmp.Name())
	}
	return err
}

// copyNew puts a copy of src into dir, under a name nothing there has yet
func copyNew(src, dir, name string) (string, error) {
	in, err := os.Open(src)
	if err != nil {
		return "", err
	}
	defer in.Close()
	ext := filepath.Ext(name)
	base := strings.TrimSuffix(name, ext)
	for n := 0; n < 1000; n++ {
		cand := name
		if n > 0 {
			cand = fmt.Sprintf("%s-%d%s", base, n, ext)
		}
		dst := filepath.Join(dir, cand)
		out, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if errors.Is(err, os.ErrExist) {
			continue
		}
		if err != nil {
			return "", err
		}
		if _, err := io.Copy(out, in); err != nil {
			out.Close()
			os.Remove(dst)
			return "", err
		}
		if err := out.Close(); err != nil {
			os.Remove(dst)
			return "", err
		}
		return dst, nil
	}
	return "", errors.New("too many files of that name")
}

// apiReveal shows the folder of a file the studio saved, in the file manager
func (st *Studio) apiReveal(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Path string `json:"path"`
	}
	if err := readJSON(r, &in); err != nil {
		fail(w, http.StatusBadRequest, "bad request")
		return
	}
	st.mu.Lock()
	ok := st.saved[in.Path]
	st.mu.Unlock()
	if !ok {
		fail(w, http.StatusForbidden, "only what was saved here")
		return
	}
	if err := openInSystem(filepath.Dir(in.Path)); err != nil {
		fail(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}
