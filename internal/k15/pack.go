package k15

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"unicode/utf8"

	"github.com/FileSherlock/k15-studio/internal/zlib9"
	"github.com/andybalholm/brotli"
)

// Pack: k15's tools/pack.py SITE OUT, the same bytes: the folder of files becomes what the
// image serves (OUT/site.bin, site.inc, page80.bin, site.json). Every file is the complete
// HTTP response it is sent as, in up to three forms (as it is, gzip, brotli) and their
// "not modified" answers; a hash table finds them by path. pack.py says the rest.

// PackOptions: what pack.py takes from the environment
type PackOptions struct {
	P80      string // page (pack.py's default) or redirect
	Cache    string // CACHE: seconds a browser may keep a file; "" for no such header (make's default is 600)
	HSTS     string // seconds, or ""
	Headers  string // HEADERS: lines, separated by newlines or by ";;"
	Compress bool   // COMPRESS != "0"
	Mon      bool   // MON == "1" (with P80 redirect): port 80's answer gets a body, monLine
}

// monLine: MON=1: what port 80's answer ends with, "k15 ", 128 zeros and a newline, for a
// system that writes what the machine is doing there (k15-arm's MON=1: its src/mon.s)
var monLine = "k15 " + strings.Repeat("0", 128) + "\n"

var types = map[string]string{
	".html": "text/html; charset=utf-8", ".htm": "text/html; charset=utf-8",
	".css": "text/css; charset=utf-8", ".js": "text/javascript; charset=utf-8",
	".mjs": "text/javascript; charset=utf-8", ".json": "application/json",
	".txt": "text/plain; charset=utf-8", ".md": "text/plain; charset=utf-8",
	".xml": "application/xml", ".svg": "image/svg+xml", ".png": "image/png",
	".jpg": "image/jpeg", ".jpeg": "image/jpeg", ".gif": "image/gif", ".webp": "image/webp",
	".avif": "image/avif", ".ico": "image/x-icon", ".woff2": "font/woff2", ".woff": "font/woff",
	".ttf": "font/ttf", ".pdf": "application/pdf", ".wasm": "application/wasm",
	".webmanifest": "application/manifest+json", ".mp4": "video/mp4", ".webm": "video/webm",
	".mp3": "audio/mpeg", ".zip": "application/zip", ".gz": "application/gzip",
}

const (
	maxFile  = 1 << 30   // a response's bytes on the wire are counted in 31 bits
	MaxSite  = 768 << 20 // the image, and all that boot puts behind it, lies in the first GiB
	obMax    = 0x40000   // where the answer to one packet is built: port 80's has to fit
	record   = 1418      // a response's bytes in a record, where a segment is 1440 bytes
	etagLen  = 18        // the ETag, quotes and all
	notModif = "HTTP/1.1 304 Not Modified\r\nETag: "
	etagAt   = len(notModif)
	urlSafe  = "/~!$&'()*+,;=:@-._"
)

// packed: compressed as they are: not tried
var packed = map[string]bool{".png": true, ".jpg": true, ".jpeg": true, ".gif": true, ".webp": true, ".avif": true,
	".woff": true, ".woff2": true, ".mp4": true, ".webm": true, ".mp3": true, ".zip": true, ".gz": true, ".br": true,
	".zst": true, ".xz": true, ".bz2": true, ".7z": true}

// Brotli: brotli.compress(data, quality=11) (window 2^22, generic mode), as the C library
// 1.2.0 makes it (internal/zlib9's tests say so of gzip, pack_test.go of this)
func Brotli(data []byte) []byte {
	out, _ := brotliContext(context.Background(), data)
	return out
}

// brotliContext: Brotli, given up when ctx is done (fed a MiB at a time, which makes the
// same bytes)
func brotliContext(ctx context.Context, data []byte) ([]byte, error) {
	var b bytes.Buffer
	w := brotli.NewWriterOptions(&b, brotli.WriterOptions{Quality: 11, LGWin: 22})
	for len(data) > 0 {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		n := min(len(data), 1<<20)
		w.Write(data[:n])
		data = data[n:]
	}
	w.Close()
	return b.Bytes(), ctx.Err()
}

type response struct {
	head, body []byte
	flags      uint32
}

type respKey struct {
	head, body string
	flags      uint32
}

type groupKey struct {
	ctype string
	sum   [32]byte
}

// a file's compressed forms, made before they are needed: tried, kept (gzip, then brotli)
type forms struct {
	gz, br []byte
}

type packer struct {
	opt          PackOptions
	common       [][]byte // Server: k15, Cache-Control, HSTS, nosniff, HEADERS
	kept, strict [][]byte
	responses    []response
	index        map[respKey]int
	groups       map[groupKey]int
	formInfo     map[int]jsonObj
	compressed   map[groupKey]*forms
	saved        [3]int
	pathKeys     []string // paths, in the order they were first set (a Python dict's)
	paths        map[string]int
	mime         *mimeDB
	files        []string
}

func joinLines(lines [][]byte) []byte { return bytes.Join(lines, []byte("\r\n")) }

func (p *packer) response(status string, headers [][]byte, body []byte) []byte {
	all := append([][]byte{[]byte("HTTP/1.1 " + status)}, headers...)
	all = append(all, []byte("Content-Length: "+strconv.Itoa(len(body))))
	return append(joinLines(all), "\r\n\r\n"...)
}

func (p *packer) page(status, ctype string, body []byte, more ...[]byte) []byte {
	h := [][]byte{[]byte("Server: k15"), []byte("Content-Type: " + ctype)}
	h = append(h, p.common[1:]...)
	return p.response(status, append(h, more...), body)
}

func (p *packer) add(head, body []byte, flags uint32) int {
	k := respKey{string(head), string(body), flags}
	if n, ok := p.index[k]; ok {
		return n
	}
	p.index[k] = len(p.responses)
	p.responses = append(p.responses, response{head, body, flags})
	return len(p.responses) - 1
}

func (p *packer) setPath(path string, n int, onlyNew bool) {
	if _, ok := p.paths[path]; ok {
		if !onlyNew {
			p.paths[path] = n
		}
		return
	}
	p.pathKeys = append(p.pathKeys, path)
	p.paths[path] = n
}

func records(head, body []byte) int { return (len(head) + len(body) + record - 1) / record }

func hexSum(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

// tryForms: whether a file is to be tried compressed at all
func (p *packer) tryForms(rel, ctype string, body []byte) bool {
	_, ext := splitext(rel)
	return p.opt.Compress && !packed[pyLower(ext)] && records(p.page("200 OK", ctype, body), body) > 1
}

// makeForms: gzip, and brotli if gzip is worth it (pack.py's add_file, the part that takes
// time); nil when ctx is done
func (p *packer) makeForms(ctx context.Context, ctype string, body []byte) *forms {
	f := &forms{}
	gz, err := zlib9.GzipContext(ctx, body)
	if err != nil {
		return nil
	}
	plain := p.page("200 OK", ctype, body)
	if 10*len(gz) <= 9*len(body) && records(p.page("200 OK", ctype, gz, []byte("Content-Encoding: gzip"),
		[]byte("Vary: Accept-Encoding"), []byte("ETag: "+strings.Repeat("x", etagLen))), gz) < records(plain, body) {
		f.gz = gz
		br, err := brotliContext(ctx, body)
		if err != nil {
			return nil
		}
		if len(br) < len(gz) {
			f.br = br
		}
	}
	return f
}

func (p *packer) addFile(rel, ctype string, body []byte, key groupKey) int {
	if n, ok := p.groups[key]; ok {
		return n
	}
	type form struct {
		coding string
		data   []byte
	}
	var made []form
	if f := p.compressed[key]; f != nil {
		if f.gz != nil {
			made = append(made, form{"gzip", f.gz})
			if f.br != nil {
				made = append(made, form{"br", f.br})
			}
		}
	}
	var vary [][]byte
	if len(made) > 0 {
		vary = [][]byte{[]byte("Vary: Accept-Encoding")}
	}
	var entries []response
	info := jsonObj{}
	for _, fm := range append([]form{{"", body}}, made...) {
		var more [][]byte
		if fm.coding != "" {
			more = append(more, []byte("Content-Encoding: "+fm.coding))
		}
		more = append(more, vary...)
		head := p.page("200 OK", ctype, fm.data, more...)
		sum := sha256.Sum256(append(append([]byte(nil), head...), fm.data...))
		etag := `"` + hex.EncodeToString(sum[:])[:etagLen-2] + `"`
		nm := append([]byte(notModif+etag+"\r\n"), joinLines(append(append([][]byte(nil), p.common...), vary...))...)
		nm = append(nm, "\r\n\r\n"...)
		if len(made) > 0 || len(body) > len(nm) {
			head = p.page("200 OK", ctype, fm.data, append(more, []byte("ETag: "+etag))...)
			entries = append(entries, response{head, fm.data, 8}, response{nm, nil, 0})
			name := fm.coding
			if name == "" {
				name = "plain"
			}
			info = append(info, jsonKV{name, jsonObj{{"head", latin1(head)}, {"length", len(fm.data)},
				{"sha256", hexSum(fm.data)}, {"etag", etag}, {"not_modified", latin1(nm)}}})
		} else {
			entries = append(entries, response{head, fm.data, 0})
		}
	}
	if len(made) > 0 {
		entries[0].flags |= 2
	}
	if len(made) > 1 {
		entries[0].flags |= 4
	}
	n := len(p.responses)
	p.responses = append(p.responses, entries...)
	p.groups[key] = n
	p.formInfo[n] = info
	if len(made) > 0 {
		p.saved[0]++
		p.saved[1] += len(body)
		p.saved[2] += len(made[len(made)-1].data)
	}
	return n
}

func latin1(b []byte) string {
	r := make([]rune, len(b))
	for i, c := range b {
		r[i] = rune(c)
	}
	return string(r)
}

// walk: the files under site as os.walk has them, top down, sorted, without what begins
// with a dot (but .well-known); not into links to folders
func walk(site string) ([]string, error) {
	var out []string
	var visit func(dir, rel string) error
	visit = func(dir, rel string) error {
		entries, err := os.ReadDir(dir)
		if err != nil {
			return nil // (os.walk passes over a folder it cannot read)
		}
		var dirs, names []string
		for _, e := range entries {
			isDir := e.IsDir()
			if e.Type()&os.ModeSymlink != 0 {
				fi, err := os.Stat(filepath.Join(dir, e.Name()))
				isDir = err == nil && fi.IsDir()
			}
			if isDir {
				if !strings.HasPrefix(e.Name(), ".") || e.Name() == ".well-known" {
					dirs = append(dirs, e.Name())
				}
			} else if !strings.HasPrefix(e.Name(), ".") {
				names = append(names, e.Name())
			}
		}
		sort.Strings(dirs)
		sort.Strings(names)
		for _, n := range names {
			out = append(out, rel+n)
		}
		for _, d := range dirs {
			full := filepath.Join(dir, d)
			if fi, err := os.Lstat(full); err == nil && fi.Mode()&os.ModeSymlink != 0 {
				continue
			}
			if err := visit(full, rel+d+"/"); err != nil {
				return err
			}
		}
		return nil
	}
	return out, visit(site, "")
}

func (p *packer) contentType(rel string) (string, error) {
	_, ext := splitext(rel)
	if t, ok := types[pyLower(ext)]; ok {
		return t, nil
	}
	t, err := p.mime.guessType(rel)
	if t == "" && err == nil {
		t = "application/octet-stream"
	}
	return t, err
}

// Pack packs site into out, and says what it made (pack.py's last line)
// (ctx: what stops it)
func Pack(ctx context.Context, site, out string, opt PackOptions) (string, error) {
	db := loadMime()
	p := &packer{opt: opt, index: map[respKey]int{}, groups: map[groupKey]int{}, formInfo: map[int]jsonObj{},
		compressed: map[groupKey]*forms{}, paths: map[string]int{}, mime: db}
	p.common = [][]byte{[]byte("Server: k15")}
	for _, v := range []struct{ val, name string }{{opt.Cache, "Cache-Control: max-age="}, {opt.HSTS, "Strict-Transport-Security: max-age="}} {
		if v.val == "" {
			continue
		}
		n, err := strconv.ParseUint(v.val, 10, 63)
		if err != nil {
			return "", fmt.Errorf("pack: %q is not a number of seconds", v.val)
		}
		p.common = append(p.common, []byte(v.name+strconv.FormatUint(n, 10)))
	}
	p.common = append(p.common, []byte("X-Content-Type-Options: nosniff"))
	if !utf8.ValidString(opt.Headers) {
		return "", errors.New("pack: HEADERS is not UTF-8")
	}
	for _, line := range strings.Split(strings.ReplaceAll(opt.Headers, ";;", "\n"), "\n") {
		if l := pyStrip(line); l != "" {
			p.common = append(p.common, []byte(l))
		}
	}
	for _, h := range p.common[1:] {
		if !bytes.HasPrefix(h, []byte("Cache-Control:")) {
			p.kept = append(p.kept, h)
		}
	}
	for _, h := range p.common {
		if bytes.HasPrefix(h, []byte("Strict-Transport-Security:")) {
			p.strict = append(p.strict, h)
		}
	}
	p.add(nil, nil, 0) // number 0: nothing (what a connection has in hand before its first request)

	rels, err := walk(site)
	if err != nil {
		return "", err
	}
	p.files = rels

	// the files, read; their forms, made side by side (each group's first file says whether
	// it is tried, as in pack.py, where that file is the one that makes the group)
	type file struct {
		rel, ctype string
		body       []byte
		key        groupKey
	}
	files := make([]file, len(rels))
	var todo []groupKey
	seen := map[groupKey]bool{}
	for i, rel := range rels {
		if err := ctx.Err(); err != nil {
			return "", err
		}
		if !utf8.ValidString(rel) {
			return "", fmt.Errorf("pack: a file's name is not UTF-8 (pack.py cannot quote it): %q", rel)
		}
		path := filepath.Join(site, filepath.FromSlash(rel))
		fi, err := os.Stat(path)
		if err != nil {
			return "", err
		}
		if !fi.Mode().IsRegular() {
			return "", fmt.Errorf("pack: %s is not a file", rel)
		}
		if fi.Size() >= maxFile {
			return "", fmt.Errorf("pack: %s is too large (the limit is 1 GiB)", rel)
		}
		body, err := os.ReadFile(path)
		if err != nil {
			return "", err
		}
		if len(body) >= maxFile {
			return "", fmt.Errorf("pack: %s is too large (the limit is 1 GiB)", rel)
		}
		ctype, err := p.contentType(rel)
		if err != nil {
			return "", err
		}
		key := groupKey{ctype, sha256.Sum256(body)}
		files[i] = file{rel, ctype, body, key}
		if !seen[key] {
			seen[key] = true
			if p.tryForms(rel, ctype, body) {
				p.compressed[key] = &forms{}
				todo = append(todo, key)
			}
		}
	}
	bodies := map[groupKey][]byte{}
	for _, f := range files {
		if _, ok := p.compressed[f.key]; ok && bodies[f.key] == nil {
			bodies[f.key] = f.body
		}
	}
	work := make(chan groupKey)
	var wg sync.WaitGroup
	var mu sync.Mutex
	for range max(1, runtime.NumCPU()) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for k := range work {
				f := p.makeForms(ctx, k.ctype, bodies[k])
				mu.Lock()
				p.compressed[k] = f
				mu.Unlock()
			}
		}()
	}
	for _, k := range todo {
		if ctx.Err() != nil {
			break
		}
		work <- k
	}
	close(work)
	wg.Wait()
	if err := ctx.Err(); err != nil {
		return "", err
	}

	var front, notFound *file
	for i := range files {
		f := &files[i]
		url := "/" + pyQuote(f.rel, urlSafe)
		n := p.addFile(f.rel, f.ctype, f.body, f.key)
		p.setPath(url, n, false)
		if f.rel == "index.html" {
			front = f
		}
		if f.rel == "404.html" {
			notFound = f
		}
		if f.rel == "index.html" || strings.HasSuffix(f.rel, "/index.html") {
			folder := url[:len(url)-len("index.html")]
			p.setPath(folder, n, false)
			if folder != "/" {
				head := p.response("301 Moved Permanently", append([][]byte{[]byte("Server: k15"), []byte("Location: " + folder)}, p.strict...), nil)
				p.setPath(folder[:len(folder)-1], p.add(head, nil, 0), true)
			}
		}
	}
	ctype, body := "text/plain; charset=utf-8", []byte("404 Not Found\n")
	if notFound != nil {
		ctype, body = notFound.ctype, notFound.body
	}
	a404 := p.add(p.response("404 Not Found", append([][]byte{[]byte("Server: k15"), []byte("Content-Type: " + ctype)}, p.kept...), body), body, 0)
	a405 := p.add(p.response("405 Method Not Allowed", append([][]byte{[]byte("Server: k15"), []byte("Allow: GET, HEAD"), []byte("Connection: close")}, p.strict...), nil), nil, 1)
	a400 := p.add(p.response("400 Bad Request", append([][]byte{[]byte("Server: k15"), []byte("Connection: close")}, p.strict...), nil), nil, 1)

	// port 80: one response for every request
	name := ""
	if b, err := os.ReadFile(filepath.Join(out, "name")); err == nil {
		name = pyStrip(string(b))
	}
	if opt.Mon && opt.P80 != "redirect" {
		return "", errors.New("pack: MON=1 goes with P80=redirect: the machine's numbers take the end of what port 80 says")
	}
	var p80 []byte
	switch {
	case opt.P80 == "redirect":
		host := name
		if strings.Contains(name, ":") {
			host = "[" + name + "]"
		}
		var body []byte
		if opt.Mon {
			body = []byte(monLine)
		}
		p80 = append(p.response("301 Moved Permanently", [][]byte{[]byte("Server: k15"), []byte("Location: https://" + host + "/")}, body), body...)
	case front != nil:
		p80 = append(p.page("200 OK", front.ctype, front.body), front.body...)
	default:
		r := p.responses[a404]
		p80 = append(append([]byte(nil), r.head...), r.body...)
	}

	// the layout
	if len(p.responses) > 0x7FFF {
		return "", errors.New("pack: more than 32,767 different responses")
	}
	slots := 2
	for slots < 2*len(p.paths) {
		slots *= 2
	}
	at := slots * 8
	recsAt := at + 16*len(p.responses)
	sorted := append([]string(nil), p.pathKeys...)
	sort.Strings(sorted)
	var recs []byte
	recOff := map[string]int{}
	for _, path := range sorted {
		if len(path) > 0xFFFF {
			return "", errors.New("pack: a path of over 64 KB")
		}
		recOff[path] = recsAt + len(recs)
		recs = binary.LittleEndian.AppendUint16(recs, uint16(p.paths[path]))
		recs = binary.LittleEndian.AppendUint16(recs, uint16(len(path)))
		recs = append(recs, path...)
	}
	blobsAt := recsAt + len(recs)
	size := blobsAt + len(p80)
	for _, r := range p.responses {
		size += len(r.head) + len(r.body)
	}
	if size > MaxSite {
		return "", fmt.Errorf("pack: the site is %d MiB; the limit is %d MiB", size>>20, MaxSite>>20)
	}
	data := make([]byte, 0, size)
	hashed := make([][2]uint32, slots)
	for _, path := range sorted {
		h := fnv(path)
		i := h & uint32(slots-1)
		for hashed[i][1] != 0 {
			i = (i + 1) & uint32(slots-1)
		}
		hashed[i] = [2]uint32{h, uint32(recOff[path])}
	}
	for _, s := range hashed {
		data = binary.LittleEndian.AppendUint32(data, s[0])
		data = binary.LittleEndian.AppendUint32(data, s[1])
	}
	off := blobsAt
	for _, r := range p.responses {
		data = binary.LittleEndian.AppendUint32(data, uint32(off))
		data = binary.LittleEndian.AppendUint32(data, uint32(len(r.head)+len(r.body)))
		data = binary.LittleEndian.AppendUint32(data, uint32(len(r.head)))
		data = binary.LittleEndian.AppendUint32(data, r.flags)
		off += len(r.head) + len(r.body)
	}
	data = append(data, recs...)
	for _, r := range p.responses {
		data = append(append(data, r.head...), r.body...)
	}
	p80At := len(data)
	data = append(data, p80...)
	// (as pack.py: up to obMax. An ARM image takes one byte less: MkImage says so)
	if len(p80) > obMax {
		return "", fmt.Errorf("pack: what port 80 says is %d KiB, and the answer to a packet is built in %d KiB: it would never be said (P80=redirect, or a smaller page)", len(p80)>>10, obMax>>10)
	}

	inc := fmt.Sprintf("; generated by tools/pack.py: what os.asm needs to know of site.bin\n%%assign SITE_LEN %d\n"+
		"PT_MASK equ %d\nAT_OFF equ %d\nA_404 equ %d\nA_405 equ %d\nA_400 equ %d\n"+
		"P80_OFF equ %d\nP80_LEN equ %d\nETAG_AT equ %d\nETAG_LEN equ %d\n",
		len(data), slots-1, at, a404, a405, a400, p80At, len(p80), etagAt, etagLen)

	want := jsonObj{}
	for _, path := range p.pathKeys {
		n := p.paths[path]
		r := p.responses[n]
		status, _ := strconv.Atoi(strings.Fields(string(r.head))[1])
		o := jsonObj{{"status", status}, {"head", latin1(r.head)}, {"length", len(r.body)}, {"sha256", hexSum(r.body)}}
		if f := p.formInfo[n]; len(f) > 0 {
			o = append(o, jsonKV{"forms", f})
		}
		want = append(want, jsonKV{path, o})
	}
	r404 := p.responses[a404]
	meta := jsonObj{{"paths", want},
		{"not_found", jsonObj{{"head", latin1(r404.head)}, {"length", len(r404.body)}, {"sha256", hexSum(r404.body)}}},
		{"not_allowed", latin1(p.responses[a405].head)}, {"bad_request", latin1(p.responses[a400].head)},
		{"files", len(rels)}, {"bytes", len(data)}}

	for _, w := range []struct {
		name string
		data []byte
	}{{"site.bin", data}, {"site.inc", []byte(inc)}, {"page80.bin", p80}, {"site.json", []byte(meta.encode())}} {
		if err := os.WriteFile(filepath.Join(out, w.name), w.data, 0o666); err != nil {
			return "", err
		}
	}
	note := ""
	if p.saved[0] > 0 {
		note = fmt.Sprintf("; %d of the files also compressed (%d bytes as %d)", p.saved[0], p.saved[1], p.saved[2])
	}
	return fmt.Sprintf("site: %d files, %d paths, %d bytes%s", len(rels), len(p.paths), len(data), note), nil
}

func fnv(path string) uint32 {
	h := uint32(0x811C9DC5)
	for i := 0; i < len(path); i++ {
		h = (h ^ uint32(path[i])) * 0x01000193
	}
	return h
}
