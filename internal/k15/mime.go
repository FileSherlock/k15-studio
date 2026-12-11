package k15

import (
	"bytes"
	"fmt"
	"os"
	"strings"
	"unicode"
	"unicode/utf8"
)

// What a file's type is, as tools/pack.py has it: its own table first (pack.go: types), then
// Python's mimetypes.guess_type after mimetypes.init([]). That is Python's table
// (mimedata.go) and, read over it, whichever of mimetypes.knownfiles this machine has
// (/etc/mime.types...): init([]) reads them all the same. So it is done here too, the same
// way, so that both give a site the same types on the same machine.

// knownFiles: Python's mimetypes.knownfiles, in its order
var knownFiles = []string{
	"/etc/mime.types", "/etc/httpd/mime.types", "/etc/httpd/conf/mime.types", "/etc/apache/mime.types",
	"/etc/apache2/mime.types", "/usr/local/etc/httpd/conf/mime.types", "/usr/local/lib/netscape/mime.types",
	"/usr/local/etc/httpd/conf/mime.types", "/usr/local/etc/mime.types",
}

type mimeDB struct {
	types     map[string]string
	encodings map[string]string
	suffixes  map[string]string
	read      []string // the files read over Python's table
}

// loadMime: Python's table, and over it the known files there are (mimetypes.init([]))
func loadMime(files []string) (*mimeDB, error) {
	db := &mimeDB{types: map[string]string{}, encodings: pyEncodings, suffixes: pySuffixes}
	for k, v := range pyTypes {
		db.types[k] = v
	}
	for _, f := range files {
		fi, err := os.Stat(f)
		if err != nil || !fi.Mode().IsRegular() { // (os.path.isfile)
			continue
		}
		data, err := os.ReadFile(f)
		if err != nil {
			return nil, err
		}
		if !utf8.Valid(data) {
			return nil, fmt.Errorf("%s is not UTF-8 (Python's mimetypes reads it as UTF-8, and fails)", f)
		}
		db.readTypes(string(data))
		db.read = append(db.read, f)
	}
	return db, nil
}

// readTypes: MimeTypes.readfp, which reads lines as Python's text files are (\n, \r\n, \r)
func (db *mimeDB) readTypes(text string) {
	text = strings.ReplaceAll(text, "\r\n", "\n")
	text = strings.ReplaceAll(text, "\r", "\n")
	for _, line := range strings.Split(text, "\n") {
		words := strings.FieldsFunc(line, pySpace)
		for i, w := range words {
			if w[0] == '#' {
				words = words[:i]
				break
			}
		}
		if len(words) == 0 {
			continue
		}
		for _, suff := range words[1:] {
			db.types["."+suff] = words[0]
		}
	}
}

// guessType: mimetypes.guess_type(url)[0], strict (the empty string where Python says None)
func (db *mimeDB) guessType(url string) (string, error) {
	scheme, path, err := pyURLPath(url)
	if err != nil {
		return "", err
	}
	if len(scheme) <= 1 {
		return db.guessFileType(url), nil // (posixpath.splitdrive does nothing)
	}
	if scheme == "data" {
		comma := strings.IndexByte(path, ',')
		if comma < 0 {
			return "", nil
		}
		typ := path[:comma]
		if semi := strings.IndexByte(path[:comma], ';'); semi >= 0 {
			typ = path[:semi]
		}
		if strings.Contains(typ, "=") || !strings.Contains(typ, "/") {
			typ = "text/plain"
		}
		return typ, nil
	}
	return db.guessFileType(path), nil
}

// guessFileType: MimeTypes._guess_file_type, strict
func (db *mimeDB) guessFileType(path string) string {
	base, ext := splitext(path)
	for {
		s, ok := db.suffixes[pyLower(ext)]
		if !ok {
			break
		}
		base, ext = splitext(base + s)
	}
	if _, ok := db.encodings[ext]; ok {
		base, ext = splitext(base)
	}
	return db.types[pyLower(ext)]
}

// pyURLPath: urllib.parse.urlparse(url)'s scheme and path
func pyURLPath(url string) (scheme, path string, err error) {
	u := strings.TrimLeftFunc(url, func(r rune) bool { return r <= ' ' })
	u = strings.NewReplacer("\t", "", "\r", "", "\n", "").Replace(u)
	if i := strings.IndexByte(u, ':'); i > 0 && u[0] < 0x80 && isASCIILetter(u[0]) {
		ok := true
		for _, c := range []byte(u[:i]) {
			if !isASCIILetter(c) && !('0' <= c && c <= '9') && c != '+' && c != '-' && c != '.' {
				ok = false
				break
			}
		}
		if ok {
			scheme, u = strings.ToLower(u[:i]), u[i+1:]
		}
	}
	if strings.HasPrefix(u, "//") {
		delim := len(u)
		for _, c := range "/?#" {
			if w := strings.IndexRune(u[2:], c); w >= 0 && w+2 < delim {
				delim = w + 2
			}
		}
		netloc := u[2:delim]
		if strings.Contains(netloc, "[") != strings.Contains(netloc, "]") {
			return "", "", fmt.Errorf("%q: Invalid IPv6 URL (Python's urlparse refuses it)", url)
		}
		if strings.Contains(netloc, "[") || !isASCII(netloc) {
			return "", "", fmt.Errorf("%q: a path that Python reads as a URL with a host in it", url)
		}
		u = u[delim:]
	}
	if i := strings.IndexByte(u, '#'); i >= 0 {
		u = u[:i]
	}
	if i := strings.IndexByte(u, '?'); i >= 0 {
		u = u[:i]
	}
	if usesParams[scheme] && strings.Contains(u, ";") {
		if strings.Contains(u, "/") {
			if i := strings.IndexByte(u[strings.LastIndexByte(u, '/'):], ';'); i >= 0 {
				u = u[:strings.LastIndexByte(u, '/')+i]
			}
		} else {
			u = u[:strings.IndexByte(u, ';')]
		}
	}
	return scheme, u, nil
}

var usesParams = map[string]bool{"": true, "ftp": true, "hdl": true, "prospero": true, "http": true, "imap": true,
	"https": true, "shttp": true, "rtsp": true, "rtsps": true, "rtspu": true, "sip": true, "sips": true, "mms": true,
	"sftp": true, "tel": true}

func isASCIILetter(c byte) bool { return 'a' <= c|0x20 && c|0x20 <= 'z' }

func isASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			return false
		}
	}
	return true
}

// splitext: posixpath.splitext
func splitext(p string) (string, string) {
	sep := strings.LastIndexByte(p, '/')
	dot := strings.LastIndexByte(p, '.')
	if dot > sep {
		for i := sep + 1; i < dot; i++ {
			if p[i] != '.' {
				return p[:dot], p[dot:]
			}
		}
	}
	return p, ""
}

// pySpace: what Python's str.split() and str.strip() take for white space
func pySpace(r rune) bool {
	return unicode.IsSpace(r) || 0x1c <= r && r <= 0x1f
}

func pyStrip(s string) string { return strings.TrimFunc(s, pySpace) }

// pyLower: Python's str.lower(), which lowers İ to two characters, and Σ at a word's end to ς
func pyLower(s string) string {
	if isASCII(s) {
		return strings.ToLower(s)
	}
	rs := []rune(s)
	var b strings.Builder
	for i, r := range rs {
		switch {
		case r == 'İ':
			b.WriteString("i̇")
		case r == 'Σ' && finalSigma(rs, i):
			b.WriteRune('ς')
		default:
			b.WriteRune(unicode.ToLower(r))
		}
	}
	return b.String()
}

// finalSigma: a cased letter before it (case-ignorable ones between), and none after it
func finalSigma(rs []rune, i int) bool {
	cased := func(r rune) bool { return unicode.IsUpper(r) || unicode.IsLower(r) || unicode.IsTitle(r) }
	ignorable := func(r rune) bool {
		return unicode.In(r, unicode.Mn, unicode.Me, unicode.Cf, unicode.Lm, unicode.Sk) || r == '\'' || r == '.' || r == ':'
	}
	j := i - 1
	for j >= 0 && ignorable(rs[j]) {
		j--
	}
	if j < 0 || !cased(rs[j]) {
		return false
	}
	j = i + 1
	for j < len(rs) && ignorable(rs[j]) {
		j++
	}
	return j == len(rs) || !cased(rs[j])
}

// pyQuote: urllib.parse.quote(s, safe) of a string, which is UTF-8 first
func pyQuote(s, safe string) string {
	var b bytes.Buffer
	for _, c := range []byte(s) {
		if isASCIILetter(c) || '0' <= c && c <= '9' || strings.IndexByte("_.-~", c) >= 0 || strings.IndexByte(safe, c) >= 0 {
			b.WriteByte(c)
		} else {
			fmt.Fprintf(&b, "%%%02X", c)
		}
	}
	return b.String()
}
