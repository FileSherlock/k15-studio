package k15

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Gen: k15's tools/gen.py OUT, the same files of an image's (its public part, the curve
// programs a system is assembled with, is in the systems built in): the certificate chain
// as the TLS message the server sends (gen.inc, conf.inc), and what boot reads, the private
// key among it (regs.inc: SECRET; an image takes the key from it); ca.pem (what clients must
// trust, if the CA is a private one) and name. If certDir has no key and certificate, the
// private CA and the smallest leaf are made first, as gen.py's make_identity makes them.

func bigHex(s string) *big.Int {
	n, ok := new(big.Int).SetString(s, 16)
	if !ok {
		panic(s)
	}
	return n
}

// tools/ec.py's numbers
var (
	bigR    = new(big.Int).Lsh(big.NewInt(1), 256)
	p256    = bigHex("FFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF")
	n256    = bigHex("FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551")
	b256    = bigHex("5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B")
	gx256   = bigHex("6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296")
	gy256   = bigHex("4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5")
	p25519  = new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 255), big.NewInt(19))
	d25519  = mod(new(big.Int).Mul(big.NewInt(-121665), inv(big.NewInt(121666), p25519)), p25519)
	by25519 = mod(new(big.Int).Mul(big.NewInt(4), inv(big.NewInt(5), p25519)), p25519)
	bx25519 = bigHex("216936D3CD6E53FEC0A4E231FDD6DC5C692CC7609525A7B2C9562D608F25D51A")
	// FN256.minv: -1/n mod 2^64
	minv256 = mod(new(big.Int).Neg(inv(n256, new(big.Int).Lsh(big.NewInt(1), 64))), new(big.Int).Lsh(big.NewInt(1), 64))
)

func mod(a, m *big.Int) *big.Int { return new(big.Int).Mod(a, m) }
func inv(a, m *big.Int) *big.Int { return new(big.Int).ModInverse(mod(a, m), m) }
func mul(a, b *big.Int) *big.Int { return new(big.Int).Mul(a, b) }

// le: v.to_bytes(n, "little")
func le(v *big.Int, n int) []byte {
	b := v.FillBytes(make([]byte, n))
	for i, j := 0, n-1; i < j; i, j = i+1, j-1 {
		b[i], b[j] = b[j], b[i]
	}
	return b
}

func tlv(tag byte, body ...[]byte) []byte {
	b := bytes.Join(body, nil)
	n := len(b)
	var ln []byte
	if n < 128 {
		ln = []byte{byte(n)}
	} else {
		bb := big.NewInt(int64(n)).Bytes()
		ln = append([]byte{0x80 | byte(len(bb))}, bb...)
	}
	return append(append([]byte{tag}, ln...), b...)
}

// put: a file; one that holds the private key for its owner's eyes only
func put(path string, data []byte, secret bool) error {
	perm := os.FileMode(0o666)
	if secret {
		perm = 0o600
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, perm)
	if err != nil {
		return err
	}
	if secret {
		if err := f.Chmod(0o600); err != nil {
			f.Close()
			return err
		}
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

// points of P-256 in affine coordinates (nil: infinity), as gen.py adds them
type point struct{ x, y *big.Int }

func ecAdd(p, q *point) *point {
	if p == nil {
		return q
	}
	if q == nil {
		return p
	}
	var lam *big.Int
	if p.x.Cmp(q.x) == 0 {
		if mod(new(big.Int).Add(p.y, q.y), p256).Sign() == 0 {
			return nil
		}
		num := new(big.Int).Sub(mul(big.NewInt(3), mul(p.x, p.x)), big.NewInt(3))
		lam = mod(mul(num, inv(mul(big.NewInt(2), p.y), p256)), p256)
	} else {
		lam = mod(mul(new(big.Int).Sub(q.y, p.y), inv(new(big.Int).Sub(q.x, p.x), p256)), p256)
	}
	x := mod(new(big.Int).Sub(new(big.Int).Sub(mul(lam, lam), p.x), q.x), p256)
	y := mod(new(big.Int).Sub(mul(lam, new(big.Int).Sub(p.x, x)), p.y), p256)
	return &point{x, y}
}

func ecMul(k *big.Int, p *point) *point {
	var acc *point
	k = new(big.Int).Set(k)
	for k.Sign() > 0 {
		if k.Bit(0) == 1 {
			acc = ecAdd(acc, p)
		}
		p = ecAdd(p, p)
		k.Rsh(k, 1)
	}
	return acc
}

var (
	ecdsaSHA256 = tlv(0x30, tlv(0x06, mustHex("2a8648ce3d040302")))
	ecP256      = tlv(0x30, tlv(0x06, mustHex("2a8648ce3d0201")), tlv(0x06, mustHex("2a8648ce3d030107")))
	validity    = tlv(0x30, tlv(0x17, []byte("260101000000Z")), tlv(0x17, []byte("491231000000Z")))
)

func mustHex(s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		panic(err)
	}
	return b
}

func generalName(name string) []byte {
	if a, err := netip.ParseAddr(name); err == nil && pyIPAddress(name) {
		if a.Is4() {
			b := a.As4()
			return tlv(0x87, b[:])
		}
		b := a.As16()
		return tlv(0x87, b[:])
	}
	return tlv(0x82, []byte(name))
}

// pyIPAddress: what Go reads as an address and Python's ipaddress.ip_address does not
// (a zone with nothing in it) is a name to Python
func pyIPAddress(s string) bool { return !strings.HasSuffix(s, "%") }

// randomness for the CA's serial number (os.urandom(8)); a test sets it
var urandom = func(n int) []byte {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return b
}

// newKey: ec.generate_private_key(ec.SECP256R1()); a test sets it
var newKey = func() (*ecdsa.PrivateKey, error) { return ecdsa.GenerateKey(elliptic.P256(), rand.Reader) }

func uncompressed(pub *ecdsa.PublicKey) []byte {
	k, err := pub.ECDH()
	if err != nil {
		panic(err)
	}
	return k.Bytes()
}

// makeIdentity: gen.py's make_identity (see there: a leaf whose 8-byte signature is chosen
// first, and a CA whose key is solved for it, so that nobody knows that key)
func makeIdentity(certDir string, names []string) error {
	key, err := newKey()
	if err != nil {
		return err
	}
	spki := tlv(0x30, ecP256, tlv(0x03, []byte{0}, uncompressed(&key.PublicKey)))
	var gn []byte
	for _, n := range names {
		gn = append(gn, generalName(n)...)
	}
	san := tlv(0x30, tlv(0x06, []byte{0x55, 0x1d, 0x11}), tlv(0x01, []byte{0xff}), tlv(0x04, tlv(0x30, gn)))
	caName := tlv(0x30, tlv(0x31, tlv(0x30, tlv(0x06, []byte{0x55, 0x04}), tlv(0x13, nil))))
	tbs := tlv(0x30, tlv(0xa0, tlv(0x02, []byte{2})), tlv(0x02, []byte{1}), ecdsaSHA256,
		caName, validity, tlv(0x30, nil), spki, tlv(0xa3, tlv(0x30, san)))

	h := sha256.Sum256(tbs)
	z := new(big.Int).SetBytes(h[:])
	rhs := func(x *big.Int) *big.Int {
		v := new(big.Int).Sub(mul(mul(x, x), x), mul(big.NewInt(3), x))
		return mod(v.Add(v, b256), p256)
	}
	half := new(big.Int).Rsh(new(big.Int).Sub(p256, big.NewInt(1)), 1)
	r := big.NewInt(1)
	for new(big.Int).Exp(rhs(r), half, p256).Cmp(big.NewInt(1)) != 0 {
		r.Add(r, big.NewInt(1))
	}
	quarter := new(big.Int).Rsh(new(big.Int).Add(p256, big.NewInt(1)), 2)
	R := &point{new(big.Int).Set(r), new(big.Int).Exp(rhs(r), quarter, p256)}
	G := &point{gx256, gy256}
	Q := ecMul(inv(r, n256), ecAdd(R, ecMul(new(big.Int).Sub(n256, mod(z, n256)), G)))
	if Q == nil || r.BitLen() > 7 {
		return errors.New("gen: the CA's key could not be made")
	}
	sig := tlv(0x30, tlv(0x02, []byte{byte(r.Int64())}), tlv(0x02, []byte{1}))
	caPub := &ecdsa.PublicKey{Curve: elliptic.P256(), X: Q.x, Y: Q.y}
	if !ecdsa.VerifyASN1(caPub, h[:], sig) { // (if the trick went wrong)
		return errors.New("gen: the leaf's signature does not verify under the CA's key")
	}
	leaf := tlv(0x30, tbs, ecdsaSHA256, tlv(0x03, []byte{0}, sig))

	caSPKI := tlv(0x30, ecP256, tlv(0x03, []byte{0}, uncompressed(caPub)))
	caExt := append(tlv(0x30, tlv(0x06, []byte{0x55, 0x1d, 0x13}), tlv(0x01, []byte{0xff}), tlv(0x04, tlv(0x30, tlv(0x01, []byte{0xff})))),
		tlv(0x30, tlv(0x06, []byte{0x55, 0x1d, 0x0f}), tlv(0x01, []byte{0xff}), tlv(0x04, tlv(0x03, []byte{1, 6})))...)
	serial := []byte(hex.EncodeToString(urandom(8))[:8])
	caTBS := tlv(0x30, tlv(0xa0, tlv(0x02, []byte{2})), tlv(0x02, serial), ecdsaSHA256,
		caName, validity, caName, caSPKI, tlv(0xa3, tlv(0x30, caExt)))
	ca := tlv(0x30, caTBS, ecdsaSHA256, tlv(0x03, []byte{0}, tlv(0x30, tlv(0x02, []byte{1}), tlv(0x02, []byte{1}))))

	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(certDir, 0o777); err != nil {
		return err
	}
	if err := put(filepath.Join(certDir, "server.key"), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), true); err != nil {
		return err
	}
	for name, d := range map[string][]byte{"server.pem": leaf, "ca.pem": ca} {
		if err := put(filepath.Join(certDir, name), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: d}), false); err != nil {
			return err
		}
	}
	return nil
}

// cert: what gen.py reads of a certificate
type cert struct {
	der, issuer, subject, spki []byte
	names                      []string // the subjectAltName's, in its order (nil: it has none)
}

func parseCert(der []byte) (*cert, error) {
	var c, tbs asn1.RawValue
	if rest, err := asn1.Unmarshal(der, &c); err != nil || len(rest) > 0 {
		return nil, errors.New("not a certificate")
	}
	if _, err := asn1.Unmarshal(c.Bytes, &tbs); err != nil {
		return nil, errors.New("not a certificate")
	}
	var fields []asn1.RawValue
	for rest := tbs.Bytes; len(rest) > 0; {
		var f asn1.RawValue
		var err error
		if rest, err = asn1.Unmarshal(rest, &f); err != nil {
			return nil, errors.New("not a certificate")
		}
		fields = append(fields, f)
	}
	if len(fields) > 0 && fields[0].Class == asn1.ClassContextSpecific && fields[0].Tag == 0 {
		fields = fields[1:] // the version
	}
	if len(fields) < 6 {
		return nil, errors.New("not a certificate")
	}
	out := &cert{der: der, issuer: fields[2].FullBytes, subject: fields[4].FullBytes, spki: fields[5].FullBytes}
	for _, f := range fields[6:] {
		if f.Class != asn1.ClassContextSpecific || f.Tag != 3 {
			continue
		}
		var exts []struct {
			ID       asn1.ObjectIdentifier
			Critical bool `asn1:"optional"`
			Value    []byte
		}
		if _, err := asn1.Unmarshal(f.Bytes, &exts); err != nil {
			return nil, errors.New("its extensions cannot be read")
		}
		for _, e := range exts {
			if !e.ID.Equal(asn1.ObjectIdentifier{2, 5, 29, 17}) {
				continue
			}
			var seq asn1.RawValue
			if _, err := asn1.Unmarshal(e.Value, &seq); err != nil {
				return nil, errors.New("its subjectAltName cannot be read")
			}
			out.names = []string{}
			for rest := seq.Bytes; len(rest) > 0; {
				var g asn1.RawValue
				var err error
				if rest, err = asn1.Unmarshal(rest, &g); err != nil {
					return nil, errors.New("its subjectAltName cannot be read")
				}
				switch {
				case g.Class == asn1.ClassContextSpecific && (g.Tag == 1 || g.Tag == 2 || g.Tag == 6):
					out.names = append(out.names, string(g.Bytes))
				case g.Class == asn1.ClassContextSpecific && g.Tag == 7 && (len(g.Bytes) == 4 || len(g.Bytes) == 16):
					a, _ := netip.AddrFromSlice(g.Bytes)
					out.names = append(out.names, a.String())
				default:
					return nil, fmt.Errorf("its subjectAltName has a name of a kind k15-studio does not read (tag %d)", g.Tag)
				}
			}
		}
	}
	return out, nil
}

// pemBlocks: the blocks of these types, in order
func pemBlocks(data []byte, kinds ...string) []*pem.Block {
	var out []*pem.Block
	for {
		var b *pem.Block
		b, data = pem.Decode(data)
		if b == nil {
			return out
		}
		for _, k := range kinds {
			if b.Type == k {
				out = append(out, b)
				break
			}
		}
	}
}

func readChain(path string) ([]*cert, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var chain []*cert
	for _, b := range pemBlocks(data, "CERTIFICATE", "X509 CERTIFICATE") {
		c, err := parseCert(b.Bytes)
		if err != nil {
			return nil, fmt.Errorf("%s: %v", path, err)
		}
		chain = append(chain, c)
	}
	if len(chain) == 0 {
		return nil, fmt.Errorf("%s holds no certificate", path)
	}
	return chain, nil
}

func readKey(path string) (*ecdsa.PrivateKey, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	bs := pemBlocks(data, "PRIVATE KEY", "ENCRYPTED PRIVATE KEY", "RSA PRIVATE KEY", "EC PRIVATE KEY", "DSA PRIVATE KEY")
	if len(bs) == 0 {
		return nil, fmt.Errorf("%s holds no private key", path)
	}
	var key any
	switch bs[0].Type {
	case "PRIVATE KEY":
		key, err = x509.ParsePKCS8PrivateKey(bs[0].Bytes)
	case "EC PRIVATE KEY":
		key, err = x509.ParseECPrivateKey(bs[0].Bytes)
	default:
		err = errors.New("not an unencrypted ECDSA key")
	}
	k, ok := key.(*ecdsa.PrivateKey)
	if err != nil || !ok || k.Curve != elliptic.P256() {
		return nil, errors.New("server.key must be an ECDSA P-256 key (and have no passphrase)")
	}
	return k, nil
}

// sameName: Name == Name as pyca/cryptography has it (the same attributes, each the same value)
func sameName(a, b []byte) bool {
	if bytes.Equal(a, b) {
		return true
	}
	var x, y pkix.RDNSequence
	if _, err := asn1.Unmarshal(a, &x); err != nil {
		return false
	}
	if _, err := asn1.Unmarshal(b, &y); err != nil {
		return false
	}
	if len(x) != len(y) {
		return false
	}
	set := func(rdn pkix.RelativeDistinguishedNameSET) []string {
		var s []string
		for _, a := range rdn {
			s = append(s, a.Type.String()+"="+fmt.Sprint(a.Value))
		}
		sort.Strings(s)
		return s
	}
	for i := range x {
		if strings.Join(set(x[i]), "\x00") != strings.Join(set(y[i]), "\x00") {
			return false
		}
	}
	return true
}

// covers: is a certificate's name (maybe *.something) good for this one?
func covers(pattern, name string) bool {
	pattern, name = strings.TrimRight(pyLower(pattern), "."), strings.TrimRight(pyLower(name), ".")
	if strings.HasPrefix(pattern, "*.") {
		_, rest, ok := strings.Cut(name, ".")
		return ok && rest == pattern[2:]
	}
	return pattern == name
}

func db(name string, data []byte) string {
	n := make([]string, len(data))
	for i, b := range data {
		n[i] = strconv.Itoa(int(b))
	}
	return fmt.Sprintf("global %s\n%s: db %s\n%s_LEN equ $ - %s\n", name, name, strings.Join(n, ","), name, name)
}

// GenOptions: what gen.py takes from the environment
type GenOptions struct {
	Cert string   // CERT: where server.key, server.pem (and ca.pem) are, or are made
	Name string   // NAME: the name the certificate is made for, and port 80 sends everybody to
	SANs []string // SAN: further names for a certificate made here
}

// readIdentity: the key and the chain in a certificate folder, if a server can be what they say
func readIdentity(dir string) (*ecdsa.PrivateKey, []*cert, error) {
	key, err := readKey(filepath.Join(dir, "server.key"))
	if err != nil {
		return nil, nil, err
	}
	chain, err := readChain(filepath.Join(dir, "server.pem"))
	if err != nil {
		return nil, nil, err
	}
	pub, err := x509.ParsePKIXPublicKey(chain[0].spki)
	if p, ok := pub.(*ecdsa.PublicKey); err != nil || !ok || !p.Equal(&key.PublicKey) {
		return nil, nil, errors.New("server.key does not match the first certificate in server.pem")
	}
	if chain[0].names == nil {
		return nil, nil, errors.New("the certificate in server.pem has no subjectAltName")
	}
	return key, chain, nil
}

// CheckCert: a certificate folder of the user's, before a job starts with it: what Gen would
// refuse it for (err), and what is wrong with it for these names but stops nothing
func CheckCert(dir string, names []string) (warnings []string, err error) {
	_, chain, err := readIdentity(dir)
	if err != nil {
		return nil, err
	}
	if ca := filepath.Join(dir, "ca.pem"); exists(ca) {
		if _, err := readChain(ca); err != nil {
			return nil, err
		}
	}
	c, err := x509.ParseCertificate(chain[0].der)
	if err != nil {
		return nil, fmt.Errorf("the certificate in server.pem cannot be read: %v", err)
	}
	if no := lacks(c, names); len(no) > 0 {
		warnings = append(warnings, fmt.Sprintf("The certificate is not for %s: browsers will refuse it there. It is for %s.",
			strings.Join(no, ", "), orDefault(strings.Join(chain[0].names, ", "), "no name at all")))
	}
	if now := time.Now(); now.After(c.NotAfter) {
		warnings = append(warnings, "The certificate has ended ("+enddate(c)+"): browsers will refuse it.")
	} else if now.Before(c.NotBefore) {
		warnings = append(warnings, "The certificate is not good before "+c.NotBefore.UTC().Format("Jan _2 15:04:05 2006 GMT")+".")
	}
	// (Windows says this of every file)
	if fi, err := os.Stat(filepath.Join(dir, "server.key")); err == nil && runtime.GOOS != "windows" && fi.Mode().Perm()&0o077 != 0 {
		warnings = append(warnings, "Others on this machine can read "+filepath.Join(dir, "server.key")+" (chmod go= takes that from them).")
	}
	return warnings, nil
}

// Gen writes gen.py's files into out. It says whether it made the identity.
func Gen(out string, o GenOptions) (made bool, err error) {
	keyPath, pemPath, caPath := filepath.Join(o.Cert, "server.key"), filepath.Join(o.Cert, "server.pem"), filepath.Join(o.Cert, "ca.pem")
	if !exists(keyPath) || !exists(pemPath) {
		name := o.Name
		if name == "" {
			name = "127.0.0.1"
		}
		if err := makeIdentity(o.Cert, append([]string{name}, o.SANs...)); err != nil {
			return false, err
		}
		made = true
	}
	key, chain, err := readIdentity(o.Cert)
	if err != nil {
		return made, err
	}

	caPEM := []byte{}
	if exists(caPath) {
		ca, err := readChain(caPath)
		if err != nil {
			return made, err
		}
		if sameName(chain[len(chain)-1].issuer, ca[0].subject) {
			if caPEM, err = os.ReadFile(caPath); err != nil {
				return made, err
			}
		}
	}
	if err := put(filepath.Join(out, "ca.pem"), caPEM, false); err != nil {
		return made, err
	}
	first := ""
	if len(chain[0].names) > 0 {
		first = chain[0].names[0]
	}
	if o.Name != "" {
		for _, n := range chain[0].names {
			if covers(n, o.Name) {
				first = o.Name
				break
			}
		}
	}
	if err := put(filepath.Join(out, "name"), []byte(first), false); err != nil {
		return made, err
	}

	// EncryptedExtensions (empty) + Certificate message, as one constant blob
	ee := []byte{8, 0, 0, 2, 0, 0}
	var entries []byte
	for _, c := range chain {
		entries = append(entries, be3(len(c.der))...)
		entries = append(append(entries, c.der...), 0, 0)
	}
	body := append(append([]byte{0}, be3(len(entries))...), entries...)
	certmsg := append(append([]byte{11}, be3(len(body))...), body...)
	eecert := append(ee, certmsg...)

	files := []struct {
		name   string
		data   string
		secret bool
	}{
		{"conf.inc", fmt.Sprintf("; generated by tools/gen.py\n%%assign CHAIN_LEN %d\n", len(eecert)), false},
		{"gen.inc", "; generated by tools/gen.py\n" + db("EECERT", eecert), false},
		{"regs.inc", "; generated by tools/gen.py: SECRET (holds the private key)\n" +
			db("REGC", append(le(mod(mul(gx256, bigR), p256), 32), le(mod(mul(gy256, bigR), p256), 32)...)) +
			db("NLOW", append(le(mod(n256, new(big.Int).Lsh(big.NewInt(1), 128)), 16), le(minv256, 8)...)) +
			db("EDC", bytes.Join([][]byte{le(bx25519, 32), le(by25519, 32), le(mod(mul(key.D, bigR), n256), 32),
				le(mod(mul(big.NewInt(2), d25519), p25519), 32)}, nil)), true},
	}
	for _, f := range files {
		if err := put(filepath.Join(out, f.name), []byte(f.data), f.secret); err != nil {
			return made, err
		}
	}
	return made, nil
}

func be3(n int) []byte { return []byte{byte(n >> 16), byte(n >> 8), byte(n)} }

func exists(p string) bool {
	_, err := os.Stat(p)
	return err == nil
}
