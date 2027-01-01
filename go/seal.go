// Package extrafemiseal checks seals made by Seal, sidecar certificates, batch receipts, Merkle proofs and
// signed log checkpoints. It uses only the Go standard library, and checking works offline with the public keys.
//
// File seals (PDF, Word, Excel, EPUB, ZIP, PNG, JPEG, GIF, MP4), sidecar certificates and batch receipts are
// supported. The hidden text seals that products put in their own PDFs are not.
package extrafemiseal

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash/crc32"
	"math"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf16"
)

// FileMark precedes the seal appended to a file.
const FileMark = "EXTRAFEMI-SEAL-V2 "

// Key is a public key from https://seal.extrafemi.com/.well-known/seal-keys.json
type Key struct {
	Kid      string `json:"kid"`
	JWK      JWK    `json:"jwk"`
	NotAfter string `json:"notAfter,omitempty"`
}

// JWK is an Ed25519 public key (RFC 8037).
type JWK struct {
	X string `json:"x"`
}

// Seal is a seal's fields. Every field comes from the signed payload.
type Seal struct {
	V   int
	JWS string
	P   string
	ID  string
	H   string
	T   string
	Kid string
	By  string
	K   string
	N   int
}

// Checks reports what was verified. Content is nil when it was not checked.
type Checks struct {
	Signature bool
	Content   *bool
	Registry  string // unchecked, registered, unregistered, mismatch, revoked
}

// Result of a check. Status is genuine, altered, revoked, unknown-key, no-seal or unreadable.
type Result struct {
	Status  string
	Message string
	Seal    *Seal
	Checks  *Checks
}

// LookupResult is what the registry says about a seal id.
type LookupResult struct {
	Registered bool
	H          string
	Revoked    bool
}

// Lookup asks the registry. Return an error when it cannot be reached: the signature and content checks still stand.
type Lookup func(product, id string) (*LookupResult, error)

// ---- encodings ----

// B64uDecode decodes unpadded base64url.
func B64uDecode(s string) ([]byte, error) {
	return base64.RawURLEncoding.DecodeString(strings.TrimRight(s, "="))
}

// B64uEncode encodes unpadded base64url.
func B64uEncode(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

// Sha256Hex is the file fingerprint.
func Sha256Hex(data []byte) string { h := sha256.Sum256(data); return hex.EncodeToString(h[:]) }

// ---- RFC 8785 canonical JSON ----

func esNum(f float64) string {
	if f == 0 {
		return "0"
	}
	neg := f < 0
	if neg {
		f = -f
	}
	s := strconv.FormatFloat(f, 'e', -1, 64)
	at := strings.IndexByte(s, 'e')
	exp, _ := strconv.Atoi(s[at+1:])
	digits := strings.Replace(s[:at], ".", "", 1)
	k, n := len(digits), exp+1
	var out string
	switch {
	case k <= n && n <= 21:
		out = digits + strings.Repeat("0", n-k)
	case 0 < n && n <= 21:
		out = digits[:n] + "." + digits[n:]
	case -6 < n && n <= 0:
		out = "0." + strings.Repeat("0", -n) + digits
	default:
		e, sign := n-1, "+"
		if e < 0 {
			e, sign = -e, "-"
		}
		if k == 1 {
			out = digits + "e" + sign + strconv.Itoa(e)
		} else {
			out = digits[:1] + "." + digits[1:] + "e" + sign + strconv.Itoa(e)
		}
	}
	if neg {
		out = "-" + out
	}
	return out
}

func quote(s string) string {
	var b strings.Builder
	b.WriteByte('"')
	for _, r := range s {
		switch {
		case r == '"':
			b.WriteString(`\"`)
		case r == '\\':
			b.WriteString(`\\`)
		case r == '\b':
			b.WriteString(`\b`)
		case r == '\f':
			b.WriteString(`\f`)
		case r == '\n':
			b.WriteString(`\n`)
		case r == '\r':
			b.WriteString(`\r`)
		case r == '\t':
			b.WriteString(`\t`)
		case r < 0x20:
			fmt.Fprintf(&b, `\u%04x`, r)
		default:
			b.WriteRune(r)
		}
	}
	b.WriteByte('"')
	return b.String()
}

// Canonicalize writes a value decoded from JSON (use a decoder with UseNumber) as RFC 8785 canonical JSON.
func Canonicalize(v interface{}) (string, error) {
	switch x := v.(type) {
	case nil:
		return "null", nil
	case bool:
		return strconv.FormatBool(x), nil
	case string:
		return quote(x), nil
	case json.Number:
		f, err := x.Float64()
		if err != nil || math.IsInf(f, 0) || math.IsNaN(f) {
			return "", errors.New("number out of range")
		}
		return esNum(f), nil
	case float64:
		return esNum(x), nil
	case int:
		return strconv.Itoa(x), nil
	case []interface{}:
		parts := make([]string, len(x))
		for i, e := range x {
			s, err := Canonicalize(e)
			if err != nil {
				return "", err
			}
			parts[i] = s
		}
		return "[" + strings.Join(parts, ",") + "]", nil
	case map[string]interface{}:
		keys := make([]string, 0, len(x))
		for k := range x {
			keys = append(keys, k)
		}
		sort.Slice(keys, func(i, j int) bool {
			return compareUTF16(keys[i], keys[j]) < 0
		})
		parts := make([]string, len(keys))
		for i, k := range keys {
			s, err := Canonicalize(x[k])
			if err != nil {
				return "", err
			}
			parts[i] = quote(k) + ":" + s
		}
		return "{" + strings.Join(parts, ",") + "}", nil
	}
	return "", fmt.Errorf("cannot canonicalize %T", v)
}

func compareUTF16(a, b string) int {
	ua, ub := utf16.Encode([]rune(a)), utf16.Encode([]rune(b))
	for i := 0; i < len(ua) && i < len(ub); i++ {
		if ua[i] != ub[i] {
			if ua[i] < ub[i] {
				return -1
			}
			return 1
		}
	}
	return len(ua) - len(ub)
}

// ---- JWS seals ----

// ParsedJWS is a compact JWS taken apart.
type ParsedJWS struct {
	Header       map[string]interface{}
	Payload      map[string]interface{}
	SigningInput []byte
	Sig          []byte
}

func decodeObject(b []byte) (map[string]interface{}, error) {
	d := json.NewDecoder(bytes.NewReader(b))
	d.UseNumber()
	var m map[string]interface{}
	if err := d.Decode(&m); err != nil {
		return nil, err
	}
	return m, nil
}

// ParseJWS splits a compact JWS. It does not check the signature.
func ParseJWS(token string) (*ParsedJWS, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil, errors.New("not a JWS")
	}
	hb, err := B64uDecode(parts[0])
	if err != nil {
		return nil, err
	}
	pb, err := B64uDecode(parts[1])
	if err != nil {
		return nil, err
	}
	sig, err := B64uDecode(parts[2])
	if err != nil {
		return nil, err
	}
	h, err := decodeObject(hb)
	if err != nil {
		return nil, err
	}
	p, err := decodeObject(pb)
	if err != nil {
		return nil, err
	}
	return &ParsedJWS{Header: h, Payload: p, SigningInput: []byte(parts[0] + "." + parts[1]), Sig: sig}, nil
}

func rawKey(x string) (ed25519.PublicKey, bool) {
	b, err := B64uDecode(x)
	if err != nil || len(b) != ed25519.PublicKeySize {
		return nil, false
	}
	return ed25519.PublicKey(b), true
}

// VerifyJWS is true if the compact JWS is a valid EdDSA signature by this public key.
func VerifyJWS(token string, jwk JWK) bool {
	p, err := ParseJWS(token)
	if err != nil {
		return false
	}
	if alg, _ := p.Header["alg"].(string); alg != "EdDSA" {
		return false
	}
	pub, ok := rawKey(jwk.X)
	if !ok {
		return false
	}
	return ed25519.Verify(pub, p.SigningInput, p.Sig)
}

func str(m map[string]interface{}, k string) string { s, _ := m[k].(string); return s }

// SealFromJWS reads the seal's fields from a compact JWS. It does not check the signature.
func SealFromJWS(token string) (*Seal, error) {
	p, err := ParseJWS(token)
	if err != nil {
		return nil, err
	}
	s := &Seal{V: 3, JWS: token, P: str(p.Payload, "p"), ID: str(p.Payload, "id"), H: str(p.Payload, "h"),
		T: str(p.Payload, "t"), Kid: str(p.Header, "kid"), By: str(p.Payload, "by"), K: str(p.Payload, "k")}
	if n, ok := p.Payload["n"].(json.Number); ok {
		if i, err := n.Int64(); err == nil {
			s.N = int(i)
		}
	}
	return s, nil
}

var (
	reHash = regexp.MustCompile(`^[a-f0-9]{64}$`)
	reID   = regexp.MustCompile(`^[A-Za-z0-9:_.-]{3,80}$`)
	reB64u = regexp.MustCompile(`^[A-Za-z0-9_-]+`)
)

var products = map[string]bool{"fieldstone": true, "whetstone": true, "inkstone": true, "signsecure": true, "touchstone": true, "keystone": true, "wakafire": true, "timer": true, "seal": true, "user": true}

func validShape(s *Seal) bool {
	return s.V == 3 && reID.MatchString(s.ID) && reHash.MatchString(s.H) && products[s.P] &&
		(s.K == "file" || s.K == "payload" || s.K == "batch") && s.T != ""
}

func parseTime(t string) (time.Time, error) { return time.Parse(time.RFC3339Nano, t) }

// resolve returns the seal and whether its signature verifies, or a finished Result when it can go no further.
func resolve(token string, keys []Key) (*Seal, bool, *Result) {
	damaged := &Result{Status: "altered", Message: "The seal in this document is damaged."}
	seal, err := SealFromJWS(token)
	if err != nil || !validShape(seal) {
		return nil, false, damaged
	}
	var key *Key
	for i := range keys {
		if keys[i].Kid == seal.Kid {
			key = &keys[i]
			break
		}
	}
	if key == nil {
		return nil, false, &Result{Status: "unknown-key", Message: "This seal was made with a key we do not recognise.", Seal: seal}
	}
	if key.NotAfter != "" {
		sealed, e1 := parseTime(seal.T)
		limit, e2 := parseTime(key.NotAfter)
		if e1 != nil || e2 != nil {
			return nil, false, damaged
		}
		if sealed.After(limit) {
			return nil, false, &Result{Status: "altered", Message: "This seal says it was made after its signing key was withdrawn.", Seal: seal}
		}
	}
	return seal, VerifyJWS(token, key.JWK), nil
}

func finish(seal *Seal, checks *Checks, lookup Lookup) *Result {
	if lookup != nil {
		if r, err := lookup(seal.P, seal.ID); err == nil && r != nil {
			switch {
			case !r.Registered:
				checks.Registry = "unregistered"
			case r.H != seal.H:
				checks.Registry = "mismatch"
				return &Result{Status: "altered", Message: "The registry holds a different hash for this seal.", Seal: seal, Checks: checks}
			case r.Revoked:
				checks.Registry = "revoked"
				return &Result{Status: "revoked", Message: "The sealer has withdrawn this seal.", Seal: seal, Checks: checks}
			default:
				checks.Registry = "registered"
			}
		}
	}
	tail := ""
	switch checks.Registry {
	case "unregistered":
		tail = " The registry has no record of it, so treat it with care."
	case "unchecked":
		tail = " The registry could not be reached."
	}
	return &Result{Status: "genuine", Message: "The seal is genuine and the sealed content is unchanged." + tail, Seal: seal, Checks: checks}
}

// FileSeal is a seal found inside a file. Seal is empty when the seal is damaged.
type FileSeal struct {
	Seal  string
	Len   int
	At    int
	Token string
}

// ReadFileSeal finds the seal appended to a file (PDF, Word, image, video...), or nil.
func ReadFileSeal(data []byte) *FileSeal {
	at := bytes.LastIndex(data, []byte(FileMark))
	if at < 0 {
		return nil
	}
	rest := data[at+len(FileMark):]
	if len(rest) > 400000 {
		rest = rest[:400000]
	}
	m := reB64u.Find(rest)
	if m == nil {
		return nil
	}
	raw, err := B64uDecode(string(m))
	if err != nil {
		return &FileSeal{At: at}
	}
	var obj struct {
		Seal interface{}
		Len  interface{}
	}
	if err := json.Unmarshal(raw, &obj); err != nil {
		return &FileSeal{At: at}
	}
	s, ok := obj.Seal.(string)
	n, ok2 := obj.Len.(float64)
	if !ok || !ok2 {
		return &FileSeal{At: at}
	}
	return &FileSeal{Seal: s, Len: int(n), At: at, Token: string(m)}
}

// Scan checks the seal inside a file. lookup may be nil to stay offline.
func Scan(data []byte, keys []Key, lookup Lookup) *Result {
	found := ReadFileSeal(data)
	if found == nil {
		return &Result{Status: "no-seal", Message: "This file carries no seal inside it."}
	}
	if found.Seal == "" {
		return &Result{Status: "altered", Message: "The seal in this document is damaged."}
	}
	seal, ok, done := resolve(found.Seal, keys)
	if done != nil {
		return done
	}
	checks := &Checks{Signature: ok, Registry: "unchecked"}
	if seal.K != "file" {
		return &Result{Status: "altered", Message: "The seal in this document is damaged.", Seal: seal}
	}
	if !ok {
		return &Result{Status: "altered", Message: "The signature does not match. The seal was changed or forged.", Seal: seal, Checks: checks}
	}
	if found.Len <= 0 || found.Len > len(data) {
		return &Result{Status: "altered", Message: "The seal does not fit this file. The document was changed after it was sealed.", Seal: seal, Checks: checks}
	}
	same := Sha256Hex(data[:found.Len]) == seal.H
	checks.Content = &same
	if !same {
		return &Result{Status: "altered", Message: "The document no longer matches what was sealed. It was changed after it was sealed.", Seal: seal, Checks: checks}
	}
	res := finish(seal, checks, lookup)
	if res.Status == "genuine" && !endsAsIssued(data, found) {
		return &Result{Status: "added", Message: "The sealed original is inside this file and unchanged, but the file has been added to or re-saved since it was sealed (or carries a document time stamp, which this library cannot check). Anything added can change what a page shows, so this is not the copy that was issued.", Seal: seal, Checks: checks}
	}
	return res
}

func le(n, size int) []byte {
	b := make([]byte, 8)
	binary.LittleEndian.PutUint64(b, uint64(n))
	return b[:size]
}

func cat(parts ...[]byte) []byte { return bytes.Join(parts, nil) }

// zipWithSeal is the ZIP a genuine seal makes from orig: a new stored entry, the old central directory, a new entry, a new end record.
func zipWithSeal(orig []byte, line []byte) ([]byte, error) {
	eocd := -1
	for i := len(orig) - 22; i >= 0 && i >= len(orig)-22-65535; i-- {
		if bytes.Equal(orig[i:i+4], []byte("PK\x05\x06")) {
			eocd = i
			break
		}
	}
	if eocd < 0 {
		return nil, errors.New("no central directory")
	}
	count := int(binary.LittleEndian.Uint16(orig[eocd+10:]))
	cdSize := int(binary.LittleEndian.Uint32(orig[eocd+12:]))
	cdOff := int(binary.LittleEndian.Uint32(orig[eocd+16:]))
	if cdOff+cdSize > len(orig) {
		return nil, errors.New("damaged")
	}
	oldCd := orig[cdOff : cdOff+cdSize]
	name := []byte("customXml/extrafemi-seal.xml")
	data := cat([]byte(`<?xml version="1.0" encoding="UTF-8"?><seal xmlns="https://seal.extrafemi.com/ns/1.0/">`), bytes.TrimSpace(line), []byte("</seal>"))
	crc := int(crc32.ChecksumIEEE(data))
	local := cat([]byte("PK\x03\x04"), le(20, 2), le(0, 2), le(0, 2), le(0, 2), le(0x21, 2), le(crc, 4), le(len(data), 4), le(len(data), 4), le(len(name), 2), le(0, 2), name, data)
	cdEntry := cat([]byte("PK\x01\x02"), le(20, 2), le(20, 2), le(0, 2), le(0, 2), le(0, 2), le(0x21, 2), le(crc, 4), le(len(data), 4), le(len(data), 4), le(len(name), 2), le(0, 2), le(0, 2), le(0, 2), le(0, 2), le(0, 4), le(len(orig), 4), name)
	end := cat([]byte("PK\x05\x06"), le(0, 2), le(0, 2), le(count+1, 2), le(count+1, 2), le(len(oldCd)+len(cdEntry), 4), le(len(orig)+len(local), 4), le(0, 2))
	return cat(orig, local, oldCd, cdEntry, end), nil
}

var (
	reSealObj    = regexp.MustCompile(`^\d+ 0 obj\n<< /Type /ExtrafemiSeal /Length \d+ >>\nstream\n` + regexp.QuoteMeta(FileMark) + `[A-Za-z0-9_-]+\nendstream\nendobj\n`)
	reCatHead    = regexp.MustCompile(`^\d+ \d+ obj\n`)
	reXrefTable  = regexp.MustCompile(`^xref\n(?:\d+ \d+\n(?:\d{10} \d{5} [nf] \n)+)+trailer\n<<(?:[^<>]|<[0-9A-Fa-f]*>)*>>\nstartxref\n\d+\n%%EOF\n$`)
	reXrefStream = regexp.MustCompile(`^\d+ 0 obj\n<< /Type /XRef [^<>]*?/Length (\d+)[^<>]*>>\nstream\n`)
	reXrefEnd    = regexp.MustCompile(`^\nendstream\nendobj\nstartxref\n\d+\n%%EOF\n$`)
)

// consumeCatalog takes "N G obj\n<< ... >>\nendobj\n" with no other object or stream inside.
func consumeCatalog(b []byte) ([]byte, bool) {
	h := reCatHead.Find(b)
	if h == nil {
		return nil, false
	}
	body := b[len(h):]
	i := bytes.Index(body, []byte("\nendobj\n"))
	if i < 0 {
		return nil, false
	}
	d := body[:i]
	if !bytes.HasPrefix(d, []byte("<<")) || !bytes.HasSuffix(d, []byte(">>")) || bytes.Contains(d, []byte("obj")) || bytes.Contains(d, []byte("stream")) {
		return nil, false
	}
	return body[i+len("\nendobj\n"):], true
}

// pdfSealRevisionOnly: rest is exactly the update a seal appends (the seal stream, the catalog, a cross reference), nothing else.
func pdfSealRevisionOnly(rest []byte) bool {
	rest = bytes.TrimPrefix(rest, []byte("\n"))
	if m := reSealObj.Find(rest); m != nil {
		r, ok := consumeCatalog(rest[len(m):])
		if !ok {
			return false
		}
		rest = r
	} else {
		r, ok := consumeCatalog(rest)
		if !ok {
			return false
		}
		m := reSealObj.Find(r)
		if m == nil {
			return false
		}
		rest = r[len(m):]
	}
	if reXrefTable.Match(rest) {
		return true
	}
	x := reXrefStream.FindSubmatch(rest)
	if x == nil {
		return false
	}
	n, err := strconv.Atoi(string(x[1]))
	if err != nil || len(x[0])+n > len(rest) {
		return false
	}
	return reXrefEnd.Match(rest[len(x[0])+n:])
}

// endsAsIssued: the file ends exactly as a genuine seal left it. Anything added afterwards can change what a page shows.
// The JavaScript library rebuilds a PDF's appended update with a PDF parser. This library cannot, so it accepts a PDF only
// when the appended update has exactly the shape a seal writes and nothing follows it; a PDF that also carries a document
// time stamp is reported as added here, so check it with the JavaScript library.
func endsAsIssued(data []byte, f *FileSeal) bool {
	orig := data[:f.Len]
	line := []byte(FileMark + f.Token + "\n")
	switch {
	case bytes.HasPrefix(orig, []byte("%PDF-")):
		return pdfSealRevisionOnly(data[f.Len:])
	case len(orig) > 3 && bytes.HasPrefix(orig, []byte("PK")) && (orig[2] == 3 || orig[2] == 5):
		z, err := zipWithSeal(orig, line)
		return err == nil && bytes.Equal(z, data)
	case len(orig) > 8 && string(orig[4:8]) == "ftyp":
		size := 8 + 16 + len(line)
		box := cat([]byte{byte(size >> 24), byte(size >> 16), byte(size >> 8), byte(size)}, []byte("uuid"), []byte("ExtrafemiSeal-v2"), line)
		return bytes.Equal(cat(orig, box), data)
	case bytes.HasPrefix(orig, []byte("\x89PNG")) || bytes.HasPrefix(orig, []byte("\xff\xd8\xff")) || bytes.HasPrefix(orig, []byte("GIF8")):
		return bytes.Equal(cat(orig, []byte("\n"), line), data)
	}
	return false
}

// Sidecar is a .seal.json certificate.
type Sidecar struct {
	Type string `json:"type"`
	Seal string `json:"seal"`
}

// ScanSidecar checks a file against its .seal.json certificate.
func ScanSidecar(data []byte, sc Sidecar, keys []Key, lookup Lookup) *Result {
	if sc.Type != "extrafemi-seal-sidecar" || sc.Seal == "" {
		return &Result{Status: "unreadable", Message: "That is not a seal certificate."}
	}
	seal, ok, done := resolve(sc.Seal, keys)
	if done != nil {
		return done
	}
	checks := &Checks{Signature: ok, Registry: "unchecked"}
	if seal.K != "file" {
		return &Result{Status: "altered", Message: "This certificate is not for a single file.", Seal: seal}
	}
	if !ok {
		return &Result{Status: "altered", Message: "The signature does not match. The certificate was changed or forged.", Seal: seal, Checks: checks}
	}
	same := Sha256Hex(data) == seal.H
	checks.Content = &same
	if !same {
		return &Result{Status: "altered", Message: "This file is not the one the certificate was made for.", Seal: seal, Checks: checks}
	}
	return finish(seal, checks, lookup)
}

// Receipt proves one item was in a sealed batch.
type Receipt struct {
	Seal  string   `json:"seal"`
	Index int      `json:"index"`
	Size  int      `json:"size"`
	H     string   `json:"h"`
	Path  []string `json:"path"`
}

// VerifyBatchReceipt checks a batch receipt. It returns the batch seal and a reason when the check fails.
func VerifyBatchReceipt(r Receipt, keys []Key) (ok bool, seal *Seal, reason string) {
	seal, err := SealFromJWS(r.Seal)
	if err != nil {
		return false, nil, "This receipt could not be read."
	}
	if seal.K != "batch" || seal.N != r.Size {
		return false, seal, "This seal is not a batch of that size."
	}
	var key *Key
	for i := range keys {
		if keys[i].Kid == seal.Kid {
			key = &keys[i]
		}
	}
	if key == nil {
		return false, seal, "Unknown key."
	}
	if !VerifyJWS(r.Seal, key.JWK) {
		return false, seal, "The seal signature is not valid."
	}
	item, err := hex.DecodeString(r.H)
	if err != nil {
		return false, seal, "This receipt could not be read."
	}
	if !VerifyInclusion(LeafHash(item), r.Index, r.Size, r.Path, seal.H) {
		return false, seal, "This item is not in the sealed batch."
	}
	return true, seal, ""
}
