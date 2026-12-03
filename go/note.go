package extrafemiseal

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"strconv"
	"strings"
)

// Checkpoint is what a verified log note says.
type Checkpoint struct {
	Origin string
	Size   int
	Root   string // hex
}

// Witness is a C2SP witness key: its name and raw 32 byte Ed25519 key.
type Witness struct {
	Name string
	Pub  ed25519.PublicKey
}

// Cosignature is a verified witness cosignature.
type Cosignature struct {
	Name string
	Time uint64
}

const sigPrefix = "— "

func splitNote(note string) (body string, lines []string, ok bool) {
	at := strings.LastIndex(note, "\n\n")
	if at < 0 {
		return "", nil, false
	}
	for _, l := range strings.Split(note[at+2:], "\n") {
		if l != "" {
			lines = append(lines, l)
		}
	}
	return note[:at+1], lines, true
}

func keyHash(name string, pub []byte, alg byte) []byte {
	h := sha256.Sum256(append(append([]byte(name+"\n"), alg), pub...))
	return h[:4]
}

// sigFor finds the base64 signature on the first line for this signer name that decodes to wantLen bytes with the key hash.
func sigsFor(lines []string, name string, wantLen int, hash []byte) [][]byte {
	var out [][]byte
	for _, l := range lines {
		if !strings.HasPrefix(l, sigPrefix) {
			continue
		}
		f := strings.Fields(l[len(sigPrefix):])
		if len(f) != 2 || f[0] != name {
			continue
		}
		raw, err := base64.StdEncoding.DecodeString(f[1])
		if err != nil || len(raw) != wantLen || string(raw[:4]) != string(hash) {
			continue
		}
		out = append(out, raw)
	}
	return out
}

// VerifyNote checks a log checkpoint signed by the log key. pub is the raw 32 byte key. It returns nil when it does not verify.
func VerifyNote(note, name string, pub ed25519.PublicKey) *Checkpoint {
	body, lines, ok := splitNote(note)
	if !ok || len(pub) != ed25519.PublicKeySize {
		return nil
	}
	for _, raw := range sigsFor(lines, name, 68, keyHash(name, pub, 1)) {
		if !ed25519.Verify(pub, []byte(body), raw[4:]) {
			continue
		}
		f := strings.Split(strings.TrimRight(body, "\n"), "\n")
		if len(f) < 3 {
			return nil
		}
		size, err := strconv.Atoi(f[1])
		if err != nil {
			return nil
		}
		root, err := base64.StdEncoding.DecodeString(f[2])
		if err != nil {
			return nil
		}
		return &Checkpoint{Origin: f[0], Size: size, Root: hex.EncodeToString(root)}
	}
	return nil
}

// VerifyCosignatures returns the witnesses whose cosignature on the note verifies.
func VerifyCosignatures(note string, witnesses []Witness) []Cosignature {
	body, lines, ok := splitNote(note)
	if !ok {
		return nil
	}
	var out []Cosignature
	for _, w := range witnesses {
		if len(w.Pub) != ed25519.PublicKeySize {
			continue
		}
		for _, raw := range sigsFor(lines, w.Name, 76, keyHash(w.Name, w.Pub, 4)) {
			t := binary.BigEndian.Uint64(raw[4:12])
			if ed25519.Verify(w.Pub, []byte(fmt.Sprintf("cosignature/v1\ntime %d\n%s", t, body)), raw[12:]) {
				out = append(out, Cosignature{Name: w.Name, Time: t})
				break
			}
		}
	}
	return out
}
