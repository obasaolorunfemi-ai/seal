package extrafemiseal

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"os"
	"strings"
	"testing"
)

type vectors struct {
	Keys  []Key `json:"keys"`
	Cases []struct {
		Name    string   `json:"name"`
		File    string   `json:"file"`
		Sidecar *Sidecar `json:"sidecar"`
		Expect  struct {
			Status string `json:"status"`
			ID     string `json:"id"`
			By     string `json:"by"`
			H      string `json:"h"`
		} `json:"expect"`
	} `json:"cases"`
	JWS struct {
		Token             string `json:"token"`
		Tampered          string `json:"tampered"`
		Canonical         string `json:"canonical"`
		CanonicalExpected string `json:"canonicalExpected"`
	} `json:"jws"`
	Batch struct {
		Receipts []Receipt `json:"receipts"`
		Bad      []Receipt `json:"bad"`
	} `json:"batch"`
	Merkle struct {
		Inclusion []struct {
			Leaf  string   `json:"leaf"`
			Index int      `json:"index"`
			Size  int      `json:"size"`
			Path  []string `json:"path"`
			Root  string   `json:"root"`
		} `json:"inclusion"`
		Consistency []struct {
			Size1 int      `json:"size1"`
			Size2 int      `json:"size2"`
			Path  []string `json:"path"`
			Root1 string   `json:"root1"`
			Root2 string   `json:"root2"`
		} `json:"consistency"`
	} `json:"merkle"`
	Notes struct {
		Name     string `json:"name"`
		LogKey   string `json:"logKey"`
		Note     string `json:"note"`
		Size     int    `json:"size"`
		Root     string `json:"root"`
		Cosigned string `json:"cosigned"`
		Tampered string `json:"tampered"`
		Witness  struct {
			Name string `json:"name"`
			Key  string `json:"key"`
		} `json:"witness"`
		CosignTime uint64 `json:"cosignTime"`
	} `json:"notes"`
}

func load(t *testing.T) *vectors {
	t.Helper()
	b, err := os.ReadFile("../vectors/vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var v vectors
	if err := json.Unmarshal(b, &v); err != nil {
		t.Fatal(err)
	}
	return &v
}

func TestFiles(t *testing.T) {
	v := load(t)
	for _, c := range v.Cases {
		data, err := base64.StdEncoding.DecodeString(c.File)
		if err != nil {
			t.Fatal(err)
		}
		var r *Result
		if c.Sidecar != nil {
			r = ScanSidecar(data, *c.Sidecar, v.Keys, nil)
		} else {
			r = Scan(data, v.Keys, nil)
		}
		if r.Status != c.Expect.Status {
			t.Errorf("%s: got %s (%s), want %s", c.Name, r.Status, r.Message, c.Expect.Status)
			continue
		}
		if c.Expect.ID != "" && (r.Seal == nil || r.Seal.ID != c.Expect.ID) {
			t.Errorf("%s: wrong seal id", c.Name)
		}
		if c.Expect.By != "" && r.Seal.By != c.Expect.By {
			t.Errorf("%s: wrong sealer %q", c.Name, r.Seal.By)
		}
	}
}

func TestAdditionsAreNotGenuine(t *testing.T) {
	v := load(t)
	n := 0
	for _, c := range v.Cases {
		if c.Sidecar != nil || c.Expect.Status != "genuine" {
			continue
		}
		data, _ := base64.StdEncoding.DecodeString(c.File)
		longer := append(append([]byte{}, data...), []byte("\n%added later\n")...)
		if r := Scan(longer, v.Keys, nil); r.Status != "added" {
			t.Errorf("%s: with bytes added after the seal got %s, want added", c.Name, r.Status)
		}
		n++
	}
	if n == 0 {
		t.Fatal("no cases")
	}
}

func TestRegistryStates(t *testing.T) {
	v := load(t)
	var data []byte
	for _, c := range v.Cases {
		if c.Name == "pdf sealed" {
			data, _ = base64.StdEncoding.DecodeString(c.File)
		}
	}
	h := Scan(data, v.Keys, nil).Seal.H
	with := func(r LookupResult) *Result {
		return Scan(data, v.Keys, func(string, string) (*LookupResult, error) { return &r, nil })
	}
	if s := with(LookupResult{Registered: true, H: h, Revoked: true}).Status; s != "revoked" {
		t.Errorf("revoked: %s", s)
	}
	if s := with(LookupResult{Registered: true, H: strings.Repeat("0", 64)}).Status; s != "altered" {
		t.Errorf("mismatch: %s", s)
	}
	if s := with(LookupResult{Registered: false}).Checks.Registry; s != "unregistered" {
		t.Errorf("unregistered: %s", s)
	}
	if s := with(LookupResult{Registered: true, H: h}).Checks.Registry; s != "registered" {
		t.Errorf("registered: %s", s)
	}
}

func TestJWSAndCanonical(t *testing.T) {
	v := load(t)
	if !VerifyJWS(v.JWS.Token, v.Keys[0].JWK) {
		t.Error("valid token rejected")
	}
	if VerifyJWS(v.JWS.Token, v.Keys[1].JWK) {
		t.Error("wrong key accepted")
	}
	if VerifyJWS(v.JWS.Tampered, v.Keys[0].JWK) {
		t.Error("tampered token accepted")
	}
	d := json.NewDecoder(strings.NewReader(`{"b":[1,{"z":null,"a":"é"}],"a":1e21}`))
	d.UseNumber()
	var in interface{}
	if err := d.Decode(&in); err != nil {
		t.Fatal(err)
	}
	got, err := Canonicalize(in)
	if err != nil || got != v.JWS.CanonicalExpected {
		t.Errorf("canonical: %q %v", got, err)
	}
	d = json.NewDecoder(strings.NewReader("{\"\\r\":1,\"1\":2,\"\u00f6\":3,\"\u20ac\":4,\"\ufb33\":5}"))
	d.UseNumber()
	if err := d.Decode(&in); err != nil {
		t.Fatal(err)
	}
	got, _ = Canonicalize(in)
	if want := "{\"\\r\":1,\"1\":2,\"\u00f6\":3,\"\u20ac\":4,\"\ufb33\":5}"; got != want {
		t.Errorf("key order: %q", got)
	}
	for in, want := range map[string]string{"0": "0", "-0": "0", "1.5": "1.5", "100000": "100000", "1e-7": "1e-7", "0.000001": "0.000001", "123456789012345680000": "123456789012345680000", "1.2e+25": "1.2e+25"} {
		if s, _ := Canonicalize(json.Number(in)); s != want {
			t.Errorf("number %s: %s want %s", in, s, want)
		}
	}
}

func TestBatch(t *testing.T) {
	v := load(t)
	for i, r := range v.Batch.Receipts {
		if ok, _, why := VerifyBatchReceipt(r, v.Keys); !ok {
			t.Errorf("receipt %d: %s", i, why)
		}
	}
	for i, r := range v.Batch.Bad {
		if ok, _, _ := VerifyBatchReceipt(r, v.Keys); ok {
			t.Errorf("bad receipt %d accepted", i)
		}
	}
}

func TestMerkle(t *testing.T) {
	v := load(t)
	other := LeafHash([]byte("x"))
	for i, p := range v.Merkle.Inclusion {
		if !VerifyInclusion(p.Leaf, p.Index, p.Size, p.Path, p.Root) {
			t.Errorf("inclusion %d rejected", i)
		}
		if VerifyInclusion(other, p.Index, p.Size, p.Path, p.Root) {
			t.Errorf("inclusion %d accepted a wrong leaf", i)
		}
	}
	for i, p := range v.Merkle.Consistency {
		if !VerifyConsistency(p.Size1, p.Size2, p.Path, p.Root1, p.Root2) {
			t.Errorf("consistency %d rejected", i)
		}
		if p.Size1 != p.Size2 && VerifyConsistency(p.Size1, p.Size2, p.Path, other, p.Root2) {
			t.Errorf("consistency %d accepted a wrong root", i)
		}
	}
}

func TestNotes(t *testing.T) {
	v := load(t)
	n := v.Notes
	logKey, _ := base64.StdEncoding.DecodeString(n.LogKey)
	cp := VerifyNote(n.Note, n.Name, ed25519.PublicKey(logKey))
	if cp == nil || cp.Size != n.Size || cp.Root != n.Root || cp.Origin != "vectors.example/log" {
		t.Fatalf("note: %+v", cp)
	}
	if VerifyNote(n.Tampered, n.Name, ed25519.PublicKey(logKey)) != nil {
		t.Error("tampered note accepted")
	}
	if VerifyNote(n.Note, "other.example", ed25519.PublicKey(logKey)) != nil {
		t.Error("wrong origin accepted")
	}
	wk, _ := base64.StdEncoding.DecodeString(n.Witness.Key)
	ws := []Witness{{Name: n.Witness.Name, Pub: ed25519.PublicKey(wk)}}
	co := VerifyCosignatures(n.Cosigned, ws)
	if len(co) != 1 || co[0].Name != "witness.example" || co[0].Time != n.CosignTime {
		t.Errorf("cosignatures: %+v", co)
	}
	if len(VerifyCosignatures(n.Note, ws)) != 0 {
		t.Error("cosignature found on an uncosigned note")
	}
	if len(VerifyCosignatures(n.Cosigned, []Witness{{Name: "witness.example", Pub: ed25519.PublicKey(logKey)}})) != 0 {
		t.Error("wrong witness key accepted")
	}
}

func TestNoSeal(t *testing.T) {
	if r := Scan(bytes.Repeat([]byte("a"), 100), nil, nil); r.Status != "no-seal" {
		t.Error(r.Status)
	}
}

func TestBuiltinKeys(t *testing.T) {
	if len(BuiltinKeys) == 0 || len(BuiltinKeysSHA256) != 64 {
		t.Fatal("no built in keys")
	}
	for _, k := range BuiltinKeys {
		if _, ok := rawKey(k.JWK.X); !ok {
			t.Errorf("key %s is not a valid Ed25519 public key", k.Kid)
		}
	}
	if r := Scan([]byte("nothing sealed here"), BuiltinKeys, nil); r.Status != "no-seal" {
		t.Error(r.Status)
	}
}
