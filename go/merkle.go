package extrafemiseal

import (
	"crypto/sha256"
	"encoding/hex"
)

// LeafHash is the RFC 9162 leaf hash of data, in hex.
func LeafHash(data []byte) string {
	h := sha256.New()
	h.Write([]byte{0})
	h.Write(data)
	return hex.EncodeToString(h.Sum(nil))
}

// NodeHash is the RFC 9162 interior node hash of two hex hashes.
func NodeHash(left, right string) string {
	l, _ := hex.DecodeString(left)
	r, _ := hex.DecodeString(right)
	h := sha256.New()
	h.Write([]byte{1})
	h.Write(l)
	h.Write(r)
	return hex.EncodeToString(h.Sum(nil))
}

// VerifyInclusion checks that leaf is item index of a tree of the given size with this root (RFC 9162 2.1.3.2).
func VerifyInclusion(leaf string, index, size int, path []string, root string) bool {
	if index < 0 || index >= size {
		return false
	}
	fn, sn, r := uint64(index), uint64(size-1), leaf
	for _, p := range path {
		if sn == 0 {
			return false
		}
		if fn&1 == 1 || fn == sn {
			r = NodeHash(p, r)
			if fn&1 == 0 {
				for fn&1 == 0 && fn != 0 {
					fn >>= 1
					sn >>= 1
				}
			}
		} else {
			r = NodeHash(r, p)
		}
		fn >>= 1
		sn >>= 1
	}
	return sn == 0 && r == root
}

func isPow2(n int) bool { return n > 0 && n&(n-1) == 0 }

// VerifyConsistency checks that the tree of size1 with root1 is a prefix of the tree of size2 with root2 (RFC 9162 2.1.4.2).
func VerifyConsistency(size1, size2 int, path []string, root1, root2 string) bool {
	if size1 > size2 || size1 <= 0 {
		return false
	}
	if size1 == size2 {
		return len(path) == 0 && root1 == root2
	}
	var proof []string
	if isPow2(size1) {
		proof = append([]string{root1}, path...)
	} else {
		proof = path
	}
	if len(proof) == 0 {
		return false
	}
	fn, sn := uint64(size1-1), uint64(size2-1)
	for fn&1 == 1 {
		fn >>= 1
		sn >>= 1
	}
	fr, sr := proof[0], proof[0]
	for _, c := range proof[1:] {
		if sn == 0 {
			return false
		}
		if fn&1 == 1 || fn == sn {
			fr, sr = NodeHash(c, fr), NodeHash(c, sr)
			for fn&1 == 0 && fn != 0 {
				fn >>= 1
				sn >>= 1
			}
		} else {
			sr = NodeHash(sr, c)
		}
		fn >>= 1
		sn >>= 1
	}
	return sn == 0 && fr == root1 && sr == root2
}
