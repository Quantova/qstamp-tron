// Copyright 2026 Quantova Inc
// SPDX-License-Identifier: Apache-2.0 OR MIT

// Zero dependency Go computation of the TRON bound Qstamp commitment over the
// vector set, printed in the same form as the JavaScript and Python runners so
// the three can be diffed. The construction is the Qstamp core leaf, node and
// root, SHA3-256 throughout, with the TRON 21 byte address bound into the root.
package main

import (
	"crypto/sha256"
	"crypto/sha3"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
)

const b58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"

var algIDs = map[string]byte{"sha3-256": 1, "sha256": 2}

func sha3sum(parts ...[]byte) []byte {
	h := sha3.New256()
	for _, p := range parts {
		h.Write(p)
	}
	return h.Sum(nil)
}

func dsha256(b []byte) []byte {
	a := sha256.Sum256(b)
	c := sha256.Sum256(a[:])
	return c[:]
}

func base58Encode(buf []byte) string {
	n := new(big.Int).SetBytes(buf)
	zero := big.NewInt(0)
	base := big.NewInt(58)
	mod := new(big.Int)
	out := []byte{}
	for n.Cmp(zero) > 0 {
		n.DivMod(n, base, mod)
		out = append([]byte{b58[mod.Int64()]}, out...)
	}
	for _, c := range buf {
		if c == 0 {
			out = append([]byte{'1'}, out...)
		} else {
			break
		}
	}
	return string(out)
}

func base58Decode(s string) ([]byte, error) {
	n := new(big.Int)
	base := big.NewInt(58)
	for _, ch := range s {
		idx := -1
		for i := 0; i < len(b58); i++ {
			if rune(b58[i]) == ch {
				idx = i
				break
			}
		}
		if idx < 0 {
			return nil, fmt.Errorf("a TRON address holds a character that is not base58")
		}
		n.Mul(n, base)
		n.Add(n, big.NewInt(int64(idx)))
	}
	body := n.Bytes()
	lead := 0
	for _, ch := range s {
		if ch == '1' {
			lead++
		} else {
			break
		}
	}
	out := make([]byte, lead+len(body))
	copy(out[lead:], body)
	return out, nil
}

func tronAddressString(body21 []byte) string {
	check := dsha256(body21)[:4]
	return base58Encode(append(append([]byte{}, body21...), check...))
}

func tronAddressBytes(address string) ([]byte, error) {
	raw, err := base58Decode(address)
	if err != nil {
		return nil, err
	}
	if len(raw) != 25 {
		return nil, fmt.Errorf("a TRON address decodes to 25 bytes")
	}
	body, check := raw[:21], raw[21:]
	if body[0] != 0x41 {
		return nil, fmt.Errorf("a TRON address begins with 0x41")
	}
	want := dsha256(body)[:4]
	for i := 0; i < 4; i++ {
		if check[i] != want[i] {
			return nil, fmt.Errorf("a TRON address has a bad checksum")
		}
	}
	return body, nil
}

func leafHash(alg string, digest, salt []byte) []byte {
	id := algIDs[alg]
	return sha3sum([]byte{0x00}, []byte("QSTAMP/LEAF/V1"), []byte{id}, digest, salt)
}

func nodeHash(left, right []byte) []byte {
	return sha3sum([]byte{0x01}, left, right)
}

func splitPoint(n int) int {
	k := 1
	for k*2 < n {
		k *= 2
	}
	return k
}

func build(hashes [][]byte, lo, hi int) []byte {
	if hi-lo == 1 {
		return hashes[lo]
	}
	k := splitPoint(hi - lo)
	return nodeHash(build(hashes, lo, lo+k), build(hashes, lo+k, hi))
}

func commitment(root []byte, size int, genesisHex, contract, sender, kind string) ([]byte, error) {
	genesis, err := hex.DecodeString(genesisHex)
	if err != nil || len(genesis) != 32 {
		return nil, fmt.Errorf("the genesis hash is 32 bytes of hex")
	}
	cb, err := tronAddressBytes(contract)
	if err != nil {
		return nil, err
	}
	sb, err := tronAddressBytes(sender)
	if err != nil {
		return nil, err
	}
	var kb big.Int
	kb.SetString(kind, 10)
	kw := make([]byte, 8)
	binary.BigEndian.PutUint64(kw, kb.Uint64())
	sw := make([]byte, 8)
	binary.BigEndian.PutUint64(sw, uint64(size))
	return sha3sum([]byte{0x02}, []byte("QSTAMP/ROOT/V1"), genesis, cb, sb, kw, sw, root), nil
}

type record struct {
	Alg    string `json:"alg"`
	Digest string `json:"digest"`
	Salt   string `json:"salt"`
}

type vector struct {
	Name     string   `json:"name"`
	Genesis  string   `json:"genesis"`
	Contract string   `json:"contract"`
	Sender   string   `json:"sender"`
	Kind     string   `json:"kind"`
	Records  []record `json:"records"`
}

type suite struct {
	Vectors []vector `json:"vectors"`
}

func must(b []byte, err error) []byte {
	if err != nil {
		panic(err)
	}
	return b
}

func rootFromPath(leaf []byte, index, size int, path [][]byte) []byte {
	if len(leaf) != 32 || size < 1 || index < 0 || index >= size || len(path) > 20 {
		return nil
	}
	fn, sn := index, size-1
	r := leaf
	for _, p := range path {
		if len(p) != 32 || sn == 0 {
			return nil
		}
		if fn&1 == 1 || fn == sn {
			r = nodeHash(p, r)
			for fn&1 == 0 && fn != 0 {
				fn /= 2
				sn /= 2
			}
		} else {
			r = nodeHash(r, p)
		}
		fn /= 2
		sn /= 2
	}
	if sn != 0 {
		return nil
	}
	return r
}

type receiptT struct {
	Chain    struct{ Genesis string `json:"genesis"` } `json:"chain"`
	Contract string `json:"contract"`
	Kind     string `json:"kind"`
	Sender   string `json:"sender"`
	Record   record `json:"record"`
	Proof    struct {
		Index int      `json:"index"`
		Size  int      `json:"size"`
		Path  []string `json:"path"`
	} `json:"proof"`
	Root   string `json:"root"`
	Anchor struct {
		Commitment string `json:"commitment"`
	} `json:"anchor"`
}

func verifyReceipt(path string) int {
	raw, err := os.ReadFile(path)
	if err != nil {
		panic(err)
	}
	var r receiptT
	if err := json.Unmarshal(raw, &r); err != nil {
		panic(err)
	}
	leaf := leafHash(r.Record.Alg, must(hex.DecodeString(r.Record.Digest)), must(hex.DecodeString(r.Record.Salt)))
	root := must(hex.DecodeString(r.Root))
	path2 := make([][]byte, len(r.Proof.Path))
	for i, p := range r.Proof.Path {
		path2[i] = must(hex.DecodeString(p))
	}
	rebuilt := rootFromPath(leaf, r.Proof.Index, r.Proof.Size, path2)
	rootOk := rebuilt != nil && hex.EncodeToString(rebuilt) == r.Root
	c, err := commitment(root, r.Proof.Size, r.Chain.Genesis, r.Contract, r.Sender, r.Kind)
	if err != nil {
		panic(err)
	}
	verdict := rootOk && hex.EncodeToString(c) == r.Anchor.Commitment
	fmt.Printf("root rebuilt from path : %v\n", rootOk)
	fmt.Printf("recomputed commitment  : %s\n", hex.EncodeToString(c))
	fmt.Printf("commitment from chain  : %s\n", r.Anchor.Commitment)
	if verdict {
		fmt.Println("RESULT                 : MATCH")
		return 0
	}
	fmt.Println("RESULT                 : MISMATCH")
	return 1
}

func main() {
	if len(os.Args) > 2 && os.Args[1] == "verify" {
		os.Exit(verifyReceipt(os.Args[2]))
	}
	path := filepath.Join("..", "test", "vectors.json")
	if len(os.Args) > 1 {
		path = os.Args[1]
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		panic(err)
	}
	var s suite
	if err := json.Unmarshal(raw, &s); err != nil {
		panic(err)
	}
	for _, v := range s.Vectors {
		contract := tronAddressString(append([]byte{0x41}, must(hex.DecodeString(v.Contract))...))
		sender := tronAddressString(append([]byte{0x41}, must(hex.DecodeString(v.Sender))...))
		leaves := make([][]byte, len(v.Records))
		for i, r := range v.Records {
			leaves[i] = leafHash(r.Alg, must(hex.DecodeString(r.Digest)), must(hex.DecodeString(r.Salt)))
		}
		root := build(leaves, 0, len(leaves))
		c, err := commitment(root, len(leaves), v.Genesis, contract, sender, v.Kind)
		if err != nil {
			panic(err)
		}
		fmt.Printf("%s  root=%s  commitment=%s\n", v.Name, hex.EncodeToString(root), hex.EncodeToString(c))
	}
}
