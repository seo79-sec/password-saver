// This module evaluates upstream implementations. It is not a vault provider
// and is deliberately outside the Standard application's dependency graph.
package assessment

import (
	"bytes"
	"crypto/cipher"
	"encoding/hex"
	"testing"

	ru "github.com/bi-zone/ruwireguard-go/crypto/gosthopper"
	rm "github.com/bi-zone/ruwireguard-go/crypto/mgm"
	kz "github.com/krotos139/go-gostcrypto/gost3412/kuznyechik"
	km "github.com/krotos139/go-gostcrypto/mgm"
	mz "github.com/maxyotka/gost-crypto/gost341215"
	mm "github.com/maxyotka/gost-crypto/mgm"
	pz "github.com/pedroalbanese/gogost/gost3412128"
	pm "github.com/pedroalbanese/gogost/mgm"
	tz "github.com/tarantool/go-gostcrypto/kuznyechik"
	tm "github.com/tarantool/go-gostcrypto/mgm"
)

type candidate struct {
	name  string
	block func([]byte) (cipher.Block, error)
	mode  func(cipher.Block) (cipher.AEAD, error)
	// An observed RFC 9058 section 4.1 violation, not an acceptance waiver.
	acceptsBothEmpty bool
}

var candidates = []candidate{
	{"krotos139", kz.NewCipher, func(b cipher.Block) (cipher.AEAD, error) { return km.NewMGM(b, 16) }, false},
	{"maxyotka", mz.NewKuznechik, func(b cipher.Block) (cipher.AEAD, error) { return mm.NewMGM(b, 16) }, true},
	{"pedroalbanese", func(k []byte) (cipher.Block, error) { return pz.NewCipher(k), nil }, func(b cipher.Block) (cipher.AEAD, error) { return pm.NewMGM(b, 16) }, false},
	{"ruwireguard-gosthopper", ru.NewCipher, rm.NewMGM, false},
	{"tarantool-table", func(k []byte) (cipher.Block, error) { return tz.NewCipher(k), nil }, func(b cipher.Block) (cipher.AEAD, error) { return tm.NewMGM(b, 16) }, false},
	{"tarantool-CT-block", func(k []byte) (cipher.Block, error) { return tz.NewCipherCT(k), nil }, func(b cipher.Block) (cipher.AEAD, error) { return tm.NewMGM(b, 16) }, false},
}

func unhex(s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		panic(err)
	}
	return b
}

// Published inputs/outputs, independently checked against RFC 9058 A.1.1/A.1.2:
// https://www.rfc-editor.org/rfc/rfc9058.html#appendix-A.1
// No implementation is used as the expected-output oracle.
var vectors = []struct{ name, key, nonce, aad, plain, sealed string }{
	{"A.1.1", "8899aabbccddeeff0011223344556677fedcba98765432100123456789abcdef", "1122334455667700ffeeddccbbaa9988",
		"0202020202020202010101010101010104040404040404040303030303030303ea0505050505050505",
		"1122334455667700ffeeddccbbaa998800112233445566778899aabbcceeff0a112233445566778899aabbcceeff0a002233445566778899aabbcceeff0a0011aabbcc",
		"a9757b8147956e9055b8a33de89f42fc8075d2212bf9fd5bd3f7069aadc16b39497ab15915a6ba85936b5d0ea9f6851cc60c14d4d3f883d0ab94420695c76deb2c7552cf5d656f40c34f5c46e8bb0e29fcdb4c"},
	{"A.1.2", "99aabbccddeeff0011223344556677fedcba98765432100123456789abcdef88", "1122334455667700ffeeddccbbaa9988",
		"01010101010101010101010101010101", "", "7901e9ea2085cd247ed249695f9f8a85"},
}

func (c candidate) aead(t *testing.T, key []byte) cipher.AEAD {
	t.Helper()
	b, err := c.block(key)
	if err != nil {
		t.Fatal(err)
	}
	a, err := c.mode(b)
	if err != nil {
		t.Fatal(err)
	}
	if b.BlockSize() != 16 || a.NonceSize() != 16 || a.Overhead() != 16 {
		t.Fatal("unexpected sizes")
	}
	return a
}

func TestRFC7801(t *testing.T) {
	for _, c := range candidates {
		t.Run(c.name, func(t *testing.T) {
			// RFC 7801 sections 5.4 and 5.5, 256-bit key, 128-bit block.
			b, err := c.block(unhex(vectors[0].key))
			if err != nil {
				t.Fatal(err)
			}
			plain := unhex("1122334455667700ffeeddccbbaa9988")
			want := unhex("7f679d90bebc24305a468d42b9d4edcd")
			got := make([]byte, 16)
			b.Encrypt(got, plain)
			if !bytes.Equal(got, want) {
				t.Fatalf("Encrypt = %x", got)
			}
			b.Decrypt(got, want)
			if !bytes.Equal(got, plain) {
				t.Fatalf("Decrypt = %x", got)
			}
		})
	}
}

func TestKeySizeBounds(t *testing.T) {
	for _, c := range candidates {
		t.Run(c.name, func(t *testing.T) {
			for _, size := range []int{0, 16, 31, 33, 64} {
				accepted := false
				// These APIs reject invalid keys by either error or panic.
				panics(func() { _, err := c.block(make([]byte, size)); accepted = err == nil })
				if accepted {
					t.Fatalf("accepted %d-byte key", size)
				}
			}
		})
	}
}

func TestRFC9058(t *testing.T) {
	for _, c := range candidates {
		t.Run(c.name, func(t *testing.T) {
			for _, v := range vectors {
				t.Run(v.name, func(t *testing.T) {
					a := c.aead(t, unhex(v.key))
					n, ad, p, want := unhex(v.nonce), unhex(v.aad), unhex(v.plain), unhex(v.sealed)
					if got := a.Seal(nil, n, p, ad); !bytes.Equal(got, want) {
						t.Fatalf("Seal = %x", got)
					}
					got, err := a.Open(nil, n, want, ad)
					if err != nil || !bytes.Equal(got, p) {
						t.Fatalf("Open: %v", err)
					}
				})
			}
		})
	}
}

func TestAuthentication(t *testing.T) {
	for _, c := range candidates {
		t.Run(c.name, func(t *testing.T) {
			v := vectors[0]
			a := c.aead(t, unhex(v.key))
			n, ad, sealed := unhex(v.nonce), unhex(v.aad), unhex(v.sealed)
			// Every individual bit in ciphertext AND tag, AAD and valid nonce.
			for _, field := range []string{"ciphertext-and-tag", "aad", "nonce"} {
				t.Run(field, func(t *testing.T) {
					inputs := map[string][]byte{"ciphertext-and-tag": sealed, "aad": ad, "nonce": n}
					for bit := 0; bit < len(inputs[field])*8; bit++ {
						if field == "nonce" && bit == 7 {
							continue
						} // forbidden high bit tested separately
						bad := bytes.Clone(inputs[field])
						bad[bit/8] ^= 1 << (bit % 8)
						x, y, z := n, sealed, ad
						switch field {
						case "nonce":
							x = bad
						case "ciphertext-and-tag":
							y = bad
						case "aad":
							z = bad
						}
						if out, err := a.Open(nil, x, y, z); err == nil || len(out) != 0 {
							t.Fatalf("accepted bit %d", bit)
						}
					}
				})
			}
			for size := 0; size < a.Overhead(); size++ {
				// RU-WireGuard panics on short ciphertext instead of returning an
				// error. Preserve that finding explicitly; never hide an unexpected panic.
				shortPanic := panics(func() {
					if out, err := a.Open(nil, n, sealed[:size], ad); err == nil || len(out) != 0 {
						t.Fatalf("accepted truncated tag: %d", size)
					}
				})
				if shortPanic != (c.name == "ruwireguard-gosthopper") {
					t.Fatalf("short-ciphertext panic behavior changed: size %d", size)
				}
			}
			if c.name == "ruwireguard-gosthopper" {
				t.Log("KNOWN API LIMITATION: Open panics for ciphertext shorter than tag")
			}
			key := unhex(v.key)
			key[0] ^= 1
			if _, err := c.aead(t, key).Open(nil, n, sealed, ad); err == nil {
				t.Fatal("accepted wrong key")
			}
		})
	}
}

func panics(f func()) (yes bool) {
	defer func() { yes = recover() != nil }()
	f()
	return false
}

func TestEmptyInputsAndNonceRules(t *testing.T) {
	for _, c := range candidates {
		t.Run(c.name, func(t *testing.T) {
			a := c.aead(t, unhex(vectors[0].key))
			n := unhex(vectors[0].nonce)
			for _, lengths := range [][2]int{{0, 1}, {1, 0}, {15, 17}, {16, 16}, {17, 15}} {
				p, ad := make([]byte, lengths[0]), make([]byte, lengths[1])
				s := a.Seal(nil, n, p, ad)
				back, err := a.Open(nil, n, s, ad)
				if err != nil || !bytes.Equal(back, p) {
					t.Fatalf("roundtrip %v: %v", lengths, err)
				}
			}
			rejected := panics(func() { a.Seal(nil, n, nil, nil) })
			if rejected == c.acceptsBothEmpty {
				t.Fatal("both-empty behavior changed; reassess provider")
			}
			if c.acceptsBothEmpty {
				t.Log("KNOWN NONCONFORMANCE: Seal accepts both empty P and A (RFC 9058 section 4.1)")
			}
			bad := bytes.Clone(n)
			bad[0] |= 0x80
			if !panics(func() { a.Seal(nil, bad, []byte{1}, nil) }) {
				t.Fatal("Seal accepted high-bit nonce")
			}
			if !panics(func() { a.Seal(nil, n[:15], []byte{1}, nil) }) {
				t.Fatal("Seal accepted short nonce")
			}
		})
	}
}
