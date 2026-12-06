package keyexchange

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"os"
	"testing"
)

var named = map[string]Ciphersuite{
	"XWingMLKEM768X25519_SHA256_AES_GCM_256": XWingMLKEM768X25519_SHA256_AES_GCM_256,
	"P256_SHA256_AES_GCM_256":                P256_SHA256_AES_GCM_256,
	"P384_SHA384_AES_GCM_256":                P384_SHA384_AES_GCM_256,
	"P521_SHA512_AES_GCM_256":                P521_SHA512_AES_GCM_256,
	"Curve25519_SHA256_ChachaPoly":           Curve25519_SHA256_ChachaPoly,
}

// The key sizes that CryptoKit's representations have, as the package
// documentation states them.
var keySizes = map[uint16][2]int{
	KEMXWingMLKEM768X25519:  {32, 1216},
	KEMP256HKDFSHA256:       {32, 65},
	KEMP384HKDFSHA384:       {48, 97},
	KEMP521HKDFSHA512:       {66, 133},
	KEMCurve25519HKDFSHA256: {32, 32},
}

func TestSessionsAndKeyFormats(t *testing.T) {
	for name, cs := range named {
		t.Run(name, func(t *testing.T) {
			priv, err := cs.GenerateKey()
			if err != nil {
				t.Fatal(err)
			}
			privBytes, err := priv.Bytes()
			if err != nil {
				t.Fatal(err)
			}
			pubBytes := priv.PublicKey().Bytes()
			if want := keySizes[cs.KEM]; len(privBytes) != want[0] || len(pubBytes) != want[1] {
				t.Fatalf("key sizes %d and %d, want %v", len(privBytes), len(pubBytes), want)
			}

			// The keys survive their serialization.
			priv2, err := cs.NewPrivateKey(privBytes)
			if err != nil {
				t.Fatal(err)
			}
			pub, err := cs.NewPublicKey(pubBytes)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(priv2.PublicKey().Bytes(), pubBytes) {
				t.Fatal("the restored private key has another public key")
			}

			info := []byte("info")
			enc, s, err := cs.NewSender(pub, info)
			if err != nil {
				t.Fatal(err)
			}
			r, err := cs.NewRecipient(enc, priv2, info)
			if err != nil {
				t.Fatal(err)
			}
			for _, m := range []string{"one", "two", ""} {
				ct, err := s.Seal([]byte("aad"), []byte(m))
				if err != nil {
					t.Fatal(err)
				}
				pt, err := r.Open([]byte("aad"), ct)
				if err != nil || string(pt) != m {
					t.Fatalf("open %q: %q, %v", m, pt, err)
				}
			}
			a, _ := s.Export("ctx", 32)
			b, _ := r.Export("ctx", 32)
			if len(a) != 32 || !bytes.Equal(a, b) {
				t.Fatal("the exported secrets differ")
			}

			// Single messages open on their own, and a changed one fails.
			one, err := cs.Seal(pub, info, []byte("alone"))
			if err != nil {
				t.Fatal(err)
			}
			if pt, err := cs.Open(priv, info, one); err != nil || string(pt) != "alone" {
				t.Fatalf("open single: %q, %v", pt, err)
			}
			one[len(one)-1] ^= 1
			if _, err := cs.Open(priv, info, one); err == nil {
				t.Fatal("a changed message opened")
			}
		})
	}
}

func TestMessagesOpenOnlyInOrder(t *testing.T) {
	cs := XWingMLKEM768X25519_SHA256_AES_GCM_256
	priv, _ := cs.GenerateKey()
	enc, s, _ := cs.NewSender(priv.PublicKey(), nil)
	r, _ := cs.NewRecipient(enc, priv, nil)
	first, _ := s.Seal(nil, []byte("first"))
	second, _ := s.Seal(nil, []byte("second"))
	if _, err := r.Open(nil, second); err == nil {
		t.Fatal("the second message opened before the first")
	}
	_ = first
}

func TestOnlyCryptoKitKEMs(t *testing.T) {
	if _, _, _, err := (Ciphersuite{KEM: 0x0041, KDF: KDFHKDFSHA256, AEAD: AEADAESGCM256}).Parts(); err == nil {
		t.Fatal("ML-KEM-768 alone was accepted, but CryptoKit does not offer it in HPKE")
	}
	if _, _, _, err := (Ciphersuite{KEM: KEMXWingMLKEM768X25519, KDF: 0x0099, AEAD: AEADAESGCM256}).Parts(); err == nil {
		t.Fatal("an unknown KDF was accepted")
	}
	if !XWingMLKEM768X25519_SHA256_AES_GCM_256.IsPostQuantum() || P256_SHA256_AES_GCM_256.IsPostQuantum() {
		t.Fatal("IsPostQuantum is wrong")
	}
}

// TestCryptoKitMessages opens messages that CryptoKit encrypted on macOS 27,
// which testdata/cryptokit-fixtures.swift wrote.
func TestCryptoKitMessages(t *testing.T) {
	raw, err := os.ReadFile("testdata/cryptokit.json")
	if err != nil {
		t.Fatal(err)
	}
	var fixtures []struct {
		Suite                   string
		KEM, KDF, AEAD          uint16
		PrivateKey, PublicKey   string
		Info, AAD               string
		EncapsulatedKey         string
		Ciphertexts, Plaintexts []string
		ExportContext, Exported string
	}
	if err := json.Unmarshal(raw, &fixtures); err != nil {
		t.Fatal(err)
	}
	if len(fixtures) != len(named) {
		t.Fatalf("%d fixtures, want %d", len(fixtures), len(named))
	}
	d := func(s string) []byte {
		b, err := base64.StdEncoding.DecodeString(s)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	for _, f := range fixtures {
		t.Run(f.Suite, func(t *testing.T) {
			cs := Ciphersuite{f.KEM, f.KDF, f.AEAD}
			if cs != named[f.Suite] {
				t.Fatalf("CryptoKit's %s is %+v here, but this package names %+v", f.Suite, cs, named[f.Suite])
			}
			priv, err := cs.NewPrivateKey(d(f.PrivateKey))
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(priv.PublicKey().Bytes(), d(f.PublicKey)) {
				t.Fatal("CryptoKit's private key gives another public key in Go")
			}
			r, err := cs.NewRecipient(d(f.EncapsulatedKey), priv, d(f.Info))
			if err != nil {
				t.Fatal(err)
			}
			for i, c := range f.Ciphertexts {
				pt, err := r.Open(d(f.AAD), d(c))
				if err != nil || !bytes.Equal(pt, d(f.Plaintexts[i])) {
					t.Fatalf("message %d: %q, %v", i, pt, err)
				}
			}
			ex, err := r.Export(string(d(f.ExportContext)), 32)
			if err != nil || !bytes.Equal(ex, d(f.Exported)) {
				t.Fatal("the exported secret differs from CryptoKit's")
			}
		})
	}
}
