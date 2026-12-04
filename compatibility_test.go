package keyexchange

import (
	"crypto/ecdh"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"hash"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	assert "github.com/stretchr/testify/require"
)

// A ciphertext shorter than the nonce returns an error and does not panic.
func TestAESGCMDecryptShortCiphertext(t *testing.T) {
	key := make([]byte, 32)
	nonce := make([]byte, 12)
	for _, n := range []int{0, 1, 11, 12, 27} {
		_, err := NewAESGCM().Decrypt(key, make([]byte, n), nonce, nil)
		assert.Error(t, err)
	}
}

// Concurrent encryptions on one store, which share one HKDF, each produce a
// message that decrypts.
func TestStoreConcurrentEncrypt(t *testing.T) {
	kdf := NewHKDF()
	alice, err := New(ecdh.X25519(), sha256.New, kdf, NewAESGCM(), "")
	assert.NoError(t, err)
	bob, err := New(ecdh.X25519(), sha256.New, kdf, NewAESGCM(), alice.PublicKey())
	assert.NoError(t, err)
	assert.NoError(t, alice.SetExternalPublicKey(bob.PublicKey()))

	var wg sync.WaitGroup
	errs := make(chan error, 400)
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 50; j++ {
				v, err := alice.Encrypt([]byte("exampleplaintext"), []byte("abc"))
				if err != nil {
					errs <- err
					continue
				}
				if _, err := bob.DecryptAEADStore(v); err != nil {
					errs <- err
				}
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
}

// Every hash works with both ciphers, and the derived key has the cipher's
// size.
func TestStoreHashesWithEachCipher(t *testing.T) {
	for _, h := range []func() hash.Hash{sha256.New, sha512.New384, sha512.New} {
		for _, aead := range []AEAD{NewAESGCM(), NewChaCha20Poly1305()} {
			alice, err := New(ecdh.X25519(), h, NewHKDF(), aead, "")
			assert.NoError(t, err)
			bob, err := New(ecdh.X25519(), h, NewHKDF(), aead, alice.PublicKey())
			assert.NoError(t, err)
			assert.NoError(t, alice.SetExternalPublicKey(bob.PublicKey()))
			v, err := alice.Encrypt([]byte("exampleplaintext"), []byte("abc"))
			assert.NoError(t, err)
			assert.Len(t, v.KDFNonce, h().Size())
			b, err := bob.DecryptAEADStore(v)
			assert.NoError(t, err)
			assert.Equal(t, []byte("exampleplaintext"), b)
		}
	}
}

// With SHA-256 the derived key, and so the ciphertext, are unchanged.
func TestStoreSHA256Unchanged(t *testing.T) {
	alice, err := New_Curve25519_SHA256_HKDF_AESGCM_WithPrivateKey(
		"DDooYaf2wbGQ2V1MWj8jM+KxLxu6apnMYetwdHMY4vI=",
		"dXuLU5sg+svTjqnk6UvWidfJS4DeDBbs037A4fPhAiU=",
	)
	assert.NoError(t, err)
	aeadNonce, _ := base64.StdEncoding.DecodeString("hAqd8PI6RlEhVikF")
	v, err := alice.EncryptWithNonces([]byte("4780bf3061ebbaab7562d3ef"), []byte("exampleplaintext"), aeadNonce, []byte("abc"))
	assert.NoError(t, err)
	assert.Equal(t, "hAqd8PI6RlEhVikFlLWMvnibSUxvhIKue/0opwrnrJduO/8Lt/xF52C+wIk=", base64.StdEncoding.EncodeToString(v.Ciphertext))
}

// Known answers for SHA-384 and SHA-512, which the tests of
// SwiftKeyExchange also check.
func TestStoreSHA384AndSHA512KnownAnswers(t *testing.T) {
	aeadNonce, _ := base64.StdEncoding.DecodeString("hAqd8PI6RlEhVikF")
	for _, c := range []struct {
		hash func() hash.Hash
		want string
	}{
		{sha512.New384, "hAqd8PI6RlEhVikFOrazp9P2oOQOLBIUPvUVjQCb7YIxMskX1ymShAz0BOo="},
		{sha512.New, "hAqd8PI6RlEhVikFqgW7Bu2ZtccZ7QQOZR3XGsy2WOcFnDNI6mz5FTZ1C4c="},
	} {
		s, err := NewWithPrivateKey(ecdh.X25519(), c.hash, NewHKDF(), NewAESGCM(),
			"DDooYaf2wbGQ2V1MWj8jM+KxLxu6apnMYetwdHMY4vI=",
			"dXuLU5sg+svTjqnk6UvWidfJS4DeDBbs037A4fPhAiU=",
		)
		assert.NoError(t, err)
		v, err := s.EncryptWithNonces([]byte("4780bf3061ebbaab7562d3ef"), []byte("exampleplaintext"), aeadNonce, []byte("abc"))
		assert.NoError(t, err)
		assert.Equal(t, c.want, base64.StdEncoding.EncodeToString(v.Ciphertext))
	}
}

// A NIST public key is accepted both in Go's 65-byte form and in CryptoKit's
// 64-byte raw form, which leaves out the leading 0x04 byte.
func TestNISTPublicKeyRawForm(t *testing.T) {
	for _, curve := range []ecdh.Curve{ecdh.P256(), ecdh.P384(), ecdh.P521()} {
		alice, err := New(curve, sha256.New, NewHKDF(), NewAESGCM(), "")
		assert.NoError(t, err)
		bob, err := New(curve, sha256.New, NewHKDF(), NewAESGCM(), alice.PublicKey())
		assert.NoError(t, err)

		full := alice.X963RepresentationPublicKey()
		raw := base64.StdEncoding.EncodeToString(full[1:])
		assert.NoError(t, bob.SetExternalPublicKey(raw))
		assert.Equal(t, raw, bob.ExternalPublicKey())
		assert.NoError(t, alice.SetExternalPublicKey(bob.PublicKey()))
		assert.Equal(t, alice.SharedSecret(), bob.SharedSecret())

		// What a store sends is unchanged.
		assert.Equal(t, base64.StdEncoding.EncodeToString(full), alice.PublicKey())
	}
}

func TestAuthTimestampErrors(t *testing.T) {
	now := time.Now().UTC().UnixMilli()

	_, _, err := AuthTimestamp([]byte(strconv.FormatInt(now-10000, 10)), 0)
	assert.Error(t, err)
	assert.True(t, strings.Contains(err.Error(), "past"), err.Error())

	_, _, err = AuthTimestamp([]byte(strconv.FormatInt(now+10000, 10)), 0)
	assert.Error(t, err)
	assert.True(t, strings.Contains(err.Error(), "future"), err.Error())

	ok, _, err := AuthTimestamp([]byte(strconv.FormatInt(now, 10)), 0)
	assert.NoError(t, err)
	assert.True(t, ok)
}

// Known P-256 keys and secret, which the tests of SwiftKeyExchange also
// check. The external key is given in CryptoKit's raw form.
func TestP256KnownAnswer(t *testing.T) {
	bobPublicKey, _ := base64.StdEncoding.DecodeString("BP76+CUSl+tATnjzFxBUYoZWoGP+tcx5+JkmoyemUWqTrM3nvxXqFSRUlB0mlsPY+N81HfhGWSA+j9eMzUYYIv4=")
	s, err := NewWithPrivateKey(ecdh.P256(), sha256.New, NewHKDF(), NewAESGCM(),
		"LEbSCHNxaOVO4EEAD9ElKI+8pRMedR4PKR1REbBJ9wM=",
		base64.StdEncoding.EncodeToString(bobPublicKey[1:]),
	)
	assert.NoError(t, err)
	assert.Equal(t, "DMnY8cq+TbSMA+jBavKNOSPT/YV/wFv7pvt+GvXpNQo=", s.SharedSecret())
	assert.Equal(t, "BD2jyNrTorvWtZE8Wcxrg3vdewbk0Rxl2yRqclYdvUSXT1KDsvX7d2GoOlMjiyqNqfJCB9BcI8sRClMhgjMurB8=", s.PublicKey())
}
