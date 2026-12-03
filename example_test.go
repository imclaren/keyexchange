package keyexchange_test

import (
	"bytes"
	"crypto/ecdh"
	"crypto/sha256"
	"fmt"
	"log"

	"github.com/imclaren/keyexchange"
)

// This example agrees a shared secret between two parties, Alice and Bob,
// and sends a message in each direction. Each party makes its own key pair,
// and the two exchange only their public keys.
func Example() {
	alice, err := keyexchange.New(ecdh.X25519(), sha256.New, keyexchange.NewHKDF(), keyexchange.NewAESGCM(), "")
	if err != nil {
		log.Fatal(err)
	}
	bob, err := keyexchange.New(ecdh.X25519(), sha256.New, keyexchange.NewHKDF(), keyexchange.NewAESGCM(), "")
	if err != nil {
		log.Fatal(err)
	}

	// Each party sets the other's public key, which also derives the
	// shared secret.
	if err := alice.SetExternalPublicKey(bob.PublicKey()); err != nil {
		log.Fatal(err)
	}
	if err := bob.SetExternalPublicKey(alice.PublicKey()); err != nil {
		log.Fatal(err)
	}

	// Alice encrypts, and Bob decrypts.
	plaintext := []byte("exampleplaintext")
	v, err := alice.Encrypt(plaintext, []byte("abc"))
	if err != nil {
		log.Fatal(err)
	}
	got, err := bob.DecryptAEADStore(v)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(bytes.Equal(got, plaintext))

	// Bob encrypts, and Alice decrypts.
	v, err = bob.Encrypt(plaintext, []byte("abc"))
	if err != nil {
		log.Fatal(err)
	}
	got, err = alice.DecryptAEADStore(v)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(bytes.Equal(got, plaintext))
	// Output:
	// true
	// true
}

// This example sends a value as JSON, with the time of sending as the
// additional data. The receiving side refuses a message whose time is not
// later than that of the last message that it accepted, or which is more
// than 50 milliseconds from its own clock.
func Example_json() {
	alice, err := keyexchange.New_Curve25519_SHA256_HKDF_AESGCM("")
	if err != nil {
		log.Fatal(err)
	}
	bob, err := keyexchange.New_Curve25519_SHA256_HKDF_AESGCM(alice.PublicKey())
	if err != nil {
		log.Fatal(err)
	}
	if err := alice.SetExternalPublicKey(bob.PublicKey()); err != nil {
		log.Fatal(err)
	}

	type request struct {
		Type string
		ID   string
	}
	b, err := alice.EncodeJSONAndEncryptToJSON(
		request{Type: "deleteItem", ID: "7"},
		keyexchange.CurrentTimestampBytes(),
	)
	if err != nil {
		log.Fatal(err)
	}

	var latest int64
	var got request
	err = bob.UnmarshalJSONAndDecryptFromJSONWithADCheck(b, &got, func(additionalData []byte) (bool, error) {
		ok, ts, err := keyexchange.AuthTimestamp(additionalData, latest)
		if ok {
			latest = ts
		}
		return ok, err
	})
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(got.Type, got.ID)
	// Output:
	// deleteItem 7
}
