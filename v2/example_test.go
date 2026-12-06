package keyexchange_test

import (
	"fmt"

	keyexchange "github.com/imclaren/keyexchange/v2"
)

// The recipient, for example a Swift app, makes an X-Wing key pair and sends
// its public key. The sender, for example a Go program, starts a session to
// that key and sends the encapsulated key with its messages.
func Example() {
	cs := keyexchange.XWingMLKEM768X25519_SHA256_AES_GCM_256

	// The recipient.
	priv, err := cs.GenerateKey()
	if err != nil {
		panic(err)
	}
	publicKey := priv.PublicKey().Bytes() // CryptoKit's rawRepresentation.

	// The sender.
	pub, err := cs.NewPublicKey(publicKey)
	if err != nil {
		panic(err)
	}
	info := []byte("example app, version 1")
	enc, sender, err := cs.NewSender(pub, info)
	if err != nil {
		panic(err)
	}
	ciphertext, err := sender.Seal([]byte("message 1"), []byte("hello"))
	if err != nil {
		panic(err)
	}

	// The recipient opens the session with the encapsulated key.
	recipient, err := cs.NewRecipient(enc, priv, info)
	if err != nil {
		panic(err)
	}
	plaintext, err := recipient.Open([]byte("message 1"), ciphertext)
	if err != nil {
		panic(err)
	}
	fmt.Println(string(plaintext), cs.IsPostQuantum())
	// Output: hello true
}

// Seal and Open encrypt each message in a session of its own, so that
// messages may be lost or arrive in any order.
func ExampleCiphersuite_Seal() {
	cs := keyexchange.XWingMLKEM768X25519_SHA256_AES_GCM_256
	priv, _ := cs.GenerateKey()

	message, err := cs.Seal(priv.PublicKey(), []byte("info"), []byte("one message"))
	if err != nil {
		panic(err)
	}
	plaintext, err := cs.Open(priv, []byte("info"), message)
	if err != nil {
		panic(err)
	}
	fmt.Println(string(plaintext))
	// Output: one message
}
