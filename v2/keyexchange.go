// Package keyexchange encrypts messages between a Go program and a Swift
// app with post-quantum HPKE (RFC 9180), on every macOS version from 12.
//
// It is a thin layer over the Go standard library's crypto/hpke. It names
// the ciphersuites that Apple's CryptoKit offers, by CryptoKit's names, so
// that a Go program and a Swift app choose the same suite, and it states
// the key formats in which the two sides exchange keys. It does no
// cryptography of its own.
//
// The Swift counterpart is github.com/imclaren/SwiftKeyExchange version 2,
// which uses CryptoKit where the system provides the feature and this
// module, compiled into the package, where it does not.
//
// # Key formats
//
// A public key is the output of SerializePublicKey and a private key the
// output of SerializePrivateKey, as RFC 9180 defines them. These are the
// bytes of hpke.PublicKey.Bytes and hpke.PrivateKey.Bytes, and they match
// CryptoKit's representations as follows.
//
//   - X-Wing: the public key is CryptoKit's rawRepresentation (1216 bytes),
//     and the private key is its seedRepresentation (32 bytes).
//   - P-256, P-384 and P-521: the public key is CryptoKit's
//     x963Representation, and the private key is its rawRepresentation.
//   - X25519: both keys are CryptoKit's rawRepresentation (32 bytes).
package keyexchange

import (
	"crypto/hpke"
	"fmt"
)

// The KEM identifiers of RFC 9180 and of X-Wing, for the KEMs that
// CryptoKit offers.
const (
	KEMP256HKDFSHA256       uint16 = 0x0010
	KEMP384HKDFSHA384       uint16 = 0x0011
	KEMP521HKDFSHA512       uint16 = 0x0012
	KEMCurve25519HKDFSHA256 uint16 = 0x0020
	KEMXWingMLKEM768X25519  uint16 = 0x647a
)

// The KDF identifiers of RFC 9180.
const (
	KDFHKDFSHA256 uint16 = 0x0001
	KDFHKDFSHA384 uint16 = 0x0002
	KDFHKDFSHA512 uint16 = 0x0003
)

// The AEAD identifiers of RFC 9180.
const (
	AEADAESGCM128        uint16 = 0x0001
	AEADAESGCM256        uint16 = 0x0002
	AEADChaCha20Poly1305 uint16 = 0x0003
	AEADExportOnly       uint16 = 0xffff
)

// Ciphersuite is one combination of a KEM, a KDF and an AEAD. Every
// combination of the identifiers above is valid, and the named
// ciphersuites below are the ones that CryptoKit defines.
type Ciphersuite struct {
	KEM  uint16
	KDF  uint16
	AEAD uint16
}

// The ciphersuites that CryptoKit names, under CryptoKit's names.
var (
	// XWingMLKEM768X25519_SHA256_AES_GCM_256 is the post-quantum suite. It
	// is the default for new code.
	XWingMLKEM768X25519_SHA256_AES_GCM_256 = Ciphersuite{KEMXWingMLKEM768X25519, KDFHKDFSHA256, AEADAESGCM256}
	P256_SHA256_AES_GCM_256                = Ciphersuite{KEMP256HKDFSHA256, KDFHKDFSHA256, AEADAESGCM256}
	P384_SHA384_AES_GCM_256                = Ciphersuite{KEMP384HKDFSHA384, KDFHKDFSHA384, AEADAESGCM256}
	P521_SHA512_AES_GCM_256                = Ciphersuite{KEMP521HKDFSHA512, KDFHKDFSHA512, AEADAESGCM256}
	Curve25519_SHA256_ChachaPoly           = Ciphersuite{KEMCurve25519HKDFSHA256, KDFHKDFSHA256, AEADChaCha20Poly1305}
)

// IsPostQuantum reports whether the suite's KEM resists a quantum computer.
// Of the KEMs that CryptoKit offers, only X-Wing does.
func (c Ciphersuite) IsPostQuantum() bool {
	return c.KEM == KEMXWingMLKEM768X25519
}

// Parts returns the standard library's KEM, KDF and AEAD for the suite. It
// returns an error for an identifier that crypto/hpke does not know, or for
// a KEM that CryptoKit does not offer.
func (c Ciphersuite) Parts() (hpke.KEM, hpke.KDF, hpke.AEAD, error) {
	switch c.KEM {
	case KEMP256HKDFSHA256, KEMP384HKDFSHA384, KEMP521HKDFSHA512, KEMCurve25519HKDFSHA256, KEMXWingMLKEM768X25519:
	default:
		return nil, nil, nil, fmt.Errorf("keyexchange: KEM 0x%04x is not one that CryptoKit offers", c.KEM)
	}
	kem, err := hpke.NewKEM(c.KEM)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("keyexchange: %w", err)
	}
	kdf, err := hpke.NewKDF(c.KDF)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("keyexchange: %w", err)
	}
	aead, err := hpke.NewAEAD(c.AEAD)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("keyexchange: %w", err)
	}
	return kem, kdf, aead, nil
}

// GenerateKey makes a new private key for the suite's KEM.
func (c Ciphersuite) GenerateKey() (hpke.PrivateKey, error) {
	kem, _, _, err := c.Parts()
	if err != nil {
		return nil, err
	}
	return kem.GenerateKey()
}

// NewPublicKey reads a public key in the format that the package
// documentation describes.
func (c Ciphersuite) NewPublicKey(b []byte) (hpke.PublicKey, error) {
	kem, _, _, err := c.Parts()
	if err != nil {
		return nil, err
	}
	return kem.NewPublicKey(b)
}

// NewPrivateKey reads a private key in the format that the package
// documentation describes.
func (c Ciphersuite) NewPrivateKey(b []byte) (hpke.PrivateKey, error) {
	kem, _, _, err := c.Parts()
	if err != nil {
		return nil, err
	}
	return kem.NewPrivateKey(b)
}

// NewSender starts a session that encrypts messages to the holder of pub.
// The returned encapsulated key must reach the recipient, which needs it to
// open the session. Messages of one session must be opened in the order in
// which they were sealed.
func (c Ciphersuite) NewSender(pub hpke.PublicKey, info []byte) (encapsulatedKey []byte, s *hpke.Sender, err error) {
	_, kdf, aead, err := c.Parts()
	if err != nil {
		return nil, nil, err
	}
	return hpke.NewSender(pub, kdf, aead, info)
}

// NewRecipient opens a session that a sender started with NewSender.
func (c Ciphersuite) NewRecipient(encapsulatedKey []byte, priv hpke.PrivateKey, info []byte) (*hpke.Recipient, error) {
	_, kdf, aead, err := c.Parts()
	if err != nil {
		return nil, err
	}
	return hpke.NewRecipient(encapsulatedKey, priv, kdf, aead, info)
}

// Seal encrypts one message on its own, in a session of its own. The result
// is the encapsulated key followed by the ciphertext, as hpke.Seal returns
// it. Each message can then be opened without the others, so messages may
// be lost or arrive in any order, at the cost of one key encapsulation for
// each message.
func (c Ciphersuite) Seal(pub hpke.PublicKey, info, plaintext []byte) ([]byte, error) {
	_, kdf, aead, err := c.Parts()
	if err != nil {
		return nil, err
	}
	return hpke.Seal(pub, kdf, aead, info, plaintext)
}

// Open decrypts a message that Seal encrypted.
func (c Ciphersuite) Open(priv hpke.PrivateKey, info, ciphertext []byte) ([]byte, error) {
	_, kdf, aead, err := c.Parts()
	if err != nil {
		return nil, err
	}
	return hpke.Open(priv, kdf, aead, info, ciphertext)
}
