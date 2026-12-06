// Command swiftbridge is the C interface through which SwiftKeyExchange
// calls the Go standard library on macOS versions whose CryptoKit lacks a
// feature. It is built with "go build -buildmode=c-archive" and is not a
// program to run.
//
// Every function only copies bytes between C and the standard library's
// crypto/hpke, crypto/mlkem, crypto/sha3 and crypto/elliptic, and does no
// cryptography of its own.
//
// Each function returns 0 on success and 1 on failure. On failure, *errOut
// holds a message that the caller must release with KXFree. Every output
// buffer is allocated with malloc and must also be released with KXFree.
// A session handle must be released with KXHandleDelete. A session is not
// safe for concurrent use.
package main

/*
#include <stdint.h>
#include <stdlib.h>
*/
import "C"

import (
	"crypto/elliptic"
	"crypto/hpke"
	"crypto/mlkem"
	"crypto/sha3"
	"errors"
	"fmt"
	"runtime/cgo"
	"unsafe"

	keyexchange "github.com/imclaren/keyexchange/v2"
)

func main() {}

func goBytes(p *C.uint8_t, n C.size_t) []byte {
	if p == nil || n == 0 {
		return []byte{}
	}
	return C.GoBytes(unsafe.Pointer(p), C.int(n))
}

func setBytes(out **C.uint8_t, outLen *C.size_t, b []byte) {
	n := len(b)
	p := C.malloc(C.size_t(n + 1)) // One more byte, so that an empty result is not a nil pointer.
	if n > 0 {
		copy(unsafe.Slice((*byte)(p), n), b)
	}
	*out = (*C.uint8_t)(p)
	*outLen = C.size_t(n)
}

func fail(errOut **C.char, err error) C.int {
	if errOut != nil {
		*errOut = C.CString(err.Error())
	}
	return 1
}

func suite(kem, kdf, aead C.uint16_t) keyexchange.Ciphersuite {
	return keyexchange.Ciphersuite{KEM: uint16(kem), KDF: uint16(kdf), AEAD: uint16(aead)}
}

// KXFree releases a buffer or a message that this library returned.
//
//export KXFree
func KXFree(p unsafe.Pointer) { C.free(p) }

// KXHandleDelete releases a session.
//
//export KXHandleDelete
func KXHandleDelete(h C.uintptr_t) { cgo.Handle(h).Delete() }

// KXHPKEGenerateKey makes a key pair for a KEM.
//
//export KXHPKEGenerateKey
func KXHPKEGenerateKey(kem C.uint16_t, priv **C.uint8_t, privLen *C.size_t, pub **C.uint8_t, pubLen *C.size_t, errOut **C.char) C.int {
	k, err := kemSuite(kem).GenerateKey()
	if err != nil {
		return fail(errOut, err)
	}
	pb, err := k.Bytes()
	if err != nil {
		return fail(errOut, err)
	}
	setBytes(priv, privLen, pb)
	setBytes(pub, pubLen, k.PublicKey().Bytes())
	return 0
}

// KXHPKEPublicKey returns the public key of a private key.
//
//export KXHPKEPublicKey
func KXHPKEPublicKey(kem C.uint16_t, priv *C.uint8_t, privLen C.size_t, pub **C.uint8_t, pubLen *C.size_t, errOut **C.char) C.int {
	k, err := kemSuite(kem).NewPrivateKey(goBytes(priv, privLen))
	if err != nil {
		return fail(errOut, err)
	}
	setBytes(pub, pubLen, k.PublicKey().Bytes())
	return 0
}

// KXHPKESenderNew starts a sending session.
//
//export KXHPKESenderNew
func KXHPKESenderNew(kem, kdf, aead C.uint16_t, pub *C.uint8_t, pubLen C.size_t, info *C.uint8_t, infoLen C.size_t, enc **C.uint8_t, encLen *C.size_t, handle *C.uintptr_t, errOut **C.char) C.int {
	s := suite(kem, kdf, aead)
	pk, err := s.NewPublicKey(goBytes(pub, pubLen))
	if err != nil {
		return fail(errOut, err)
	}
	e, sender, err := s.NewSender(pk, goBytes(info, infoLen))
	if err != nil {
		return fail(errOut, err)
	}
	setBytes(enc, encLen, e)
	*handle = C.uintptr_t(cgo.NewHandle(sender))
	return 0
}

// KXHPKESenderSeal encrypts the next message of a sending session.
//
//export KXHPKESenderSeal
func KXHPKESenderSeal(h C.uintptr_t, aad *C.uint8_t, aadLen C.size_t, pt *C.uint8_t, ptLen C.size_t, out **C.uint8_t, outLen *C.size_t, errOut **C.char) C.int {
	sender, ok := cgo.Handle(h).Value().(*hpke.Sender)
	if !ok {
		return fail(errOut, errors.New("swiftbridge: the handle is not a sending session"))
	}
	ct, err := sender.Seal(goBytes(aad, aadLen), goBytes(pt, ptLen))
	if err != nil {
		return fail(errOut, err)
	}
	setBytes(out, outLen, ct)
	return 0
}

// KXHPKESenderExport derives a secret from a sending session.
//
//export KXHPKESenderExport
func KXHPKESenderExport(h C.uintptr_t, ctx *C.uint8_t, ctxLen C.size_t, length C.size_t, out **C.uint8_t, outLen *C.size_t, errOut **C.char) C.int {
	sender, ok := cgo.Handle(h).Value().(*hpke.Sender)
	if !ok {
		return fail(errOut, errors.New("swiftbridge: the handle is not a sending session"))
	}
	b, err := sender.Export(string(goBytes(ctx, ctxLen)), int(length))
	if err != nil {
		return fail(errOut, err)
	}
	setBytes(out, outLen, b)
	return 0
}

// KXHPKERecipientNew opens a receiving session.
//
//export KXHPKERecipientNew
func KXHPKERecipientNew(kem, kdf, aead C.uint16_t, enc *C.uint8_t, encLen C.size_t, priv *C.uint8_t, privLen C.size_t, info *C.uint8_t, infoLen C.size_t, handle *C.uintptr_t, errOut **C.char) C.int {
	s := suite(kem, kdf, aead)
	k, err := s.NewPrivateKey(goBytes(priv, privLen))
	if err != nil {
		return fail(errOut, err)
	}
	r, err := s.NewRecipient(goBytes(enc, encLen), k, goBytes(info, infoLen))
	if err != nil {
		return fail(errOut, err)
	}
	*handle = C.uintptr_t(cgo.NewHandle(r))
	return 0
}

// KXHPKERecipientOpen decrypts the next message of a receiving session.
//
//export KXHPKERecipientOpen
func KXHPKERecipientOpen(h C.uintptr_t, aad *C.uint8_t, aadLen C.size_t, ct *C.uint8_t, ctLen C.size_t, out **C.uint8_t, outLen *C.size_t, errOut **C.char) C.int {
	r, ok := cgo.Handle(h).Value().(*hpke.Recipient)
	if !ok {
		return fail(errOut, errors.New("swiftbridge: the handle is not a receiving session"))
	}
	pt, err := r.Open(goBytes(aad, aadLen), goBytes(ct, ctLen))
	if err != nil {
		return fail(errOut, err)
	}
	setBytes(out, outLen, pt)
	return 0
}

// KXHPKERecipientExport derives a secret from a receiving session.
//
//export KXHPKERecipientExport
func KXHPKERecipientExport(h C.uintptr_t, ctx *C.uint8_t, ctxLen C.size_t, length C.size_t, out **C.uint8_t, outLen *C.size_t, errOut **C.char) C.int {
	r, ok := cgo.Handle(h).Value().(*hpke.Recipient)
	if !ok {
		return fail(errOut, errors.New("swiftbridge: the handle is not a receiving session"))
	}
	b, err := r.Export(string(goBytes(ctx, ctxLen)), int(length))
	if err != nil {
		return fail(errOut, err)
	}
	setBytes(out, outLen, b)
	return 0
}

// mlkemKey reads a decapsulation key from its 64-byte seed.
func mlkemKey(level C.int, seed []byte) (dk interface {
	Decapsulate([]byte) ([]byte, error)
}, ek []byte, err error) {
	switch level {
	case 768:
		k, err := mlkem.NewDecapsulationKey768(seed)
		if err != nil {
			return nil, nil, err
		}
		return k, k.EncapsulationKey().Bytes(), nil
	case 1024:
		k, err := mlkem.NewDecapsulationKey1024(seed)
		if err != nil {
			return nil, nil, err
		}
		return k, k.EncapsulationKey().Bytes(), nil
	}
	return nil, nil, fmt.Errorf("swiftbridge: ML-KEM-%d is not a parameter set", level)
}

// KXMLKEMGenerate makes an ML-KEM key pair. The private key is its 64-byte
// seed, which is CryptoKit's seedRepresentation.
//
//export KXMLKEMGenerate
func KXMLKEMGenerate(level C.int, seed **C.uint8_t, seedLen *C.size_t, pub **C.uint8_t, pubLen *C.size_t, errOut **C.char) C.int {
	var s, p []byte
	switch level {
	case 768:
		k, err := mlkem.GenerateKey768()
		if err != nil {
			return fail(errOut, err)
		}
		s, p = k.Bytes(), k.EncapsulationKey().Bytes()
	case 1024:
		k, err := mlkem.GenerateKey1024()
		if err != nil {
			return fail(errOut, err)
		}
		s, p = k.Bytes(), k.EncapsulationKey().Bytes()
	default:
		return fail(errOut, fmt.Errorf("swiftbridge: ML-KEM-%d is not a parameter set", level))
	}
	setBytes(seed, seedLen, s)
	setBytes(pub, pubLen, p)
	return 0
}

// KXMLKEMPublicKey returns the public key of a seed.
//
//export KXMLKEMPublicKey
func KXMLKEMPublicKey(level C.int, seed *C.uint8_t, seedLen C.size_t, pub **C.uint8_t, pubLen *C.size_t, errOut **C.char) C.int {
	_, ek, err := mlkemKey(level, goBytes(seed, seedLen))
	if err != nil {
		return fail(errOut, err)
	}
	setBytes(pub, pubLen, ek)
	return 0
}

// KXMLKEMEncapsulate makes a shared secret and its encapsulation for a
// public key.
//
//export KXMLKEMEncapsulate
func KXMLKEMEncapsulate(level C.int, pub *C.uint8_t, pubLen C.size_t, secret **C.uint8_t, secretLen *C.size_t, enc **C.uint8_t, encLen *C.size_t, errOut **C.char) C.int {
	var ss, ct []byte
	switch level {
	case 768:
		k, err := mlkem.NewEncapsulationKey768(goBytes(pub, pubLen))
		if err != nil {
			return fail(errOut, err)
		}
		ss, ct = k.Encapsulate()
	case 1024:
		k, err := mlkem.NewEncapsulationKey1024(goBytes(pub, pubLen))
		if err != nil {
			return fail(errOut, err)
		}
		ss, ct = k.Encapsulate()
	default:
		return fail(errOut, fmt.Errorf("swiftbridge: ML-KEM-%d is not a parameter set", level))
	}
	setBytes(secret, secretLen, ss)
	setBytes(enc, encLen, ct)
	return 0
}

// KXMLKEMDecapsulate recovers the shared secret from an encapsulation.
//
//export KXMLKEMDecapsulate
func KXMLKEMDecapsulate(level C.int, seed *C.uint8_t, seedLen C.size_t, enc *C.uint8_t, encLen C.size_t, secret **C.uint8_t, secretLen *C.size_t, errOut **C.char) C.int {
	dk, _, err := mlkemKey(level, goBytes(seed, seedLen))
	if err != nil {
		return fail(errOut, err)
	}
	ss, err := dk.Decapsulate(goBytes(enc, encLen))
	if err != nil {
		return fail(errOut, err)
	}
	setBytes(secret, secretLen, ss)
	return 0
}

func newSHA3(bits C.int) (*sha3.SHA3, error) {
	switch bits {
	case 256:
		return sha3.New256(), nil
	case 384:
		return sha3.New384(), nil
	case 512:
		return sha3.New512(), nil
	}
	return nil, fmt.Errorf("swiftbridge: SHA3-%d is not supported", bits)
}

// sha3State restores a SHA-3 state that KXSHA3Update returned. The state is
// held by the caller, so that a copy of a hash in Swift is independent of
// the original, as a CryptoKit hash is.
func sha3State(bits C.int, state *C.uint8_t, stateLen C.size_t) (*sha3.SHA3, error) {
	h, err := newSHA3(bits)
	if err != nil {
		return nil, err
	}
	if stateLen > 0 {
		if err := h.UnmarshalBinary(goBytes(state, stateLen)); err != nil {
			return nil, err
		}
	}
	return h, nil
}

// KXSHA3Update adds data to a SHA-3 state and returns the new state. An
// empty state is the start of a hash.
//
//export KXSHA3Update
func KXSHA3Update(bits C.int, state *C.uint8_t, stateLen C.size_t, data *C.uint8_t, dataLen C.size_t, out **C.uint8_t, outLen *C.size_t, errOut **C.char) C.int {
	h, err := sha3State(bits, state, stateLen)
	if err != nil {
		return fail(errOut, err)
	}
	if dataLen > 0 {
		h.Write(unsafe.Slice((*byte)(unsafe.Pointer(data)), int(dataLen)))
	}
	b, err := h.MarshalBinary()
	if err != nil {
		return fail(errOut, err)
	}
	setBytes(out, outLen, b)
	return 0
}

// KXSHA3Finalize returns the digest of a SHA-3 state.
//
//export KXSHA3Finalize
func KXSHA3Finalize(bits C.int, state *C.uint8_t, stateLen C.size_t, out **C.uint8_t, outLen *C.size_t, errOut **C.char) C.int {
	h, err := sha3State(bits, state, stateLen)
	if err != nil {
		return fail(errOut, err)
	}
	setBytes(out, outLen, h.Sum(nil))
	return 0
}

func curve(bits C.int) (elliptic.Curve, error) {
	switch bits {
	case 256:
		return elliptic.P256(), nil
	case 384:
		return elliptic.P384(), nil
	case 521:
		return elliptic.P521(), nil
	}
	return nil, fmt.Errorf("swiftbridge: P-%d is not supported", bits)
}

// KXECCompress converts an uncompressed (X9.63) public key to its
// compressed form.
//
//export KXECCompress
func KXECCompress(bits C.int, x963 *C.uint8_t, x963Len C.size_t, out **C.uint8_t, outLen *C.size_t, errOut **C.char) C.int {
	c, err := curve(bits)
	if err != nil {
		return fail(errOut, err)
	}
	x, y := elliptic.Unmarshal(c, goBytes(x963, x963Len)) //nolint:staticcheck // The standard library's only parser of this form.
	if x == nil {
		return fail(errOut, errors.New("swiftbridge: the public key is not a point on the curve"))
	}
	setBytes(out, outLen, elliptic.MarshalCompressed(c, x, y))
	return 0
}

// KXECDecompress converts a compressed public key to its uncompressed
// (X9.63) form.
//
//export KXECDecompress
func KXECDecompress(bits C.int, compressed *C.uint8_t, compressedLen C.size_t, out **C.uint8_t, outLen *C.size_t, errOut **C.char) C.int {
	c, err := curve(bits)
	if err != nil {
		return fail(errOut, err)
	}
	x, y := elliptic.UnmarshalCompressed(c, goBytes(compressed, compressedLen))
	if x == nil {
		return fail(errOut, errors.New("swiftbridge: the compressed public key is not a point on the curve"))
	}
	setBytes(out, outLen, elliptic.Marshal(c, x, y)) //nolint:staticcheck // The standard library's only encoder of this form.
	return 0
}

// kemSuite is a suite with the given KEM, for the operations that use the
// KEM alone.
func kemSuite(kem C.uint16_t) keyexchange.Ciphersuite {
	return keyexchange.Ciphersuite{KEM: uint16(kem), KDF: keyexchange.KDFHKDFSHA256, AEAD: keyexchange.AEADAESGCM256}
}
