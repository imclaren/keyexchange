# keyexchange

[![godoc](https://godoc.org/github.com/imclaren/keyexchange?status.svg)](https://godoc.org/github.com/imclaren/keyexchange)

`github.com/imclaren/keyexchange` is a Go library that lets two parties
agree a shared secret by an elliptic-curve Diffie-Hellman key exchange
([ECDH](https://en.wikipedia.org/wiki/Diffie%E2%80%93Hellman_key_exchange))
and then encrypt messages to each other with keys derived from that secret.
It is built only on the Go standard library and `golang.org/x/crypto`. It
mirrors the Swift library
[imclaren/SwiftKeyExchange](https://github.com/imclaren/SwiftKeyExchange),
and the two libraries test the same keys, nonces and results.

> **For new apps, use [vero](https://github.com/imclaren/vero) instead.**
> vero's native front end talks to its Go worker over a pipe, so the
> messages never leave the two processes and need no encryption. This
> library is maintained as an example of how a Go program and a Swift app
> can encrypt their messages post-quantum on macOS 12, for older Macs that
> cannot update further.
>
> **The post-quantum version is [version 2](v2/README.md),**
> `github.com/imclaren/keyexchange/v2`, which uses HPKE with X-Wing from the
> Go standard library. The version described below agrees its keys with
> elliptic curves, which a quantum computer could break, so that messages
> recorded today could be read later. It is kept unchanged for the programs
> that already use it, and new code should use version 2.

## Purpose

A Go program and a Swift app that talk over an unencrypted channel, such as
HTTP or a WebSocket on the local machine, need a way to keep their messages
private and to detect any change to them. This library gives each side a
`Store` that holds its own key pair and the other side's public key.

- Each side makes a key pair and sends its public key, as a base64 string,
  to the other side.
- Each side calls `SetExternalPublicKey` with the other side's public key.
  Both sides then hold the same shared secret.
- To send a message, a side calls `Encrypt`. It derives a fresh key for the
  message from the shared secret with HKDF and a random nonce, and seals the
  message with an authenticated cipher (AES-GCM or ChaCha20-Poly1305). The
  result, an `AEADStore`, holds everything that the receiving side needs
  apart from the shared secret.
- The receiving side calls `Decrypt` or `DecryptAEADStore`, which derives
  the same key and opens the message. A message that has been changed fails
  to open.

Each message carries its own key nonce, so messages can be lost, repeated
or delivered out of order without affecting the others. The additional
data of each message is authenticated but not encrypted. The programs that
use this library put the time of sending in it, and the receiving side
refuses old or repeated messages with `AuthTimestamp`.

The library is used by the Go programs that
[imclaren/SwiftPollManager](https://github.com/imclaren/SwiftPollManager)
and [imclaren/SwiftStreamManager](https://github.com/imclaren/SwiftStreamManager)
run inside macOS apps.

## When to use it and when not to

Use it when all of the following are true:

- one side is written in Go and the other uses SwiftKeyExchange, or both
  use this library;
- the two sides can exchange public keys over a channel that an attacker
  cannot alter, such as a command-line argument and standard output between
  a parent process and its child;
- some messages may be lost or reordered, and each message must still open
  on its own.

Do not use it in these cases:

- **The public keys cross an untrusted network.** The exchange does not
  prove who holds the other key, so a party who can replace the keys in
  transit can read and alter every message. Use TLS or another protocol
  that authenticates the keys.
- **A standard protocol is required.** The construction is the author's
  own. It is not HPKE (RFC 9180), and it has not been audited.
- **The messages are large files.** Each message is sealed whole in memory
  and sent as base64 inside JSON.

### Why the library does not use HPKE

When the library was written, HPKE was in beta in Apple's CryptoKit, and
neither the Go standard library nor `golang.org/x/crypto` had an
implementation. HPKE, as CryptoKit provides it, also opens the messages
of a session in sequence, so a lost or dropped message breaks every later
one.
The author's use of this library, in SwiftPollManager and
SwiftStreamManager, requires that some messages can be lost.

`HPKEStore` in this library is an experiment in the same direction. It
derives a sequence of keys from one HKDF stream in each direction, so the
two sides must stay in step. It is not RFC 9180 HPKE, and SwiftKeyExchange
has no counterpart to it.

Both CryptoKit and the Go standard library now have HPKE, and version 2 of
this library and of SwiftKeyExchange uses it. A channel that loses
messages sends each message in an HPKE session of its own.

## Installation

    go get github.com/imclaren/keyexchange

The library requires Go 1.20 or later.

## Usage

The following example agrees a secret between Alice and Bob and sends a
message from Alice to Bob. In practice each store is in a different
program, and only the public keys and the `AEADStore` pass between them.

```go
alice, err := keyexchange.New(ecdh.X25519(), sha256.New, keyexchange.NewHKDF(), keyexchange.NewAESGCM(), "")
bob, err := keyexchange.New(ecdh.X25519(), sha256.New, keyexchange.NewHKDF(), keyexchange.NewAESGCM(), "")

// Each side sets the other's public key, which derives the shared secret.
err = alice.SetExternalPublicKey(bob.PublicKey())
err = bob.SetExternalPublicKey(alice.PublicKey())

// Alice encrypts, and Bob decrypts.
v, err := alice.Encrypt([]byte("exampleplaintext"), []byte("abc"))
plaintext, err := bob.DecryptAEADStore(v)
```

`New_Curve25519_SHA256_HKDF_AESGCM` makes a store with the combination
above, which is the one that SwiftKeyExchange and the programs that use
these libraries share. If the other side's public key is not yet known,
pass an empty string and call `SetExternalPublicKey` later.

To send a Go value, `EncodeJSONAndEncryptToJSON` encodes it as JSON,
encrypts it, and returns the `AEADStore` as JSON.
`UnmarshalJSONAndDecryptFromJSONWithADCheck` reverses this. It passes the
additional data to a function that the caller supplies, so that the caller
can refuse the message. The following function accepts only a message
whose timestamp is later than that of the last message accepted.

```go
var latest int64
err = bob.UnmarshalJSONAndDecryptFromJSONWithADCheck(b, &request, func(ad []byte) (bool, error) {
    ok, ts, err := keyexchange.AuthTimestamp(ad, latest)
    if ok {
        latest = ts
    }
    return ok, err
})
```

The sending side makes the timestamp with `CurrentTimestampBytes`.

`PublicKeyPEM` and `PrivateKeyPEM` write the keys in PEM blocks, which a
program can print for its parent process to read. The function
`PEMSearchString` in SwiftKeyExchange finds the public key in such output.

The functions with `WithPrivateKey` or `WithNonces` in their names take
fixed keys or nonces. They exist for tests and must not be used otherwise.

Complete examples are in `example_test.go`, and `go test` runs them.

## Testing

Run every test, including the examples, with the following command.

    go test ./...

The tests check fixed keys, nonces and ciphertexts that the tests of
SwiftKeyExchange also check, so that a change which breaks compatibility
between the two libraries fails here. They cover Curve25519 with SHA-256,
SHA-384 and SHA-512, and a P-256 key pair whose public keys are given in
both the Go form and the CryptoKit form. The following command also runs
them with the race detector, which checks the concurrent use of a `Store`.

    go test -race ./...

## Limitations

- **The public keys are not authenticated.** The channel by which the keys
  are exchanged decides the security of every message (see
  [When to use it and when not to](#when-to-use-it-and-when-not-to)).
- **Replayed messages are accepted unless the caller checks them.** `Store`
  keeps no record of the messages that it has opened. The caller must check
  the additional data, for example with `AuthTimestamp`.
- **`AuthTimestamp` allows only 50 milliseconds.** It refuses a timestamp
  that is more than 50 milliseconds before or after the local clock, so the
  two sides must share a clock, as processes on one machine do, and deliver
  each message promptly. It also prints each refusal to standard output.
- **A `Store` is safe for concurrent use only with a stateless KDF.**
  `Encrypt` and `Decrypt` may be called from several goroutines when the
  KDF implements `SizedKDF`, as `HKDF` does. A KDF of the caller's own that
  does not implement it is called through `DeriveKey`, and its safety is
  the caller's concern. The methods `Reader`, `DeriveKey` and `Next` of
  `HKDF` keep state, so one `HKDF` must not be used through them from more
  than one goroutine at a time.
- **The PEM blocks hold raw keys.** They contain the key bytes, not the
  PKIX or PKCS #8 structures that tools such as OpenSSL expect.
- **Errors carry little detail.** A failed decryption returns `ErrDecrypt`
  whatever the cause.
- **There is no audit.** The author has been as conservative as possible
  and uses no third-party cryptography, but the library is used at the
  user's own risk, and the author accepts no liability for its use.
  Versions follow SemVer where possible, but a security problem, or the
  weakening of a cipher over time, may require an incompatible change.

To report a security problem, open a GitHub issue that proposes a secure
way to communicate, such as email. Do not describe the problem in the
issue.

## Format

An encrypted message, an `AEADStore`, is sent as JSON with the following
fields. Each value is a byte string in standard base64.

| Field | Content |
| --- | --- |
| `KDFNonce` | the HKDF salt, random, as long as the hash's digest (32 bytes for SHA-256) |
| `Ciphertext` | the AEAD nonce, then the sealed message, then the 16-byte tag |
| `AEADNonce` | the AEAD nonce, 12 bytes, random |
| `AdditionalData` | the additional data, authenticated but not encrypted |

The key of each message is derived by HKDF with the store's hash. The input
key is the ECDH shared secret, the salt is `KDFNonce` and the info is
`AdditionalData`. The key has the size that the cipher requires, which is
32 bytes for both AES-GCM (so AES-256) and ChaCha20-Poly1305. For SHA-256
this is also the size of the hash's digest, so messages are the same as in
earlier versions. For SHA-384 and SHA-512, the key is the first 32 bytes of
the HKDF output. Earlier versions derived a key of 48 or 64 bytes for those
two hashes, which neither cipher accepts, so no message made with them
exists. A cipher of the caller's own that does not implement `KeySizer`
receives a key as long as the hash's digest. The message is sealed with
that key, the AEAD nonce and the additional data.

Public and private keys are passed as the standard base64 encoding of the
raw key bytes, which for Curve25519 are 32 bytes each. For the NIST curves,
`PublicKey` writes the uncompressed form, which starts with the byte 0x04
(65 bytes for P-256). CryptoKit's raw representation leaves that byte out
(64 bytes for P-256). `SetExternalPublicKey` accepts either form, and
SwiftKeyExchange does the same, so each side may keep sending the form that
it sends now. SwiftKeyExchange
writes `KeyExchangeAEADStore` with the same field names and encodings.

## Licence

The library is released under the MIT licence. The terms are in
[LICENSE](LICENSE).
