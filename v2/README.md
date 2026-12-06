# keyexchange version 2

`github.com/imclaren/keyexchange/v2` is a Go module with which a Go program
and a Swift app encrypt messages to each other with post-quantum HPKE
(RFC 9180), on every macOS from 12. It is a thin layer over the Go standard
library's `crypto/hpke` and does no cryptography of its own. Its Swift
counterpart is [imclaren/SwiftKeyExchange](https://github.com/imclaren/SwiftKeyExchange)
version 2, and the two produce the same messages.

> **For new apps, use [vero](https://github.com/imclaren/vero) instead.**
> vero's native front end talks to its Go worker over a pipe, so the
> messages never leave the two processes and need no encryption. This
> module is maintained as an example of how a Go program and a Swift app
> can encrypt their messages post-quantum on macOS 12, for older Macs that
> cannot update further.

## Purpose

Apple's CryptoKit offers HPKE with five named ciphersuites, one of which,
X-Wing, combines ML-KEM-768 with X25519 and resists a quantum computer. The
Go standard library offers the same HPKE. For the two to talk, they must
choose the same KEM, KDF and AEAD and exchange keys in the same form.

The module gives the following.

- `Ciphersuite`, with CryptoKit's five suites under CryptoKit's names, such
  as `XWingMLKEM768X25519_SHA256_AES_GCM_256`, and any other combination of
  CryptoKit's KEMs, KDFs and AEADs.
- Key formats that match CryptoKit's representations, which the package
  documentation lists.
- Sessions (`NewSender`, `NewRecipient`) and single messages (`Seal`,
  `Open`), which call `crypto/hpke`.
- `swiftbridge`, the C interface through which SwiftKeyExchange calls the
  standard library on macOS versions whose CryptoKit lacks a feature.

## When to use it and when not to

Use it when a Go program exchanges encrypted messages with a Swift app that
uses CryptoKit's HPKE or SwiftKeyExchange version 2.

Do not use it in these cases:

- **Both sides are Go.** Use `crypto/hpke` directly.
- **The two programs can talk over a pipe.** Use vero, in which the
  messages do not need encryption.
- **The public keys cross an untrusted network without authentication.**
  HPKE's base mode does not prove who holds the recipient's key, so a party
  who can replace the key in transit can read every message. Deliver the
  key over a channel that authenticates it, such as TLS or a pipe from a
  parent process.

## Installation

    go get github.com/imclaren/keyexchange/v2

The module requires Go 1.26 or later. A program that must run on macOS 12
must be built with Go 1.26, because later Go needs macOS 13.

## Usage

A Swift app makes an X-Wing key pair and sends its public key, CryptoKit's
`rawRepresentation`, to the Go program. The Go program starts a session to
that key and sends the encapsulated key with its messages. The examples in
`example_test.go` run with `go test`.

```go
cs := keyexchange.XWingMLKEM768X25519_SHA256_AES_GCM_256

pub, err := cs.NewPublicKey(publicKeyFromTheApp)
if err != nil {
	return err
}
enc, sender, err := cs.NewSender(pub, []byte("example app, version 1"))
if err != nil {
	return err
}
ciphertext, err := sender.Seal([]byte("message 1"), []byte("hello"))
// Send enc once, then each ciphertext.
```

Messages of one session must be opened in the order in which they were
sealed. When messages may be lost or reordered, `Seal` and `Open` encrypt
each message in a session of its own.

## Testing

Run every test, including the examples, with the following command, from
this folder.

    go test ./...

`TestCryptoKitMessages` opens messages that CryptoKit encrypted with each of
its five named ciphersuites, and checks that CryptoKit's private keys give
the same public keys in Go and that the exported secrets match. The
messages are in `testdata/cryptokit.json`. The following commands write
them again, and need macOS 26 or later.

    swiftc testdata/cryptokit-fixtures.swift -o /tmp/cryptokit-fixtures
    /tmp/cryptokit-fixtures testdata/cryptokit.json

The tests of SwiftKeyExchange check the other direction, and the bridge,
with every combination of KEM, KDF and AEAD.

## Limitations

- **Only CryptoKit's KEMs are accepted.** `Ciphersuite.Parts` refuses the
  other KEMs of `crypto/hpke`, such as ML-KEM-768 alone, because a Swift app
  could not use them.
- **HPKE has only its base mode.** The Go standard library has no
  pre-shared-key or authenticated mode.
- **There are no post-quantum signatures for macOS 12.** `crypto/mldsa`
  needs Go 1.27, which does not run on macOS 12.
- **Messages of one session must be opened in order.** A lost or reordered
  message makes every later one fail, unless each message is sent with
  `Seal` in a session of its own.
- **Builds for macOS 12 depend on Go 1.26.** When Go 1.28 is released, Go
  1.26 no longer receives security fixes, and macOS 12 cannot run a later
  Go.
- **Nothing has been run on macOS 12 itself, or as Intel code.** The tests
  ran with Go 1.26.11 and Go 1.27.1 on an Apple-silicon Mac with macOS 27.

## Format

Keys and messages are those of RFC 9180. The package documentation lists
how each key format matches CryptoKit's. An X-Wing public key is 1216 bytes,
its private key a 32-byte seed, and its encapsulated key 1120 bytes. `Seal`
returns the encapsulated key followed by the ciphertext.

## Licence

The module is released under the MIT licence. The terms are in
[LICENSE](../LICENSE).
