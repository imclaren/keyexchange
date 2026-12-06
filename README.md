# keyexchange

[![Go Reference](https://pkg.go.dev/badge/github.com/imclaren/keyexchange/v2.svg)](https://pkg.go.dev/github.com/imclaren/keyexchange/v2)

> **Designed for code that must run on macOS 12 and later, up to the
> versions before macOS 26.** Apple ended macOS updates for many Intel Macs
> at macOS 12, so an app that supports those Macs must run on macOS 12, 13,
> 14 and 15. On those versions, Apple's CryptoKit has no post-quantum
> algorithm, and on macOS 12 and 13 it has no HPKE either. Go 1.26 is the
> last Go that runs on macOS 12. This module and SwiftKeyExchange give a
> Swift app and a Go program on those versions the same post-quantum
> encryption, X-Wing in HPKE, that CryptoKit has from macOS 26, and the
> same code continues to work on macOS 26 and later.
>
> **For code that needs only macOS 26 or later, use CryptoKit and
> `crypto/hpke` directly.** On macOS 26 and later, CryptoKit has X-Wing
> itself, and the Go program can use `crypto/hpke` directly with the same
> suite, `XWingMLKEM768X25519_SHA256_AES_GCM_256`.

keyexchange is a Go module with which a Go program and a Swift app on
macOS 12 to macOS 15 encrypt the messages that they exchange with
post-quantum HPKE (RFC 9180). It is a thin layer over the Go standard library's `crypto/hpke`
and does no cryptography of its own. Its Swift counterpart is
[imclaren/SwiftKeyExchange](https://github.com/imclaren/SwiftKeyExchange),
and the two produce the same keys and messages. The module path is
`github.com/imclaren/keyexchange/v2`, and its code is in the `v2` folder.

> **For new apps, use [vero](https://github.com/imclaren/vero) instead.**
> vero's native front end talks to its Go worker over a pipe, so the
> messages never leave the two processes and need no encryption. This
> module is maintained as an example of post-quantum encryption between a
> Go program and a Swift app on macOS 12 to macOS 15.

## Purpose

A Swift app that runs a Go program, and talks to it over a channel such as
HTTP on the local machine, needs to keep its messages private and to detect
any change to them. Encryption whose keys are agreed with elliptic curves
alone can be broken later by whoever records the messages today and has a
quantum computer then. X-Wing, a key encapsulation mechanism (KEM) that
combines ML-KEM-768 with X25519, resists that attack, and it stays secure
as long as either of its two parts does.

Apple's CryptoKit offers HPKE with five named ciphersuites, one of which
uses X-Wing. The Go standard library offers the same HPKE. For a Go program
and a Swift app to talk, they must choose the same KEM, key derivation
function (KDF) and authenticated cipher (AEAD), and exchange keys in the
same form. The module gives the following.

- `Ciphersuite`, with CryptoKit's five suites under CryptoKit's names, such
  as `XWingMLKEM768X25519_SHA256_AES_GCM_256`, and any other combination of
  CryptoKit's KEMs, KDFs and AEADs. `IsPostQuantum` reports whether a suite
  resists a quantum computer.
- Key formats that match CryptoKit's representations, which
  [Format](#format) lists.
- Sessions, with `NewSender` and `NewRecipient`, in which many messages are
  encrypted under one encapsulated key, and single messages, with `Seal`
  and `Open`, each of which has an encapsulated key of its own.
- `swiftbridge`, the C interface through which SwiftKeyExchange calls the
  Go standard library on macOS versions whose CryptoKit lacks a feature.
  It gives HPKE, ML-KEM, SHA-3 and compressed NIST-curve keys.

Every operation calls `crypto/hpke`, `crypto/mlkem`, `crypto/sha3` or
`crypto/elliptic`. The module only names the suites and passes the bytes.

## When to use it and when not to

Use it when all of the following are true:

- a Go program exchanges encrypted messages with a Swift app that uses
  SwiftKeyExchange or CryptoKit's HPKE;
- the app or the program must run on macOS 12, or on any version earlier
  than macOS 26, on which CryptoKit has no post-quantum KEM;
- the recipient's public key reaches the sender over a channel that an
  attacker cannot alter, such as a pipe or the standard input of a child
  process.

Do not use it in these cases:

- **The two programs can talk over a pipe.** Use vero, in which the
  messages do not need encryption.
- **Both sides are Go.** Use `crypto/hpke` directly.
- **The app requires macOS 26 or later.** CryptoKit has X-Wing itself, and
  the Go program can use `crypto/hpke` directly with the same suite.
- **The public keys cross an untrusted network without authentication.**
  HPKE's base mode does not prove who holds the recipient's key, so a party
  who can replace the key in transit can read every message. Deliver the
  key over a channel that authenticates it, such as TLS.
- **The app and the program share a secret already.** A program that
  receives a random key from the app over its standard input needs no key
  exchange, and AES-256-GCM with that key is enough, as
  [imclaren/SwiftPollManager](https://github.com/imclaren/SwiftPollManager)
  shows.

## Installation

    go get github.com/imclaren/keyexchange/v2

The module requires Go 1.26 or later. A program that must run on macOS 12
must be built with Go 1.26, because Go 1.27 and later need macOS 13. Its
`go.mod` must therefore name Go 1.26. `go mod init`, run with a later Go,
writes that later version, and Go 1.26 then refuses to build the module.
The following commands set the version and build a program for both kinds
of Mac. They were run in a new module, and `otool -l` gave `minos 12.0`
for both programs.

    go mod edit -go=1.26.0
    GOTOOLCHAIN=go1.26.11 GOOS=darwin GOARCH=amd64 go build -o program-amd64 .
    GOTOOLCHAIN=go1.26.11 GOOS=darwin GOARCH=arm64 go build -o program-arm64 .

Version 1, at the module path `github.com/imclaren/keyexchange` in the
root folder, is an earlier design that agrees its keys with elliptic curves
alone and is not post-quantum. It is kept unchanged for the programs that
already use it. New code uses version 2.

## Usage

The Swift app makes an X-Wing key pair and sends its public key to the Go
program. The Go program starts a session to that key, and sends the
encapsulated key once and then each ciphertext. The app opens the session
with the encapsulated key and reads the messages. The following example,
`Example` in `v2/example_test.go`, plays both parts in Go, and `go test`
checks it.

```go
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
```

The messages of one session must be opened in the order in which they were
sealed. When messages may be lost or reordered, `Seal` and `Open` encrypt
each message in a session of its own, as `ExampleCiphersuite_Seal` shows.

```go
message, err := cs.Seal(priv.PublicKey(), []byte("info"), []byte("one message"))
plaintext, err := cs.Open(priv, []byte("info"), message)
```

The Swift side of the same exchange is the example in SwiftKeyExchange's
README.

## Testing

Check and test the module, including the examples, with the following
commands, from the `v2` folder. The third command runs the tests with
Go 1.26.11, the version for macOS 12.

    go vet ./...
    go test ./...
    GOTOOLCHAIN=go1.26.11 go test ./...

The tests check the size of each kind of key, sessions in both directions,
exported secrets, single messages, that a session refuses a message out of
order, and that the KEMs that CryptoKit does not offer are refused.
`TestCryptoKitMessages` opens messages that CryptoKit encrypted with each
of its five named ciphersuites, and checks that CryptoKit's private keys
give the same public keys in Go and that the exported secrets match. The
messages are in `testdata/cryptokit.json`. The following commands write
them again, with new keys, and need macOS 26 or later.

    swiftc testdata/cryptokit-fixtures.swift -o /tmp/cryptokit-fixtures
    /tmp/cryptokit-fixtures testdata/cryptokit.json

The tests of SwiftKeyExchange check the other direction, and `swiftbridge`,
with every combination of KEM, KDF and AEAD. The module has no fuzz tests
and no benchmarks.

## Limitations

- **Builds for macOS 12 depend on Go 1.26.** When Go 1.28 is released, Go
  1.26 no longer receives security fixes, and macOS 12 cannot run a later
  Go. A program for macOS 12 then runs on a Go without security fixes.
- **There are no post-quantum signatures on macOS 12.** `crypto/mldsa`
  needs Go 1.27, which does not run on macOS 12, and CryptoKit has ML-DSA
  only from macOS 26. A program on macOS 12 can sign only with ECDSA or
  Ed25519, which a quantum computer could forge.
- **Only CryptoKit's KEMs are accepted.** `Ciphersuite.Parts` refuses the
  other KEMs of `crypto/hpke`, such as ML-KEM-768 alone, because a Swift app
  could not use them.
- **HPKE has only its base mode.** The Go standard library has no
  pre-shared-key or authenticated mode, so HPKE does not prove who sent a
  message.
- **The messages of one session must be opened in order.** A lost or
  reordered message makes every later one fail, unless each message is sent
  with `Seal` in a session of its own, which adds 1120 bytes to each
  message with X-Wing.
- **Version 1 is not post-quantum.** Programs that still use
  `github.com/imclaren/keyexchange` agree their keys with elliptic curves
  alone, and their recorded messages could be read by a future quantum
  computer.

## Format

Keys and messages are those of RFC 9180 and of CryptoKit, so that either
side may be CryptoKit, SwiftKeyExchange or Go's `crypto/hpke`.

- An X-Wing public key is 1216 bytes, CryptoKit's `rawRepresentation`. Its
  private key is a 32-byte seed, CryptoKit's `seedRepresentation`. Its
  encapsulated key is 1120 bytes.
- A NIST-curve public key is its X9.63 form, CryptoKit's
  `x963Representation`, and its private key is CryptoKit's
  `rawRepresentation`. An X25519 key of either kind is its 32 bytes.
- A ciphertext is the AEAD output, the encrypted message followed by its
  16-byte tag.
- `Seal` returns the encapsulated key followed by the ciphertext.

The identifiers are those of RFC 9180, with X-Wing as KEM `0x647a`.

## Licence

The module is released under the MIT licence. The terms are in
[LICENSE](LICENSE).
