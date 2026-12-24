# PQ-Seal

PQ-Seal signs, verifies, encrypts and decrypts data with hybrid post-quantum
keys. On a device, the private keys are in the secure hardware.

There are four libraries. They have the same functions and the same byte
formats, and data from one library is correct for the others.

| Library | Platform | Private keys |
|---|---|---|
| Swift | iOS 26 and macOS 26, and later | Secure Enclave |
| Kotlin | Android 17 and later | Android Keystore for ML-DSA-87, ECDSA and ECDH. ML-KEM-1024 is in software, and its private key is in the storage of the app in encrypted form. |
| Go | Server | In memory |
| WebAssembly | Browser and Node.js | In the memory of the page |

## Contents

- [Status](#status)
- [Algorithms](#algorithms)
- [Functions](#functions)
- [Security](#security)
- [Libraries](#libraries)
- [Releases](#releases)
- [Documentation](#documentation)
- [Directories](#directories)
- [License](#license)
- [Language](#language)

## Status

The libraries are complete for format version 1. The formats can change
until release 1.0.0: release 0.0.3 replaced the format of sealed data, and
it does not open the sealed data of the earlier releases. After release
1.0.0 the formats do not change. A later release can add new formats, and
the libraries of today reject them.

The tests ran on a Mac, on one iPhone, on one Android device and on an
Android emulator.

## Algorithms

| Function | Algorithms |
|---|---|
| Signature | ML-DSA-87 and ECDSA P-256 |
| Encryption | ML-KEM-1024 and ECDH P-256, then AES-256-GCM |

Each function has a post-quantum algorithm and a classical algorithm. The
file `spec/format.md` gives the formats and the reasons for this selection.

## Functions

| Function | Result |
|---|---|
| `sign` | Signs data with the private keys of an identity. |
| `verify` | Tells if a signature is correct. |
| `encrypt` | Encrypts data for the owner of a public key. |
| `decrypt` | Decrypts data with the private keys of an identity. |
| `seal` | Signs the data, then encrypts the signature and the data. |
| `open` | Decrypts sealed data, then verifies the signature. |

Use `seal` and `open` when the recipient must know who sent the data.
`seal` also accepts a list of recipients, with one signature for all of
them, a context that keeps the purposes of an identity apart, and a
padding that hides the size of the data.
`encrypt` does not show who sent the data.

`fingerprint` gives the SHA-512 hash of a public key. Two persons compare
it to make sure that they have the same public key. `isValidPublicKey`
examines the format of a public key. `open` also accepts a list of
senders, and tells which of them sent the data.

`PQSealQRCode` puts a public key in the texts of four QR codes, and reads
it from them. Thus two persons can exchange public keys without a network.

On a device, the function `identities` lists the identities, and the
function `protection` tells where the device keeps each
private key of an identity: the Secure Enclave, a StrongBox, the trusted
execution environment, or software with the key in encrypted form.

- `encrypt` and `seal` accept data of 16 MiB (16 777 216 bytes) or less.
- A signature is valid only for the full public key of the signer.
- A function accepts each public key that has a correct format. The app
  must make sure who owns a public key.
- Only the function `deleteIdentity` deletes an identity. A function that
  fails does not delete or replace keys. If an identity cannot work again,
  the functions give the error `identityInvalid`. Then the app deletes the
  identity and makes a new one.

## Security

The file `spec/format.md`, section 12, gives the conditions and the limits
of the security. Read it before you use the libraries. The most important
limits are:

- The libraries do not tell who owns a public key.
- The libraries do not prevent a replay of old data.
- There is no forward secrecy: an attacker who gets the private keys of a
  recipient can decrypt the old data for that recipient.
- The size of the data is not secret.

## Libraries

| Library | Needs | Dependencies |
|---|---|---|
| Swift package `PQSeal` | Swift 6.2, iOS 26 or macOS 26, and a Secure Enclave | Only frameworks of the system |
| Kotlin library `dev.eaceto.libs:pqseal` | Android 17 (API level 37), and KeyMint version 5 or later | Bouncy Castle, for ML-KEM-1024 and for the verification of ML-DSA-87 |
| Go package `github.com/eaceto/pq-seal/go` | Go 1.27 | Only the Go standard library |
| WebAssembly library `@eaceto/pq-seal` | A browser with WebAssembly, or Node.js 22 or later | None. It is the Go package as a WebAssembly program, with a JavaScript module. |

```swift
import PQSeal

let publicKey = try await PQSeal.createIdentity(id: "device")

let sealed = try await PQSeal.seal(data, id: "device", recipientPublicKey: serverPublicKey)
let data = try await PQSeal.open(sealed, id: "device", senderPublicKey: serverPublicKey)
```

The Kotlin library has the same functions with the same names. The Go
package has them on an `Identity`.

The file `USAGE.md` tells how to add each library to an app, how to use
it, and how each platform keeps the private keys. The site
<https://eaceto.github.io/pq-seal/> has a guide that tells how the
algorithms work, and the API documentation.

## Releases

One release has the three libraries with the same version:

| Library | Where an app gets it |
|---|---|
| Swift | The binary framework `PQSeal.xcframework`, with a code signature, in the GitHub release. `Package.swift` on `main` and on the tag `v<version>` gives it to Swift Package Manager. |
| Kotlin | The Android library (AAR) with OpenPGP signatures, in the Maven registry of the repository as `dev.eaceto.libs:pqseal:<version>`, and in the GitHub release. |
| Go | The tag `go/v<version>` of the module `github.com/eaceto/pq-seal/go`. |
| WebAssembly | The npm package `@eaceto/pq-seal` in the npm registry of the repository, and the same package as the file `eaceto-pq-seal-<version>.tgz` in the GitHub release. |

## Documentation

| Document | Content |
|---|---|
| `USAGE.md` | How to add the libraries to an app and use them |
| <https://eaceto.github.io/pq-seal/> | The API documentation of the three libraries, from the sources of `main` |
| <https://eaceto.github.io/pq-seal/how-it-works.html> | The purpose, the algorithms and the use, step by step |
| `spec/format.md` | The byte formats, and the conditions and the limits of the security |
| `DEVELOPMENT.md` | How to build, test and release the libraries |
| `SECURITY.md` | The state of the security, and how to report a vulnerability |
| `CHANGELOG.md` | The changes of each release |

## Directories

| Directory or file | Content |
|---|---|
| `Package.swift` | The Swift package manifest, for apps and for the tests |
| `swift/` | The Swift package `PQSeal`, with its tests |
| `wasm/` | The WebAssembly library: the program, the JavaScript module and its tests. See `wasm/README.md`. |
| `kotlin/` | The Android library `dev.eaceto.libs.pqseal` |
| `go/` | The Go package, with the packages `qrcode` and `storage` |
| `spec/format.md` | The byte formats |
| `spec/vectors/` | Test vectors that each library must pass: `v1.json` for the formats, `qrcode.json` for the texts of the QR codes, `storage.json` for the file of identities of the Go package, `primitives.json` for the algorithms |
| `spec/tools/` | The script that makes `primitives.json` from the vectors of NIST and of Project Wycheproof |
| `interop/` | Tests between the three libraries |
| `scripts/` | The scripts that make the binary framework and the documentation site |
| `docs/` | The first page and the guide of the documentation site |
| `.github/workflows/` | The tests for each change, the release and the documentation site |

## License

The license is the MIT License. See the file `LICENSE`.

## Language

The comments and the documents of this project use ASD-STE100 Simplified
Technical English.
