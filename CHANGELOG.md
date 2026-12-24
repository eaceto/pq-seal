# Changes of PQ-Seal

This file gives the changes of each release. The three libraries have the
same version. The versions follow the rules of Semantic Versioning.

## Contents

- [Not released](#not-released)

## Not released

The first content of the repository.

### Functions

- Identities with four private keys: ML-DSA-87, ECDSA P-256, ML-KEM-1024
  and ECDH P-256. On a device, the identity can need user presence.
- `sign` and `verify`, `encrypt` and `decrypt`, `seal` and `open`, for
  data and for text.
- `open` with a list of senders, which tells who sent the data.
- `fingerprint` and `isValidPublicKey` for public keys.
- `identities`, which lists the identities of a device.
- `PQSealQRCode`, and the Go package `qrcode`, which put a public key in
  the texts of four QR codes.
- `protection`, which tells where a device keeps each private key.
- Swift library for iOS 26 and macOS 26, with the private keys in the
  Secure Enclave.
- Kotlin library for Android 17, with the private keys in the Android
  Keystore. The library asks for a StrongBox first. ML-KEM-1024 is in
  software, with its private key in encrypted form.
- Go package for a server, with the private key in memory. The package
  can give the private key in encrypted form, with a key from a
  passphrase.
- Go package `storage`, with the interface `Storage` that keeps identities
  by identifier, a storage in memory and a storage in one encrypted file.

### Formats

- Format version 1: public key, private key, signature,
  ciphertext, sealed data, wrapped private key and file of identities.
  See `spec/format.md`.
- Sealed data contains the fingerprint of its sender, in the encrypted
  part.
- Version 1 can get new kinds and new purposes. Older libraries reject
  them. Two kinds and three purposes are reserved for sessions.
- Test vectors for the formats and for the algorithms.

### Project

- Tests between the three libraries.
- Workflows for the tests, the release and the documentation site.
- **Change that is not compatible.** Sealed data has a new format: one
  slot for each recipient, then one body. A library with this change does
  not open the sealed data of the versions 0.0.1 and 0.0.2, and those
  versions do not open the new sealed data. See `spec/format.md`,
  section 9.
- `seal` for a list of recipients: one signature and one encryption for 1
  to 255 recipients. The results are one body and one slot for each
  recipient.
- An optional context for `sign`, `verify`, `seal` and `open`. A
  signature or sealed data is valid only with the same context. A
  signature with no context has the same format as before.
- An optional padding for `seal`, which hides the size of the data in a
  block.
- A WebAssembly library for a browser and for Node.js, in the folder
  `wasm`: the Go package as a WebAssembly program, with a JavaScript
  module and types for TypeScript. The private keys are in the memory of
  the page. A storage keeps identities by identifier and gives them as
  bytes that are encrypted with a key from a passphrase, to keep outside
  of the page. A release puts the package `@eaceto/pq-seal` in the npm
  registry of the repository.
- Go package `storage`: `Memory.Export` and `ImportMemory`, which give and
  read the identities of a storage as the bytes of a file of identities.
- The binary framework of the versions 0.0.1 and 0.0.2 did not compile in
  an app, because its module interfaces had names that were not clear. The
  build script now corrects the interfaces and compiles a source file
  against each part of the framework.
