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
