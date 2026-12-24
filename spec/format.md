# PQ-Seal: format specification, version 1

This document gives the byte formats of PQ-Seal. The Go package, the Swift
library and the Kotlin library must use these formats. Data from one library
must be correct for the other two libraries.

Section 12 gives the conditions and the limits of the security. Read it
before you use the formats in an application.

The formats of version 1 can change until release 1.0.0. After that
release they do not change. Section 3 gives the rules for a new version and
for the additions that version 1 can get. Release 0.0.3 replaced the
sealed data of the earlier releases (section 9).

The language of this document is ASD-STE100 Simplified Technical English.

## Contents

- [1. Algorithms](#1-algorithms)
- [2. Notation](#2-notation)
- [3. Header](#3-header)
- [4. Label](#4-label)
- [5. Public key](#5-public-key)
- [6. Private key](#6-private-key)
  - [6.1 Format](#61-format)
  - [6.2 Private keys on a device](#62-private-keys-on-a-device)
  - [6.3 Errors on a device](#63-errors-on-a-device)
  - [6.4 Requirements for the platform](#64-requirements-for-the-platform)
  - [6.5 Wrapped private key](#65-wrapped-private-key)
  - [6.6 File of identities](#66-file-of-identities)
- [7. Signature](#7-signature)
  - [7.1 Signed message](#71-signed-message)
  - [7.2 How to sign](#72-how-to-sign)
  - [7.3 How to verify](#73-how-to-verify)
  - [7.4 Context](#74-context)
- [8. Ciphertext](#8-ciphertext)
  - [8.1 Key derivation](#81-key-derivation)
  - [8.2 How to encrypt](#82-how-to-encrypt)
  - [8.3 How to decrypt](#83-how-to-decrypt)
- [9. Sealed data](#9-sealed-data)
  - [9.1 Slot](#91-slot)
  - [9.2 Body](#92-body)
  - [9.3 Commitments](#93-commitments)
  - [9.4 Padding](#94-padding)
  - [9.5 How to seal](#95-how-to-seal)
  - [9.6 How to open](#96-how-to-open)
  - [9.7 Many recipients](#97-many-recipients)
- [10. Test vectors](#10-test-vectors)
- [11. Relation to standards](#11-relation-to-standards)
- [12. Security properties and limits](#12-security-properties-and-limits)
  - [12.1 What the functions give](#121-what-the-functions-give)
  - [12.2 Public keys must be authentic](#122-public-keys-must-be-authentic)
  - [12.3 No forward secrecy](#123-no-forward-secrecy)
  - [12.4 No protection against replay](#124-no-protection-against-replay)
  - [12.5 The size is not secret](#125-the-size-is-not-secret)
  - [12.6 Other limits](#126-other-limits)
- [13. Public key in QR codes](#13-public-key-in-qr-codes)
- [14. Sessions](#14-sessions)

## 1. Algorithms

Version 1 uses one fixed set of algorithms. The user cannot select other
algorithms.

| Function | Algorithms |
|---|---|
| Signature | ML-DSA-87 (FIPS 204) and ECDSA P-256 with SHA-256 (FIPS 186-5) |
| Key agreement | ML-KEM-1024 (FIPS 203) and ECDH P-256 (SP 800-56A) |
| Key derivation | HKDF with SHA-384 (RFC 5869) |
| Encryption | AES-256-GCM (SP 800-38D) |
| Hash of data and of public keys | SHA-512 (FIPS 180-4) |

Each function that uses public keys has a post-quantum algorithm and a
classical algorithm. The purpose is that a function stays safe if one of its
two algorithms becomes weak. This is correct only with the conditions of
section 12.

## 2. Notation

- `a || b` is the bytes of `a`, then the bytes of `b`.
- `U32(n)` is the integer `n` as 4 bytes. The most significant byte is first.
- `len(a)` is the number of bytes in `a`.
- `0x01` is one byte with the value 1.
- All integers in the formats have a fixed size. The most significant byte
  is first. A small value has zero bytes at the start.

## 3. Header

Each format starts with a header of 2 bytes.

| Offset | Size | Field | Value |
|---|---|---|---|
| 0 | 1 | version | `0x01` |
| 1 | 1 | kind | See the table below |

| Kind | Format |
|---|---|
| `0x01` | Public key |
| `0x02` | Private key |
| `0x03` | Signature |
| `0x04` | Ciphertext |
| `0x05` | Not in use. It was the sealed data of the releases before 0.0.3. |
| `0x06` | Wrapped private key (section 6.5) |
| `0x07` | Reserved for the start of a session (section 14) |
| `0x08` | Reserved for a message of a session (section 14) |
| `0x09` | File of identities (section 6.6) |
| `0x0A` | Slot of sealed data (section 9.1) |
| `0x0B` | Body of sealed data (section 9.2) |

A library must reject data that has a different version or an incorrect kind.
It must not try to read such data as a different version or kind.

A change of a signed message, of an algorithm, of the key derivation, of an
encoding or of a rule for correct data needs a new version. The label of
section 4 contains the version. Thus each version has its own inputs for
the signatures and for the key derivation, and a library does not accept
the data of one version as the data of a different version.

These additions are not such a change, and version 1 can get them:

- A new kind, for a new format.
- A new purpose, for a new signed message or a new key derivation.

An addition must not change the bytes or the rules of the kinds and the
purposes that version 1 has. A library that does not have the addition
rejects the new kind as an incorrect kind, and a signature or a key with
the new purpose is not valid for it. Thus an addition is safe for the old
libraries, but they cannot read the new data.

A sender uses the version of the public key of the recipient. A library
that has more than one version must keep the function to read the old
versions.

The correction of a library that did not obey this document is not such a
change. It needs no new version. But the data that the incorrect library
made can be incorrect, and the correction does not repair that data.

## 4. Label

Each signature and each key derivation starts with a label of 6 bytes.

```
label(purpose) = "PQSL" || version || purpose
               = 0x50 0x51 0x53 0x4C 0x01 purpose
```

| Purpose | Use |
|---|---|
| `0x01` | Signature from `sign` |
| `0x02` | Not in use. It was the signature in the sealed data of the releases before 0.0.3. |
| `0x03` | Key derivation for a ciphertext |
| `0x04` | Not in use. It was the key derivation for the sealed data of the releases before 0.0.3. |
| `0x05` | Reserved for the signature in the start of a session (section 14) |
| `0x06` | Reserved for the key derivation for the start of a session (section 14) |
| `0x07` | Reserved for the key derivation for the messages of a session (section 14) |
| `0x08` | Signature from `sign` with a context (section 7.4) |
| `0x09` | Signature in sealed data |
| `0x0A` | Key derivation for a slot |
| `0x0B` | Key derivation for a body |
| `0x0C` | Commitment to a recipient (section 9.3) |

The purpose keeps the uses apart. A signature for one purpose is not valid
for a different purpose.

## 5. Public key

A public key has 4292 bytes.

| Offset | Size | Field |
|---|---|---|
| 0 | 2 | Header, kind `0x01` |
| 2 | 2592 | ML-DSA-87 public key (FIPS 204 encoding) |
| 2594 | 65 | ECDSA P-256 public key |
| 2659 | 1568 | ML-KEM-1024 encapsulation key (FIPS 203 encoding) |
| 4227 | 65 | ECDH P-256 public key |

A P-256 public key is an uncompressed point: `0x04 || X || Y`. `X` and `Y`
have 32 bytes each. `X` and `Y` are smaller than the prime of the field.
Thus a point has only one encoding.

The ECDSA key and the ECDH key must be different keys. A library must make
the four keys of an identity independently, from the random source of the
system or of the secure hardware.

A library must reject a public key if one of these conditions is true:

- The size is not 4292 bytes.
- The header is not correct.
- The ML-DSA-87 public key is not a correct key of FIPS 204.
- A P-256 public key does not start with `0x04`.
- `X` or `Y` of a P-256 public key is not smaller than the prime of the
  field.
- A P-256 point is not on the curve.
- The ECDSA public key and the ECDH public key have the same bytes.
- The ML-KEM-1024 encapsulation key does not pass the check of FIPS 203,
  section 7.2.

`H(public key)` is the SHA-512 hash of the full 4292 bytes. It has 64
bytes. The libraries give it with the name "fingerprint". Two persons can
compare the fingerprints to make sure that they have the same public key.

The four keys together are one identity. If one key changes, the public key
is a different public key, and `H(public key)` is different.

## 6. Private key

### 6.1 Format

Only libraries that keep keys in software use this format. The Go package
uses it. The Swift library and the Kotlin library do not export a private
key and do not read this format. Their tests read it.

A private key has 162 bytes.

| Offset | Size | Field |
|---|---|---|
| 0 | 2 | Header, kind `0x02` |
| 2 | 32 | ML-DSA-87 seed (FIPS 204, the value ξ) |
| 34 | 32 | ECDSA P-256 private scalar |
| 66 | 64 | ML-KEM-1024 seed (FIPS 203, the value d, then the value z) |
| 130 | 32 | ECDH P-256 private scalar |

A library must reject a private key if one of these conditions is true:

- The size is not 162 bytes.
- The header is not correct.
- A P-256 private scalar is 0, or it is not smaller than the order of the
  curve.
- The two P-256 private scalars are the same.

Each value of 32 bytes is a correct ML-DSA-87 seed. Each value of 64 bytes
is a correct ML-KEM-1024 seed.

A library calculates the public key from the private key. It does not read
the public key from a different source.

The 162 bytes are secret, and the format does not protect them. The owner
must keep them in a safe place and must not write them to a log.

### 6.2 Private keys on a device

The Swift library keeps the four private keys in the Secure Enclave. The
Secure Enclave gives the library an encrypted form of each private key.
Only the Secure Enclave of the same device can use this form. The library
keeps the four encrypted forms and the public key together, in the keychain
of the device.

In this record, each encrypted form has one byte before it that tells the
type of the key: `0x01` for ML-DSA-87, `0x02` for ECDSA, `0x03` for
ML-KEM-1024 and `0x04` for ECDH. The record also has a version, which is 2.
This version is not the version of section 3: the record does not go out of
the device. The library examines the version and the four types before it
gives a key to the Secure Enclave. If one of them is not correct, the
library gives `identityInvalid`. On macOS 26, the system stops the program
if it gets an ML-DSA-87 key as an ML-KEM-1024 key, and damaged data can
contain the keys in a different sequence.

An app can set a keychain access group for the records. Then the app and
its app extensions use the same identities. The encrypted forms of the
keys are not related to one app: each program on the device that has the
record can use the keys.

The Kotlin library keeps the private keys for ML-DSA-87, ECDSA and ECDH in
the secure hardware of the Android Keystore. The Android Keystore has no
ML-KEM. Thus the Kotlin library does ML-KEM-1024 in software, and it keeps
the ML-KEM seed encrypted:

- The encryption is AES-256-GCM. The AES key has 32 bytes and the nonce has
  12 bytes. They are random, and they are for this seed only. The encrypted
  seed has 64 bytes and the tag has 16 bytes.
- The additional data is `H(public key)` of the identity. Thus the
  encrypted seed works only with its identity.
- The AES key is in the secure hardware of the Android Keystore. There, it
  can only decrypt, and only with AES-GCM. The secure hardware applies
  these limits. They do not depend on the code of the library.
- For each decryption, the library decrypts the seed, uses it and erases
  its copy. The library cannot erase the copies that the runtime or the
  ML-KEM implementation can make.
- The library keeps the nonce, the encrypted seed and the tag in a file of
  the app. The system does not include this file in a backup. The library
  does not write the seed or the AES key to a log.

The Kotlin library makes the AES key in this sequence:

1. The library makes the seed and the AES key from the random source of the
   system. They are in the memory of the app.
2. The library encrypts the seed with the AES key.
3. The library puts the AES key in the Android Keystore, with the
   permission to decrypt only. The Android Keystore does not give the key
   back.
4. The library makes sure that the system keeps the AES key in the secure
   hardware. If not, the creation of the identity fails.
5. The library erases its copies of the seed and of the AES key, also if a
   step fails.

The AES key is in the memory of the app only during this sequence. The seed
is in the same memory at the same time. Thus an attacker who can read this
memory gets the seed, with or without the AES key, and the sequence does
not add a risk.

A different design is possible: the Android Keystore makes the AES key, and
the key is never in the memory of the app. PQ-Seal does not use that
design, for two reasons:

- Such a key must have the permission to encrypt, because it must encrypt
  the seed one time. Then the secure hardware permits more encryptions with
  the key, and only the code of the library prevents them.
- For an identity with user presence, the Android Keystore needs the
  approval of the user for each operation with such a key, also for an
  encryption. Thus the creation of an identity would show a prompt.

Thus on Android the ML-KEM private key does not have the protection of the
secure hardware during a decryption. An attacker who gets the seed cannot
decrypt data with the seed only. The attacker also needs the ECDH shared
secret of each message. The ECDH private key stays in the secure hardware.
But an attacker who controls the app does not need the ECDH private key:
the attacker can tell the secure hardware to do the ECDH operation. For an
identity with user presence, the secure hardware does this only after an
approval of the user.

A library for a device must obey these rules:

- If the device cannot keep the keys as this section tells, the library
  must give an error. It must not use keys in software as a replacement.
- A library must not make an identity for an identifier that is in use.
- A library must write the data that it keeps for an identity in one step,
  after it made all the keys. Keys without this data are not an identity.
  No operation uses them, and the next creation with the same identifier
  replaces them.
- If the creation of an identity fails, the library must delete the keys
  that this creation made, and only these keys. An identity has all its
  keys or it does not exist.
- An operation that fails must not delete, replace or make keys. This is
  also the rule when the device is locked, when the user does not approve
  the operation, and when the secure hardware gives an error.
- Only the function that deletes an identity deletes the keys of an
  identity. The application calls this function.
- Before each operation with the private keys, the library must compare the
  public key that it keeps with the public keys of the keys in the secure
  hardware. If they are different, the library must give the error
  `identityInvalid` and must not use the private keys. This comparison uses
  no private key, thus it needs no approval of the user.
- The Kotlin library cannot do this comparison for the ML-KEM key before a
  decryption, because the seed is encrypted. After it decrypts the seed, it
  must calculate the ML-KEM-1024 encapsulation key from the seed (FIPS 203)
  and compare it with the ML-KEM key in the public key that it keeps. If
  they are different, or if the tag of the encrypted seed is not correct,
  the library must give the error `identityInvalid` and must not
  decapsulate.
- If a key of an identity is absent or permanently not valid, or if the
  data that the library keeps for the identity is damaged, the identity
  cannot work again. The library must not delete the other keys, and it
  must not make a replacement for one key. Section 6.3 gives the error.
- The data that a library keeps for an identity has its own version, which
  is not the version of section 3. A new release of a library must read
  the data of each version that an earlier release wrote. If not, an
  update of the app makes all the identities of the device not valid.
- The private keys of a device do not go to a different device and are not
  in a backup. A new device needs a new identity. A new identity has four
  new keys, thus it has a different public key.

### 6.3 Errors on a device

The errors `invalidPublicKey`, `dataTooLarge`, `invalidCiphertext` and
`invalidSignature` tell that data is not correct. The errors of this section
tell about the state of the device. Only a library for a device has them.
The Go package keeps its keys in software and does not have them.

| Error | Cause | How long |
|---|---|---|
| `hardwareNotAvailable` | The device cannot keep the keys as section 6.2 tells. | Always. The device cannot use the library. |
| `deviceLockNotSet` | The application asks for an identity with user presence, and the device has no passcode or screen lock. | Until the user sets one. |
| `identityExists` | An identity has the identifier. | Until the application deletes the identity. |
| `identityNotFound` | No identity has the identifier. | Until the application makes the identity. |
| `identityLocked` | The device started and the user did not unlock it. | Until the first unlock. |
| `userAuthenticationFailed` | The user did not approve the operation, or the system could not ask the user. | For this operation only. The application can do it again. |
| `identityInvalid` | A key of the identity is absent or permanently not valid, or the data that the library keeps for the identity is damaged. | Always. The application must delete the identity and make a new one. |
| `hardwareFailure` | The secure hardware or the storage gave an error, and the library does not know the cause. | Not known. |

A library for a device must obey these rules:

- The library must give `identityInvalid` only if it knows that the cause
  does not go away. For an error with an unknown cause, it must give
  `hardwareFailure`.
- An error of this section must not become `invalidCiphertext` or
  `invalidSignature`.
- The library examines the format of the data before it uses the private
  keys (sections 8.3 and 9.2). Thus data with an incorrect format gives
  its own error, also when the identity has a problem.
- Only `identityInvalid` tells the application to delete an identity. The
  other errors are not a reason to delete an identity or to make a new one.
- The errors are for the application on the device. A service must not
  send them to a remote caller (section 12.6).

The Kotlin library asks for a StrongBox for each key when the device has
one. A StrongBox is a separate secure chip. If the StrongBox cannot make a
key of that type, the library makes the key in the trusted execution
environment. Thus the keys of one identity can have different places. The
ML-DSA-87 key needs a StrongBox that has the system feature
`android.hardware.strongbox_keystore` with version 500 or later. The key
that decrypts the ML-KEM seed is a key that the library puts into the
Android Keystore. If the system cannot report the properties of such a key
in the StrongBox, the library puts it in the trusted execution environment.

A library for a device has a function that tells the place of each private
key of an identity: `protection`. The values are "Secure Enclave",
"StrongBox", "trusted execution environment", and, for the ML-KEM-1024 key
on Android, "software, with the key in encrypted form" together with the
place of the key that decrypts it. The function reads the properties that
the system reports. It is not a proof for a different party (section 6.4).

One cause of `identityInvalid` comes from the system: on Android, when the
user removes the screen lock, the system deletes the keys of each identity
with user presence. A new screen lock does not bring them back.

### 6.4 Requirements for the platform

| Library | Requirements |
|---|---|
| Go | Go 1.27 or later. All the algorithms come from the standard library of Go. The keys are in software. |
| Swift | iOS 26 or macOS 26, or later, and a Secure Enclave that can make the four keys. All the algorithms come from CryptoKit. |
| Kotlin | Android 17 (API level 37) or later, and an Android Keystore that has ML-DSA-87 in the secure hardware. This is the system feature `android.hardware.hardware_keystore` with version 500 or later (KeyMint version 5). ML-KEM-1024 comes from Bouncy Castle, in software. |

These rules apply:

- A library for a device has a function that tells if the device obeys
  these requirements. If the device does not, the creation of an identity
  gives `hardwareNotAvailable`. An emulator usually does not obey them.
- The Swift library uses only private keys that the Secure Enclave made.
  It has no function that gets a private key from the application.
- The Kotlin library examines each key in the Android Keystore after the
  system made the key. The system must report that the key is in a trusted
  execution environment, in StrongBox, or in hardware with the same
  security or better. If the system reports a key in software or an
  unknown level, the library deletes the keys of this creation and gives
  `hardwareNotAvailable`. The library asks for StrongBox first
  (section 6.2).
- The release form of a library for a device has no setting that permits
  keys in software. The tests can have such a setting, but only in a form
  of the library that is not for release.
- The libraries do not use key attestation. A public key, `H(public key)`
  and a signature do not show that the private keys are in secure hardware.
  A service cannot get this information from the formats.
- On Android, the ML-KEM-1024 private key is always a key in software
  (section 6.2).

### 6.5 Wrapped private key

The Go package can give the private key of section 6.1 in encrypted form,
with a key from a passphrase. A server uses this format to keep its private
key in a file. The libraries for devices do not have this format.

| Offset | Size | Field |
|---|---|---|
| 0 | 2 | Header: version `0x01`, kind `0x06` |
| 2 | 1 | Key derivation function: `0x01` is PBKDF2 with HMAC-SHA-512 |
| 3 | 4 | Number of iterations, big-endian |
| 7 | 16 | Salt |
| 23 | 12 | Nonce |
| 35 | 162 | Encrypted private key |
| 197 | 16 | Tag |

The total size is 213 bytes.

- The key has 32 bytes: `PBKDF2-HMAC-SHA-512(passphrase, salt, iterations)`
  (RFC 8018). The passphrase is a sequence of bytes.
- The encryption is AES-256-GCM. The additional data is the first 23
  bytes: the header, the key derivation function, the number of iterations
  and the salt.
- The salt and the nonce are random, and they are new for each wrapped
  private key.
- The package writes 600 000 iterations. It accepts 600 000 to 10 000 000
  iterations, and rejects other values as an incorrect format. A small
  number makes the passphrase easy to find. A large number uses too much
  time.
- The package does not accept an empty passphrase.
- If the tag is not correct, the passphrase is incorrect or the data is
  damaged. The package gives one error for the two causes.
- The decrypted content must be a correct private key of section 6.1.

The protection is only as good as the passphrase. PBKDF2 does not need
much memory, thus an attacker with special hardware can try many
passphrases. Use a random secret of 128 bits or more, and keep it in a
different place than the file.

### 6.6 File of identities

The Go package `storage` can keep many private keys in one file, each with
an identifier, in encrypted form with a key from a passphrase. A server
uses this format. The libraries for devices do not have this format.

| Offset | Size | Field |
|---|---|---|
| 0 | 2 | Header: version `0x01`, kind `0x09` |
| 2 | 1 | Key derivation function: `0x01` is PBKDF2 with HMAC-SHA-512 |
| 3 | 4 | Number of iterations, big-endian |
| 7 | 16 | Salt |
| 23 | 12 | Nonce |
| 35 | n | Encrypted content |
| 35 + n | 16 | Tag |

The key derivation and the encryption are those of section 6.5: the same
key size, the same additional data (the first 23 bytes), the same limits
for the number of iterations, and no empty passphrase. The package makes a
new salt and a new nonce each time it writes the file.

The content before the encryption has this format:

| Size | Field |
|---|---|
| 2 | Number of identities, big-endian, 0 to 1024 |
| | Then, for each identity: |
| 1 | Size of the identifier in bytes, 1 to 64 |
| 1 to 64 | Identifier |
| 162 | Private key of section 6.1 |

- An identifier has only ASCII letters, digits, `.`, `_` and `-`. These
  are the rules of the libraries for devices.
- The identities are in the sequence of the bytes of their identifiers,
  from small to large. Each identifier must be larger than the one before
  it. Thus an identifier cannot be in the file two times, and each set of
  identities has only one correct content.
- No bytes come after the last identity.
- Each private key must be a correct private key of section 6.1.

The smallest file has 53 bytes and no identities. The largest file has
232 501 bytes.

The package examines the file in this sequence:

1. If the size, the header, the key derivation function or the number of
   iterations is not correct, the file has an incorrect format.
2. If the tag is not correct, the passphrase is incorrect or the data is
   damaged. The package gives one error for the two causes.
3. If the content does not obey the rules above, the file has an
   incorrect format.

The encryption protects the full content. Thus a person without the
passphrase cannot read the private keys or the identifiers, and cannot
change, add, remove or exchange one identity. These limits apply:

- The size of the file shows approximately how many identities it has.
- A person who can write the file can put an old copy of the file back.
  The format cannot prevent this.
- The protection is only as good as the passphrase, as in section 6.5.

To change the file, the package writes the full new content to a temporary
file in the same folder, and then gives it the name of the file. Thus a
failure during a change keeps the old file. Only one program can use a
file at a time.

The file `spec/vectors/storage.json` has test vectors: correct files with
their passphrase and their identities, and files that are not correct with
the expected error.

## 7. Signature

A signature has 4693 bytes.

| Offset | Size | Field |
|---|---|---|
| 0 | 2 | Header, kind `0x03` |
| 2 | 4627 | ML-DSA-87 signature |
| 4629 | 32 | ECDSA value `r` |
| 4661 | 32 | ECDSA value `s` |

`r` and `s` always have 32 bytes each.

### 7.1 Signed message

The two algorithms sign the same bytes, `M'`.

For `sign`:

```
M' = label(0x01) || H(signer public key) || SHA-512(data)
```

For `sign` with a context (section 7.4):

```
M' = label(0x08) || H(signer public key) || SHA-512(context) || SHA-512(data)
```

For sealed data (section 9):

```
M' = label(0x09) || H(sender public key) || SHA-512(context) || SHA-512(list) || SHA-512(block)
```

Each part of `M'` after the label has 64 bytes. Thus `M'` has only one
division into its parts.

`M'` contains `H(signer public key)`, the SHA-512 hash of the full public key
of the signer. Thus a signature is valid for one public key only. A
different public key that contains some of the same keys does not accept
the signature.

The data for `sign` has no maximum size, because a signature does not
contain the data.

### 7.2 How to sign

1. Calculate `M'`.
2. Sign `M'` with ML-DSA-87. Use the hedged variant. Use an empty context.
   If the secure hardware selects the variant, use the variant of the
   hardware. The verification is the same for the two variants.
   Do not use the pre-hash variant (HashML-DSA).
3. Sign `M'` with ECDSA P-256. ECDSA uses SHA-256 as its hash. Calculate the
   hash one time: if the function of the platform calculates the hash, give
   it `M'`. If the function uses a hash that the caller calculated, give it
   `SHA-256(M')`.
4. If `s` is larger than `n / 2`, replace `s` with `n - s`.
5. Write the header, the ML-DSA-87 signature, `r` and `s`.

`n` is the order of P-256:

```
n     = FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
n / 2 = 7FFFFFFF800000007FFFFFFFFFFFFFFFDE737D56D38BCF4279DCE5617E3192A8
```

### 7.3 How to verify

Calculate `M'` with the public key that the caller gives.

A signature is valid only if all these conditions are true:

- The public key is correct (section 5).
- The size is 4693 bytes and the header is correct.
- The ML-DSA-87 signature is valid for `M'` with an empty context.
- `r` is larger than 0 and smaller than `n`.
- `s` is larger than 0 and not larger than `n / 2`.
- The ECDSA signature is valid for `M'`.

A library must not accept a signature that has only one valid part.

`verify` gives the result "not valid" for all failures. It does not give an
error.

### 7.4 Context

A context is a sequence of 0 to 255 bytes that tells the purpose of the
data, for example `example.org/devices/1`. `sign`, `verify`, `seal` and
`open` accept a context. `encrypt` and `decrypt` do not.

The context is a part of the signed message. It is not in the signature
and it is not in sealed data: the two parties must know it. A signature or
sealed data is valid only with the same context. Thus an identity can sign
data for more than one purpose, and a signature for one purpose is not
valid for a different purpose.

- An empty context is the same as no context.
- For `sign` with no context, the signed message has the purpose `0x01`
  and no hash of a context. For `sign` with a context, it has the purpose
  `0x08`.
- The signed message of sealed data always contains `SHA-512(context)`.
  With no context, this is the hash of zero bytes.
- If the context has more than 255 bytes, `sign` and `seal` give the error
  `dataTooLarge`, `verify` gives the result "not valid", and `open` gives
  the error `invalidSignature`.

A context does not replace the information of section 12.4: it contains no
time and no counter.

## 8. Ciphertext

A ciphertext has 1651 bytes more than the data.

| Offset | Size | Field |
|---|---|---|
| 0 | 2 | Header, kind `0x04` |
| 2 | 65 | Ephemeral ECDH P-256 public key |
| 67 | 1568 | ML-KEM-1024 ciphertext |
| 1635 | `len(data)` | Encrypted data |
| 1635 + `len(data)` | 16 | AES-GCM tag |

The bytes from offset 2 to offset 1634 are the `response`. The `response`
has 1633 bytes.

The data has 0 to 16 777 216 bytes (16 MiB). Thus a ciphertext has 1651 to
16 778 867 bytes.

### 8.1 Key derivation

The key derivation follows the CatKDF construction of ETSI TS 103 744, in
static mode, with HKDF. Section 11 gives the differences.

```
k1       = shared secret of ECDH P-256 (the X coordinate, 32 bytes)
k2       = shared secret of ML-KEM-1024 (32 bytes)
secret   = k1 || k2
MA       = public key of the recipient (4292 bytes, section 5)
MB       = response (1633 bytes)
context  = SHA-384(U32(0) || U32(len(MA)) || MA || U32(len(MB)) || MB)
material = HKDF-SHA-384(IKM = secret, salt = label(purpose), info = context, L = 44)
key      = material[0..31]
nonce    = material[32..43]
```

`k1` always has 32 bytes. If the function of the platform removes zero
bytes from the start of the X coordinate, put them back.

The `U32(0)` is the length of the `info` field of CatKDF. This field is
empty.

The purpose is `0x03` for a ciphertext and `0x0A` for a slot of sealed data
(section 9.1).

Each message has a new ephemeral key and a new ML-KEM ciphertext, from the
random source of the system. Thus each message gets a new AES key and a new
nonce. The probability that two messages get the same AES key is too small
to be important. A library must not use an ephemeral key, a shared secret
or a derived key for a second message.

The additional data of AES-GCM is empty. This is sufficient, because all
the bytes before the encrypted data are inputs of the key:

- The version and the purpose are in the label. Each kind has its own
  purpose.
- The public key of the recipient and the `response` are in the context.

Thus a change of one of these bytes gives a different key, and the tag is
not correct.

### 8.2 How to encrypt

1. If the data has more than 16 777 216 bytes, give the error
   `dataTooLarge`.
2. Make a new ECDH P-256 key pair. This is the ephemeral key.
3. Calculate `k1` from the ephemeral private key and the ECDH public key of
   the recipient.
4. Encapsulate with the ML-KEM-1024 key of the recipient. This gives `k2`
   and the ML-KEM ciphertext.
5. Calculate `key` and `nonce`.
6. Encrypt the data with AES-256-GCM. The additional data is empty.
7. Write the header, the ephemeral public key, the ML-KEM ciphertext, the
   encrypted data and the tag.
8. Discard the ephemeral private key, `k1`, `k2`, `secret`, `material` and
   `key`. Erase them from memory if the platform can do this.

If the random source fails, the library must give an error and no
ciphertext.

### 8.3 How to decrypt

1. Make sure that the size is 1651 bytes or more, that it is not more than
   16 778 867 bytes, and that the header is correct.
2. Make sure that the ephemeral public key is a correct P-256 public key
   (section 5).
3. Calculate `k1` from the ECDH private key and the ephemeral public key.
4. Decapsulate the ML-KEM ciphertext. This gives `k2`.
5. Calculate `key` and `nonce`. `MA` is the public key of the identity that
   decrypts.
6. Decrypt with AES-256-GCM and examine the tag.

Do steps 1 and 2 before the first operation with a private key. On a device,
do them before the system asks the user for approval.

An ML-KEM ciphertext always has 1568 bytes in this format. If these bytes
are not a ciphertext that the sender made for the key of the recipient,
the decapsulation gives no error. It gives a different `k2`, which looks
random (FIPS 203, implicit rejection). Then the tag is not correct. The
probability of a correct tag is too small to be important. A library must
not tell the caller that the decapsulation failed.

If a step fails, the result is the error `invalidCiphertext`. A library
must give the same error for all causes. It must not release data before
the tag is correct.

## 9. Sealed data

Sealed data shows who sent the data, and only the recipients can read it.
The sender signs the data one time and encrypts it one time, for 1 to 255
recipients.

Sealed data has two parts:

- One **body** for all the recipients. It contains the signature and the
  data, encrypted with a key from a random secret of 32 bytes.
- One **slot** for each recipient. It contains that secret, encrypted for
  the recipient.

A recipient needs the body and its own slot. The slot of a recipient, then
the body, is the **sealed data** for that recipient. This is the result of
`seal` for one recipient.

| Recipients | Size |
|---|---|
| 1 | The data and 6527 bytes: a slot of 1715 bytes and a body of the data and 4812 bytes |
| `N` | A body of the data and `4780 + 32 × N` bytes, and `N` slots of 1715 bytes |

These sizes are for data with no padding (section 9.4). The data has 0 to
16 777 216 bytes.

### 9.1 Slot

A slot has 1715 bytes. It is a ciphertext of section 8 with the kind
`0x0A`, the purpose `0x0A` and 64 bytes of data:

| Offset | Size | Field |
|---|---|---|
| 0 | 2 | Header, kind `0x0A` |
| 2 | 65 | Ephemeral ECDH P-256 public key |
| 67 | 1568 | ML-KEM-1024 ciphertext |
| 1635 | 32 | Encrypted `salt` |
| 1667 | 32 | Encrypted `secret` |
| 1699 | 16 | AES-GCM tag |

The `salt` is for the commitment to this recipient (section 9.3). The
`secret` is the secret of the body. Each slot has a new ephemeral key, a
new ML-KEM ciphertext and a new salt.

### 9.2 Body

| Offset | Size | Field |
|---|---|---|
| 0 | 2 | Header, kind `0x0B` |
| 2 | `len(inner)` | Encrypted `inner` |
| 2 + `len(inner)` | 16 | AES-GCM tag |

```
inner = H(sender public key) || signature || list || block
list  = U8(N) || commitment 1 || ... || commitment N
block = U32(len(data)) || data || padding
```

| Part | Size | Content |
|---|---|---|
| `H(sender public key)` | 64 | The fingerprint of the sender |
| `signature` | 4693 | The signature of section 7, with its header |
| `list` | `1 + 32 × N` | The number of recipients `N`, 1 to 255, in one byte, then one commitment of 32 bytes for each recipient |
| `block` | `4 + len(data) + len(padding)` | The size of the data, the data, and the padding of section 9.4 |

The key and the nonce of the body come from the `secret`:

```
material = HKDF-SHA-384(IKM = secret, salt = label(0x0B), info = empty, L = 44)
key      = material[0..31]
nonce    = material[32..43]
```

The encryption is AES-256-GCM with empty additional data. Each body has a
new `secret` from the random source of the system. Thus a key and a nonce
are used for one body only. A library must not use a `secret` for a second
body.

Each recipient has the `secret`. Thus the tag of the body does not protect
the body against a recipient. The signature does: it includes the context,
the `list` and the `block`.

### 9.3 Commitments

```
commitment = SHA-512(label(0x0C) || salt || H(recipient public key))[0..31]
```

The `salt` has 32 bytes from the random source of the system, and it is
different for each recipient. The commitment is the first 32 bytes of the
hash.

The commitments are in the signed message. A recipient calculates its
commitment from the `salt` in its slot and from its own public key, and
looks for it in the `list`. Thus the recipient knows that the sender made
the data for it. A person who gets the `secret` from a recipient can make a
slot for a different public key, but cannot make a salt that gives a
commitment of the `list` for that public key.

A recipient sees the number of recipients. It does not see their public
keys or their fingerprints: without the salt of a different recipient, a
commitment does not show a public key. An observer without a slot sees
only the size of the body.

The same public key can be in the list of recipients more than one time.
It gets one slot and one commitment for each time.

### 9.4 Padding

The padding hides the size of the data in a block. The caller of `seal`
gives the size of a block, `B`, 0 to 16 777 216 bytes.

```
B is 0 or 1:  padded size = len(data)
B is larger:  padded size = B × max(1, ceil(len(data) / B))
padding     = (padded size - len(data)) bytes with the value 0
```

Thus with a block of 256 bytes, data of 0 to 256 bytes gives a padded size
of 256 bytes, and data of 257 to 512 bytes gives 512 bytes.

- The padded size must not be more than 16 777 216 bytes. If it is, or if
  `B` is not in its range, the error is `dataTooLarge`.
- The `block` contains the size of the data. Thus the data can end with
  zero bytes.
- The padding is inside the encryption and inside the signed message.
- `open` does not get the size of a block. It accepts each quantity of
  padding, and it removes the padding.

### 9.5 How to seal

1. The list of recipients must have 1 to 255 public keys, and each one must
   be correct (section 5). If the list is empty or a public key is not
   correct, the error is `invalidPublicKey`. If the list has more than 255
   public keys, the error is `dataTooLarge`.
2. If the context has more than 255 bytes, if the size of a block is not
   in its range, or if the padded size is more than 16 777 216 bytes, give
   the error `dataTooLarge`.
3. Make a `secret` of 32 bytes, and one `salt` of 32 bytes for each
   recipient.
4. Calculate the `list` and the `block`.
5. Calculate the signature of section 7 with this message:

   ```
   M' = label(0x09) || H(sender public key) || SHA-512(context) || SHA-512(list) || SHA-512(block)
   ```

6. Calculate `inner` and encrypt it as in section 9.2. This is the body.
7. For each recipient, encrypt `salt || secret` as in section 8, with the
   kind `0x0A` and the purpose `0x0A`. This is the slot of that recipient.
8. Discard the `secret` and the salts. Erase them from memory if the
   platform can do this.

The sender uses its private keys one time, in step 5, for each number of
recipients.

### 9.6 How to open

The recipient has a slot and a body, or sealed data. Sealed data is a slot
of 1715 bytes, then a body.

1. Make sure that the slot has 1715 bytes and the kind `0x0A`. Make sure
   that the body has the kind `0x0B`, that it has 4812 bytes or more, and
   that it has not more than `4780 + 32 × 255 + 16 777 216` bytes. If not,
   the error is `invalidCiphertext`.
2. Decrypt the slot as in section 8.3, with the kind `0x0A` and the
   purpose `0x0A`. The result must have 64 bytes: the `salt`, then the
   `secret`. If this fails, the error is `invalidCiphertext`.
3. Decrypt the body with the `secret` and examine the tag. If this fails,
   the error is `invalidCiphertext`.
4. Divide `inner` into its parts. These conditions must be true. If not,
   the error is `invalidCiphertext`:
   - `N` is 1 or more, and `inner` has space for `N` commitments and for
     the 4 bytes of the size of the data.
   - The size of the data is not more than the number of bytes after it.
   - Each byte of the padding is 0.
   - The data and the padding together have not more than 16 777 216
     bytes.
5. Calculate the commitment of section 9.3 with the `salt` and the public
   key of the identity that opens. It must be equal to one of the
   commitments in the `list`. If not, the error is `invalidSignature`.
6. The caller gives the public key of the expected sender, or a list of
   public keys of possible senders. Find the public key whose
   `H(public key)` is equal to the fingerprint in `inner`. If there is
   none, the error is `invalidSignature`.
7. Verify the signature with that public key, with `M'` of section 9.5 and
   the context that the caller gives. If the signature is not valid, or if
   the context has more than 255 bytes, the error is `invalidSignature`.

Do step 1 before the first operation with a private key. On a device, do it
before the system asks the user for approval. A body with fewer than 4812
bytes has no space for a fingerprint, a signature and one recipient.

The fingerprint in `inner` is not a proof. It only tells the recipient
which public key to use, thus a recipient with many senders decrypts one
time. The signature is the proof: `M'` contains `H(sender public key)`,
and only the owner of that public key can make the signature. A library
must not accept a sender only because of the fingerprint, and it must not
use a public key that the caller did not give.

The fingerprint is inside the encrypted part. An observer does not see who
sent the data.

A library must not release the data before all the steps are complete.

`decrypt` must not open a slot or a body. `open` must not open a
ciphertext. The different kinds and the different purposes prevent this.

### 9.7 Many recipients

The function that seals for a list of recipients gives the body and the
slots as separate values, in the sequence of the list. The application
selects how to send them:

- It sends the body one time, and each recipient gets the body and its
  slot. For 4 recipients and 500 bytes of data, the sender sends 12 268
  bytes: a body of 5408 bytes and 4 slots.
- It joins each slot with the body, and sends this sealed data to each
  recipient. This is easier, but the sender sends the body `N` times.

These are the results for a recipient:

- A recipient cannot change the data, the padding, the context or the
  list of commitments. The other recipients reject such a body with
  `invalidSignature`.
- A recipient cannot give the data to a person who is not a recipient as
  data that the sender made for that person (section 9.3).
- A slot does not open a different body, and a slot does not open for a
  different identity. The error is `invalidCiphertext`.

A slot is not related to its body by a field. Only the `secret` relates
them. The application must keep each slot together with its body.

## 10. Test vectors

The file `vectors/v1.json` contains the test vectors. All byte fields are
Base64 with padding (RFC 4648, section 4).

| Field | Content |
|---|---|
| `identities` | Private key and public key of each test identity |
| `public_keys` | Public key, and the expected result `valid` |
| `signatures` | Data, signature, `signer` or `public_key`, and the expected result `valid` |
| `ciphertexts` | Ciphertext, recipient, and the expected data or error |
| `sealed` | Sealed data, sender, recipient, an optional context, and the expected data or error |
| `sealed_many` | A body, its sender, an optional context, the expected data, and a list of slots. Each slot has its recipient and, if it must fail, the expected error. |

A signature vector and a sealed vector can have a `context`. Give it to
`verify` or to `open`. If it is absent, give no context. For each slot of
`sealed_many`, open the body with the slot, and also open the slot joined
with the body as sealed data: the two results must be the same.

A signature vector has `signer` or `public_key`. `signer` is the name of a
test identity. `public_key` is a correct public key that contains keys of
two identities. Verify with this public key.

If `error` is absent, the operation must give the bytes in `data`. If
`error` is present, the operation must give that error, and `data` is
`null`.

Each library must pass all the vectors:

- The public key that the library calculates from each private key must be
  the same as the public key in the file.
- The library must accept each public key that has `valid` set to `true`,
  and reject each of the other public keys.
- `verify` must give the value of `valid`.
- `decrypt` and `open` must give the expected data or the expected error.

The vectors contain these special values:

- P-256 points with an `X` value that starts with zero bytes, and the same
  points with an `X` value that is not smaller than the prime of the field.
- A public key with the same point for ECDSA and for ECDH.
- Signatures with a value of `r` or `s` that starts with a zero byte.
- Signatures for public keys that contain keys of two identities.
- A ciphertext and sealed data with a value of `k1` that starts with a zero
  byte.
- A body that is one byte shorter than the minimum size and that has a
  correct tag.
- Sealed data with the fingerprint of a different sender before a correct
  signature.
- Signatures and sealed data with a context, and the same bytes with a
  different context or with no context.
- Sealed data with padding, and bodies with an incorrect structure that
  the sender signed.
- Bodies that a recipient changed, and a slot that a recipient made for a
  different person.
- Bodies for 1, 2 and 16 recipients.
- Data with the kind `0x05` of the releases before 0.0.3.
- Data with the reserved kinds `0x07` and `0x08`, and a signature with the
  reserved purpose `0x05` (section 14). A library of version 1 must reject
  them.

The vectors do not contain data of the maximum size, because the file must
stay small. Each library has its own test for the maximum size.

Signatures and ciphertexts contain random values. Thus a library cannot make
the same bytes again. A library must also make new signatures, ciphertexts
and sealed data, and a different library must accept them.

The private keys in the file are public. Do not use them for other purposes.

The Go package makes the vectors. Do this only for a change of this
specification, and examine the changes of the file:

```
cd go
go test -run TestVectors -update
```

This command adds the vectors that are not in the file. It does not change
the identities and the vectors that are in the file. Thus the bytes of the
published vectors stay the same. To make all the vectors again, delete the
file first. Do not do this after release 1.0.0. The command replaces
sealed vectors in the format of the releases before 0.0.3.

The file `vectors/primitives.json` contains public test vectors for the
algorithms. The script `tools/primitives.py` selects them from the sources
and changes their format. It does not calculate values. The field `sources`
of the file gives the address and the SHA-256 hash of each source file.

| Field | Source | Content |
|---|---|---|
| `mlkem1024_keygen` | NIST ACVP, FIPS 203 | Seed `d` then `z`, and the encapsulation key |
| `mlkem1024_encap` | NIST ACVP, FIPS 203 | Encapsulation key, random value `m`, ciphertext and secret |
| `mlkem1024_decap` | Project Wycheproof | Seed, ciphertext and secret. Some ciphertexts are not correct, and the secret then comes from the implicit rejection. |
| `mldsa87_keygen` | NIST ACVP, FIPS 204 | Seed and public key |
| `mldsa87_verify` | NIST ACVP, FIPS 204 | Public key, message, context, signature and `valid` |
| `ecdsa_p256_sha256_verify` | NIST CAVP, FIPS 186-4 | Public key, message, signature and `valid` |
| `ecdh_p256` | NIST CAVP, SP 800-56A | Public key, private key and secret |
| `aes256_gcm` | NIST CAVP, SP 800-38D | Key, nonce, additional data, ciphertext, tag, and the plaintext or `valid` set to `false` |
| `hkdf_sha384` | Project Wycheproof | Input key, salt, info, size and output key |

Two groups come from Project Wycheproof. NIST gives no fixed vectors for
HKDF with SHA-384. The NIST vectors for the ML-KEM decapsulation contain
the private key in its long form, and the libraries accept only the seed.

Each library examines the vectors with the same functions of the platform
that it uses for the formats. These limits apply:

- The Swift library does not examine `mlkem1024_encap`, because CryptoKit
  has no encapsulation with a given random value.
- The Kotlin library examines the vectors of `hkdf_sha384` with an output
  of 48 bytes or less, because its function gives no more.
- The vectors examine the algorithms in software. A test cannot give a
  private key to the secure hardware. The tests of each library with the
  secure hardware show that its results agree with the software.
- The ECDSA vectors do not have the rule for the low value of `S`
  (section 7). The Kotlin test changes `S` into the low value before the
  verification, because the two values are equal for the algorithm.

The tests of each library also contain expected values for the key
derivation, for the signed messages, for the key of a body and for a
commitment. These values come from the script `tools/known_answers.py`,
which uses only a hash library. Thus an error in the Go package does
not go into all the expected values.

## 11. Relation to standards

- **Hybrid signature.** The signature is the ML-DSA-87 signature, then the
  ECDSA signature. It is valid only if the two signatures are valid. The
  format is not the composite format of RFC 10073. RFC 10073 has no
  combination of ML-DSA-87 and P-256.
- **Hybrid key agreement.** The key derivation follows CatKDF of ETSI
  TS 103 744 (V1.2.2), clause 8.2.3, for the scheme with static keys of
  clause 8.2.2, with the HKDF mapping of clause 7.4.2: the salt is the
  label and the info is the context. The pre-shared key of CatKDF is not
  present, thus it is the empty string. The order of the secrets is ECDH,
  then ML-KEM.
- **Differences from ETSI TS 103 744.** The ETSI specification has a fixed
  list of parameter sets. It has no set with P-256 and ML-KEM-1024. It
  combines ML-KEM-1024 with P-384. PQ-Seal uses P-256 because the secure
  hardware of the target devices has only this curve. The encodings of
  `MA` and `MB` are specific to PQ-Seal. The ETSI specification does not
  make them mandatory.
- **No ETSI test vectors apply.** Thus the vectors of section 10 are the
  only vectors for the key derivation.
- **No certification and no conformance.** The algorithms are standards.
  The formats and the combination of the algorithms are specific to
  PQ-Seal. PQ-Seal is not an implementation of RFC 10073 or of an ETSI
  parameter set. It is not a validated or certified product. This document
  does not tell that PQ-Seal obeys the recommendations or the requirements
  of an agency or of a government.

## 12. Security properties and limits

### 12.1 What the functions give

| Function | Result |
|---|---|
| `sign` and `verify` | The data came from the owner of the public key, and the data did not change. |
| `encrypt` and `decrypt` | Only the owner of the public key can read the data. The recipient does not know who sent it. |
| `seal` and `open` | Only the recipients can read the data. The data came from the owner of the sender public key, for this recipient and for this context. |

These results are correct only if all these conditions are true:

- The public keys are authentic (section 12.2).
- The owners keep their private keys secret.
- The libraries and the algorithms of the platform are correct.
- For each function, a minimum of one of its two public-key algorithms is
  not broken.

The hybrid design decreases the dependence on one algorithm. It does not
help against an attacker who gets the private keys, or against an error in
a library.

### 12.2 Public keys must be authentic

A function accepts each public key that has a correct format. The formats
do not tell who owns a public key. The application must do this work:

- Get each public key from a source that the application trusts, and make
  sure who its owner is.
- Do not trust a public key only because it comes together with a message.
- When a service registers a public key, make sure that the sender has the
  private keys. The procedure that follows is one method.

If an attacker can replace the public key of a recipient, the attacker can
read the data for that recipient. If an attacker can replace the public key
of a sender, the attacker can send data as that sender.

A procedure to register a public key:

1. The service makes a challenge and seals it for the new public key. The
   challenge contains the name of the service, the name of the operation
   (the registration), the identifier of the account or of the session, the
   time when the challenge expires, and a random value of 32 bytes or more.
2. The owner opens the challenge with the public key of the service as the
   sender. The owner makes sure that the service, the operation and the
   account are correct. Then the owner seals the same bytes for the
   service.
3. The service opens the answer with the new public key as the sender, and
   compares the bytes with the challenge that it keeps for this account.

The service must obey these rules:

- Make a new random value for each challenge.
- Keep the challenge together with the account and the new public key.
- Accept an answer only before the challenge expires. Use a short time.
- Accept a challenge one time only. Then discard it.
- Give the fields of the challenge one fixed encoding, and compare all the
  bytes.

Sealed data contains `H(sender public key)` and a commitment to the public
key of the recipient in the signed message. Thus an answer from a different public key, or an
answer for a different service key, is not valid. The fields of the
challenge prevent its use for a different account, for a different service
or for a different operation.

This procedure shows that the sender can use the private keys of the new
public key. It does not show who the sender is: the service must
authenticate the account by a different method. It does not show that the
private keys are in secure hardware (section 6.4).

`H(public key)` identifies the bytes of a public key. It does not show who
owns the key, and it does not show how the owner keeps the private keys.

The registration, the replacement and the removal of public keys are not
part of the formats.

### 12.3 No forward secrecy

The keys of a recipient do not change. An attacker who records ciphertexts,
and who later gets the ECDH private key and the ML-KEM private key of the
recipient, can decrypt all these ciphertexts.

If this is not acceptable, make a new identity at regular intervals and
delete the old identity. Nobody can decrypt data for a deleted identity,
also not its owner.

### 12.4 No protection against replay

The formats contain no time, no counter and no identifier of a message. A
person who records a signature or sealed data can send the same bytes again
later. The receiver accepts them.

A signature shows who signed the bytes. It does not show that the signer
has permission to do an operation.

A context (section 7.4) tells for which service or for which operation the
data is. Use a different context for each purpose of an identity. A context
does not prevent a replay: the same bytes with the same context stay valid.

The application must put the other necessary information in the data and
must examine it. Examples are a time, a counter and a request identifier.

### 12.5 The size is not secret

A ciphertext has 1651 bytes more than the data. Sealed data for one
recipient has 6527 bytes more than the data. Thus an observer knows the
size of the data. If the size is secret, give `seal` the size of a block
(section 9.4). Then an observer knows only the number of blocks. A
ciphertext has no padding: the application must add it to the data.

The size of a body also depends on the number of recipients: each
recipient adds 32 bytes. An observer who knows the size of the data knows
that number.

These sizes are large for small messages. A signature has 4693 bytes.

### 12.6 Other limits

- The signer can make many valid signatures for the same data. Do not use
  the bytes of a signature as an identifier of a message.
- `invalidCiphertext` and `invalidSignature` are for the application. A
  service must give one general error to a remote caller, and no details.
  This is also the rule for the errors of section 6.3.
- The same error for all causes does not make the time of an operation
  constant. For the operations with secret values, the libraries rely on
  the algorithms of the platform.
- The formats cannot protect against an attacker who controls the
  application or the operating system at the time of an operation.
- The design has no formal proof.

## 13. Public key in QR codes

A public key has 4292 bytes. This is too large for one QR code. This
section gives a text format that puts one public key in four QR codes. The
format is an aid for the exchange of public keys. It is not a kind of
section 3, and it has its own version.

Divide the 4292 bytes of the public key into four parts of 1073 bytes, in
sequence. The text of part `n` is:

```
"PQSL1" ":" n ":" "4" ":" check ":" Base45(part n)
```

| Field | Value |
|---|---|
| `"PQSL1"` | The name and the version of this text format |
| `n` | The number of the part: one digit, `1` to `4` |
| `"4"` | The number of parts |
| `check` | The first 8 bytes of `H(public key)`, as 16 hexadecimal digits with capital letters |
| `Base45(part n)` | The part in Base45 of RFC 9285: 1610 characters |

Each text has 1637 characters. All the characters are in the alphanumeric
set of QR codes. Thus a QR code can use the alphanumeric mode, which gives
a smaller image than the byte mode.

To read a public key:

1. There must be four texts. If not, the error is `invalidPublicKey`.
2. Each text must have the five fields, the name `PQSL1` and the number of
   parts `4`. The texts are case-sensitive. A library must not remove
   spaces and must not change small letters to capital letters.
3. Each number `1` to `4` must occur one time. The texts can be in each
   sequence.
4. The `check` must be the same in the four texts.
5. Each part must be correct Base45 and must have 1073 bytes.
6. Put the parts together in the sequence of their numbers. The result
   must be a correct public key (section 5).
7. The first 8 bytes of `H(public key)` must be equal to `check`.

If one of these conditions is not obeyed, the error is `invalidPublicKey`.

The `check` finds a text from a different public key and an error of the
reader. It is not a protection against an attacker: a person who makes the
QR codes can also make the `check`. The QR codes do not tell who owns the
public key (section 12.2).

The file `spec/vectors/qrcode.json` has test vectors: public keys with
their texts, and sets of texts that a library must reject.

## 14. Sessions

A session is not a part of version 1 today. This section tells what is
reserved for it, so that a later release can add it without a new version
and without a change of the functions of today.

Each `seal` makes one hybrid signature and one hybrid key agreement for
each recipient, and adds 6527 bytes for one recipient. For many small messages between the same two identities,
this is a high cost. In a session, the two identities agree on a key one
time, and each subsequent message uses only AES-256-GCM with a counter.

These are the decisions for version 1:

- The kinds `0x07` and `0x08` and the purposes `0x05`, `0x06` and `0x07`
  are reserved for sessions. A library of today rejects them (section 3).
- A session will be a separate type in each library, with its own
  functions. The functions of today will not change.
- A session will use the identities of today: the same public key, the
  same private keys and the same data on a device. An application will not
  make new identities and will not exchange public keys again.
- A session will not know the contents of its messages. As `seal`, it will
  move bytes.
- The start of a session will have its own kind and its own purposes.
  Thus sealed data is not valid as the start of a session, and the start
  of a session is not valid as sealed data.

The reserved values are sufficient for this design:

| Value | Planned use |
|---|---|
| Kind `0x07` | The start of a session: a hybrid key agreement with the recipient, and a hybrid signature of the sender |
| Kind `0x08` | A message of a session: a session identifier, a counter, the encrypted data and the tag |
| Purpose `0x05` | The signed message of the start |
| Purpose `0x06` | The key derivation of the start |
| Purpose `0x07` | The key derivation of the keys of the messages, one key for each direction |

The start uses the same operations of the secure hardware as `seal` and
`open`. Thus an identity of today can start and accept a session, and a
device needs no new keys in the secure hardware. The counter gives the
protection against replay that `seal` does not have (section 12.4).

The planned use is not a specification. The release that adds sessions
gives the formats. If that design needs more values, it can take new
kinds and new purposes with the rule of section 3.
