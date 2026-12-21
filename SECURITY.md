# Security of PQ-Seal

## Contents

- [State of the project](#state-of-the-project)
- [How to report a vulnerability](#how-to-report-a-vulnerability)
- [What to report](#what-to-report)
- [Versions with corrections](#versions-with-corrections)
- [How to examine a release](#how-to-examine-a-release)

## State of the project

Format version 1 is stable. The design has no formal proof, and the
libraries are not a certified product.

The file `spec/format.md`, section 12, gives the conditions and the limits
of the security. A limit that this section gives is not a vulnerability.

## How to report a vulnerability

Do not open a public issue for a vulnerability.

Use the private report of GitHub: on the page of the repository, select
**Security**, then **Report a vulnerability**. Only the maintainers can
read the report.

Give this information:

- The library: Swift, Kotlin or Go, and its version or commit.
- The device and the version of the operating system, for a library on a
  device.
- The steps to get the problem, and the result that you get.
- The effect that you think it has.

Do not put private keys or personal data in the report. The keys in
`spec/vectors/` are public test data: you can use them.

The maintainers answer when they can. This project gives no fixed time
for an answer or for a correction.

## What to report

- Data that a library accepts and that the specification rejects, or the
  opposite.
- A difference between two libraries for the same data.
- A private key, a seed or a derived key that goes to a log, to a file or
  to a backup.
- A private key in software on a device where the specification needs
  secure hardware.
- An operation with an identity with user presence that works without
  the approval of the user.
- A function that deletes or replaces keys when it fails.
- A program stop or a memory error from data of an untrusted source.
- A problem in the release workflow that permits a release without the
  correct signatures.

A problem in an algorithm of the platform (CryptoKit, the Android
Keystore, Bouncy Castle, the Go standard library) is a problem of that
platform. Report it there. Tell this project also, if the libraries must
change.

## Versions with corrections

Only the latest release gets corrections.

## How to examine a release

- The binary framework `PQSeal.xcframework` has a code signature. The
  command `codesign --verify --strict --verbose=2 PQSeal.xcframework`
  examines it. Swift Package Manager examines the checksum of the zip
  file, which is in `Package.swift` of the release tag.
- Each file of the Android library has an OpenPGP signature (`.asc`). The
  file `USAGE.md`, section 3.1, gives the fingerprint of the key.
- The Go tools examine the module with the public checksum database.
