# Requirements of Providence for PQ-Seal

This file lists what the project Providence needs from the library
PQ-Seal (`github.com/eaceto/pq-seal`). Each requirement is written for a
general library: it names no function of Providence, and PQ-Seal gets no
business logic. Providence is only the source of the measurements and of
the reasons.

The version of PQ-Seal that Providence uses now is 0.0.2. The tests were
made on 2026-12-22 with an iPhone SE (iOS 27.2), a Pixel 8 (Android 17,
StrongBox) and Go 1.27.

## Summary

| No. | Requirement | Type | Priority |
|---|---|---|---|
| R1 | The binary Swift framework compiles with a later Xcode | Defect of the release | 1 |
| R2 | The Android library can be got without a token | Distribution | 1 |
| R3 | Seal one message for many recipients | New primitive | 1 |
| R4 | Forward secrecy for sealed data | New primitive | 1 |
| R5 | Sessions: small and fast messages after a setup | New primitive | 2 |
| R6 | A context for `sign` and `seal` | Addition to the API | 2 |
| R7 | Padding of sealed data | Addition to the API | 3 |
| R8 | A software identity for tests | Tooling | 2 |
| R9 | A defined result of `isAvailable` in a simulator | Behaviour | 3 |
| R10 | The type of sealed data is visible and stable | Format | 2 |
| R11 | The same functions and test vectors in the three libraries | Rule for R3 to R7 | 1 |
| R12 | Key attestation | New primitive | 4 |

Priority 1 is necessary before the family uses Providence each day.

## How Providence uses PQ-Seal now

This is the load that the requirements come from.

- Each phone has one identity without user presence. It works in the
  background, after the first unlock.
- A phone sends the same small message (200 to 2000 bytes of JSON) to each
  other phone of the family. It seals the message one time for each
  recipient. A family has 2 to 8 phones.
- A phone sends a message each 5 to 15 minutes, all day, and more when it
  moves. It also sends single small messages at once: a command, an answer
  to a command, a message that it went in or out of a zone.
- An untrusted server keeps each sealed message until the recipient
  collects it. A message can be late by hours, can arrive two times, and
  can be lost (the server deletes it after 7 days). The two phones are
  usually not connected at the same time.
- The server has one identity in a file. It signs two documents (the list
  of devices and the zones) and seals the credentials of a new device.
- The adversary that matters most is a person who records the traffic now
  and has a quantum computer later.

Measured costs with version 0.0.2:

| Item | Value |
|---|---|
| Sealed message | The data and 6408 bytes |
| One message to 4 recipients | 25 632 bytes of overhead, 4 operations of the secure hardware |
| `seal` or `open` on a Pixel 8 (StrongBox) | Approximately 0.5 seconds each |
| One phone, 4 recipients, a message each 5 minutes | Approximately 7.4 MB each day |

## R1. The binary Swift framework compiles with a later Xcode

**Problem.** The package gives `PQSeal.xcframework` of release 0.0.2. It
was built with Swift 6.3.3. Xcode 27.3 (Swift 6.4.4) cannot use the
compiled module, reads the `.swiftinterface` file, and fails:

```
'PQSealError' is not a member type of enum 'PQSeal.PQSeal'
```

The module and the public type have the same name, `PQSeal`. In the
interface file, `PQSeal.PQSealError` then means "the member `PQSealError`
of the type `PQSeal`". This is a known limit of Swift interface files.

**Effect.** An app builds only with `PQSEAL_SOURCE=1`, which compiles the
sources and does not use the framework with the code signature.

**Requirement.** The framework of a release must compile in an app with
each Xcode version that is later than the one that built it, without an
environment variable.

**Possible solutions.** Give the module a name that no public type has
(for example the module `PQSealKit` with the type `PQSeal`, or the module
`PQSeal` with the functions as a type of a different name). Or build with
`-module-interface-preserve-types-as-written` and make sure that the
interface has no `PQSeal.` prefix for the types of the module.

**Acceptance.** The release workflow builds a small app with the framework
and at least two Swift compiler versions: the one that built the
framework, and the newest one.

## R2. The Android library can be got without a token

**Problem.** The Maven registry of GitHub gives packages only to a user
with a token, also for a public repository. A computer without that token
cannot build an app that uses `dev.eaceto.libs:pqseal`. Providence builds
with `includeBuild` of the source folder as a replacement, which makes the
app use the Gradle plugin version of the library.

**Requirement.** A build gets the library and its signature with no
credentials.

**Possible solutions.** Maven Central. Or a Maven repository in a public
place (for example the pages of the repository), with the same OpenPGP
signatures.

**Acceptance.** A new computer builds an app with only this line and the
repository address: `implementation("dev.eaceto.libs:pqseal:<version>")`.

## R3. Seal one message for many recipients

**Problem.** A sender that sends the same data to N recipients calls
`seal` N times. Each call makes a new signature (4693 bytes, one operation
of the secure hardware for ML-DSA-87 and one for ECDSA) and a new
encapsulation. The signature is the larger part and the slower part, and
it is the same work N times.

**Requirement.** One function seals data for a list of recipient public
keys.

- The sender makes one signature, also for 16 recipients.
- The data is encrypted one time.
- The size is: the data, one signature, and one small part for each
  recipient (the encapsulation, approximately 1.7 KB).
- Each recipient opens with its own identity and gets the data and the
  public key of the sender, as `open` does now with a list of senders.
- A recipient cannot change the result so that a different recipient
  accepts different data from the same sender.
- A recipient does not learn the public keys of the other recipients from
  the sealed data, if that is possible without a large cost. If it is not
  possible, the documentation says so.
- The result can be one item that all the recipients get, or one item for
  each recipient that the app sends separately. The second form is better
  for a server that keeps an item for each recipient and deletes it when
  that recipient collects it. If both are possible, give both.
- The maximum number of recipients is in the documentation (16 or more).

**Target.** For 4 recipients and 500 bytes of data: 12 KB or less in
total (now 27.6 KB), and one signature operation of the secure hardware
(now 4).

**Acceptance.** Test vectors for 1, 2 and 16 recipients. A test that a
recipient cannot make a second valid item for a different recipient with
different data.

## R4. Forward secrecy for sealed data

**Problem.** Sealed data is encrypted for the long-term key of the
recipient. A person who records the sealed data and later gets the private
keys of the recipient reads all of it. The private keys are in secure
hardware, which makes this difficult, but the recorded data stays
readable for as long as that key exists. The only method now is a new
identity, and a new identity has a new public key and a new fingerprint:
each other party must trust it again.

**Requirement.** The keys that decrypt can change, and the old ones can be
deleted, while the identity that the other parties trust stays the same.

- An identity has a part that signs (long-term: its public key and its
  fingerprint do not change) and a part that decrypts (it changes).
- The identity signs each new public key for decryption. A sender examines
  that signature with the long-term public key that it trusts. Thus a
  server that gives the new keys to the senders cannot replace them.
- The recipient deletes an old private key for decryption after a time
  that the app selects. After that, nobody can open the data that was
  sealed for it, also not the recipient.
- The change needs no connection between the two parties at the same time.
  An untrusted server can keep the signed public keys.
- A message that was sealed for a key that is still there opens correctly
  after a change. The app selects how many old keys stay, and for how long.
- The functions tell the app which key a sealed item is for, without the
  private key, so that the app can tell "the key is deleted" from "the
  data is damaged".
- The change works in the background, for an identity without user
  presence.

**Out of the library.** When to change, and how the signed public keys go
from one party to the other. The app does that.

**Acceptance.** A test: seal for key 1, change to key 2, delete key 1, and
the data for key 1 does not open with all the material that is left on
the device.

## R5. Sessions: small and fast messages after a setup

**Problem.** Each message has the full cost of a signature and an
encapsulation: 6408 bytes and operations of the secure hardware of
approximately 0.5 seconds on a StrongBox. A message of 100 bytes ("I am in
the zone") costs 6.5 KB. A phone that sends each 5 minutes makes this work
288 times each day for each recipient.

**Requirement.** Two identities make a session one time. After that, a
message in the session is small and fast.

- **Size.** The overhead of a message in a session is 64 bytes or less,
  except the messages that change the keys.
- **Speed.** A message in a session needs no operation of the secure
  hardware, or one fast symmetric operation. Target: 5 ms or less on a
  Pixel 8.
- **Authentication.** A message in a session is from the other identity of
  the session, as with `seal`. The setup is signed by the long-term
  identities.
- **No connection at the same time.** One party can start a session and
  send messages before the other party answers. An untrusted server keeps
  the messages.
- **Loss, sequence and copies.** A message can be lost, can arrive after a
  later message, and can arrive two times. The session continues. The
  library rejects a copy. The documentation gives the limits (for example:
  a message that is more than 1000 messages late is rejected).
- **Forward secrecy.** The keys of the session move forward. A person who
  gets the state of the session cannot read the messages from before.
- **Repair after a compromise.** The parties put new post-quantum key
  material into the session at intervals. A person who got the state one
  time cannot read the messages after that.
- **State.** The library keeps the state of a session on the device,
  protected by a key in the secure hardware, and usable in the background
  after the first unlock. A change of the state and the result of the
  operation are written together: a stop of the app at each point must not
  make a session that cannot continue.
- **A session that is broken.** If the state is lost or the two sides do
  not agree, the functions give a clear error, and a new setup replaces
  the session. A message of the old session does not open in the new one.
- **Many recipients.** The documentation tells how to send one message to
  N sessions at a low cost, or the library has a function for it.
- **Go.** The Go package has sessions also. A server and a test program
  can be a party.

**Relation to R3 and R4.** R3 and R4 are sufficient for the first use of
Providence each day. R5 is the full solution: it also gives forward
secrecy, and then R4 is necessary only for the setup message.

**Out of the library.** Which identities have sessions, and the content
and the types of the messages.

**Acceptance.** Test vectors. Tests for loss, late arrival and copies. A
test that stops the program between each two steps of a change of state.
A measurement of size and time on a device with a StrongBox.

## R6. A context for `sign` and `seal`

**Problem.** One identity signs or seals data for more than one purpose.
In Providence, the server signs the list of devices and the zones, and it
seals credentials. A signature for one purpose must not be accepted for a
different purpose. Now the app puts a field `type` in the data and
examines it after `verify` or `open`. An app that does not do this is not
safe, and the library cannot help.

**Requirement.** `sign`, `verify`, `seal` and `open` (and the functions of
R3 and R5) accept an optional context: a short sequence of bytes, for
example `"providence/devices/1"`.

- The context is a part of what the signature covers. It is not in the
  result.
- `verify` and `open` succeed only with the same context.
- No context is equal to the behaviour of version 0.0.2. Thus the data of
  the old format stays valid.
- A context that is too long gives an error. The documentation gives the
  maximum (255 bytes or more).

**Acceptance.** Test vectors with and without a context. A test that data
with context A does not verify with context B or with no context.

## R7. Padding of sealed data

**Problem.** Sealed data has the size of the data and 6408 bytes. A server
that keeps the sealed data sees the size, and thus the type of the message:
a command, a position and a group of positions have different sizes. The
documentation tells the app to add padding. Each app then makes its own
padding format, and an error there is not visible.

**Requirement.** `seal` (and the functions of R3 and R5) accept an
optional padding rule: "make the size a multiple of N bytes" or "make the
size one of these values". `open` removes the padding. The padding is
inside the encryption and inside what the signature covers.

**Acceptance.** Test vectors. Two messages of different lengths in the
same block give sealed data of the same size.

## R8. A software identity for tests

**Problem.** The identities of the device libraries need secure hardware.
A unit test on a build computer cannot call `seal` or `open`. Providence
wrote an interface with all the functions and a false implementation for
its tests, two times (Swift and Kotlin). The tests then examine the false
implementation and not the library: an error in how the app calls the real
functions shows only on a phone.

**Requirement.** Each device library has a test variant of an identity
with the keys in memory, with the same functions, the same errors and the
same byte formats.

- It is in a separate product (for example `PQSealTesting`), so that a
  release build of an app cannot contain it by accident.
- It can also give the errors of an identity on request
  (`identityLocked`, `identityInvalid`, `hardwareFailure`), so that an app
  can test what it does then.
- Sealed data of a test identity opens with the Go package and with a
  real identity, and the reverse.

**Acceptance.** The tests of the library itself use the test variant on a
build computer and exchange data with the Go package.

## R9. A defined result of `isAvailable` in a simulator

**Observation.** In the iOS simulator on an Apple-silicon Mac,
`PQSeal.isAvailable` was true. On an Android 17 emulator it was false.

**Requirement.** The documentation tells what `isAvailable` and
`createIdentity` do in the iOS simulator and in the Android emulator,
where the keys are then, and that an identity of a simulator is not
protected as on a device. If the result can be different between
computers, the documentation says so.

## R10. The type of sealed data is visible and stable

**Problem.** A server that only moves sealed data examines the first two
bytes (`0x01 0x05`) and the minimum size (6408 bytes) to reject data that
is not sealed data. The new forms of R3, R4 and R5 need the same.

**Requirement.**

- Each form of output has a version byte and a type byte at the start, and
  a minimum size. They are in the documentation and they do not change in
  a major version.
- The Go package has a function that examines these from the outside, with
  no key (for example `pqseal.Inspect(data)` gives the version, the type
  and if the size is possible). Then a server does not copy constants
  from the documentation.
- A library rejects a version that it does not know with a clear error.

## R11. The same functions and test vectors in the three libraries

Each requirement from R3 to R7 applies to Swift, Kotlin and Go. For each
new byte format, `spec/format.md` has the format and `spec/vectors` has
test vectors, and the interoperability tests on real devices include it.

The server of Providence and its tests use the Go package as a device.
Thus a function that is only in the device libraries cannot be tested from
end to end.

## R12. Key attestation

**Problem.** A server cannot know if the private keys of a new public key
are in secure hardware. `protection` gives what the system tells the app,
and an app that is changed can send a different value.

**Requirement (low priority).** A function gives proof, which a server can
verify, that the keys of an identity are in secure hardware: key
attestation on Android, App Attest or an equivalent on Apple platforms.
The Go package verifies it. The proof is bound to the public key of the
identity.

Providence does not need this now: an administrator approves each device
in person.

## What stays out of PQ-Seal

These parts are the work of the app. This file asks for none of them.

- Who is a member of a group, and who can send what to whom.
- How public keys and signed keys go from one party to the other.
- The content, the types and the times of the messages.
- When to change keys, and how long old keys stay (the library only makes
  it possible).
- The storage and the transport of sealed data.
