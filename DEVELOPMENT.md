# Development of PQ-Seal

This document tells you how to build, test and release the three
libraries. The file `README.md` gives a summary of the project. The file
`USAGE.md` tells how to use the libraries in an app.

## Contents

- [1. Rules](#1-rules)
  - [1.1 Secrets and private data](#11-secrets-and-private-data)
- [2. Tools](#2-tools)
- [3. Go package](#3-go-package)
  - [3.1 WebAssembly library](#31-webassembly-library)
- [4. Swift library](#4-swift-library)
  - [4.1 Tests on a Mac](#41-tests-on-a-mac)
  - [4.2 Tests on an iOS device](#42-tests-on-an-ios-device)
- [5. Android library](#5-android-library)
- [6. Tests between the libraries](#6-tests-between-the-libraries)
- [7. Test vectors](#7-test-vectors)
- [8. Releases](#8-releases)
  - [8.1 How to make a release](#81-how-to-make-a-release)
  - [8.2 The parts of a release on a Mac](#82-the-parts-of-a-release-on-a-mac)
  - [8.3 Secrets of the release workflow](#83-secrets-of-the-release-workflow)
- [9. Documentation site](#9-documentation-site)
- [10. Workflows](#10-workflows)

## 1. Rules

- The three libraries have the same functions and the same byte formats.
  A change of a function or of a format is a change of the three
  libraries, of `spec/format.md` and of the test vectors.
- Each library must pass the test vectors in `spec/vectors/`.
- The public API stays small. Add a function only if an app cannot do the
  work without it.
- The comments and the documents use ASD-STE100 Simplified Technical
  English.
- A function that fails does not delete or replace keys.
- The release build of a device library has no setting for keys in
  software. Only the tests have such settings.

### 1.1 Secrets and private data

Do not put these items in the repository:

- Private keys, certificates with a private key, passwords and tokens.
- The file `kotlin/local.properties`, and other files with paths of your
  computer.
- Identifiers of your devices and of your developer account.
- Xcode projects: `tuist` makes them from the files `Project.swift`.

The files `.gitignore` prevent the most frequent errors. The keys in
`spec/vectors/` and in the tests are test data: do not use them for other
purposes. The release workflow gets its keys from the secrets of the
repository. See section 8.3.

## 2. Tools

| Tool | Version | Necessary for |
|---|---|---|
| Go | 1.27 or later | The Go package and the interoperation program |
| Xcode | With the SDK of iOS 26 and macOS 26, or later, and Swift 6.2 or later | The Swift library |
| `tuist` | 4 | The binary framework |
| JDK | 17 or later | The Android library |
| Android SDK | API level 37 | The Android library |
| Python | 3 | The script in `spec/tools/` |

A Mac with a Secure Enclave is necessary for the Swift tests. The Android
tests on a device need Android 17 and KeyMint version 5.

## 3. Go package

```
cd go
go vet ./...
go test -race ./...
go test ./storage
```

With the race detector, the package `storage` does not do the tests of its
vectors, because each key derivation then needs approximately one second.
The last command does them.

To do a fuzz test for a time:

```
go test -run '^$' -fuzz FuzzVerify -fuzztime 5m
go test ./storage -run '^$' -fuzz FuzzDecodeContent -fuzztime 5m
```

Do each fuzz test before a release. The statements that the
tests do not use are the branches for an error from the standard library,
for example from the random source. Such an error cannot occur in a test
without a change of the package.

### 3.1 WebAssembly library

The folder `wasm` has a Go program that gives the functions of the Go
package to JavaScript, and the JavaScript module `pqseal.js` that an
application uses. To build the library and to do its tests with Node.js:

```
scripts/build-wasm.sh
node --test wasm/test/pqseal.test.mjs
```

The script writes the files to `build/wasm`. With a version as its
argument, it also writes the npm package file
`build/release/eaceto-pq-seal-<version>.tgz`. The release workflow sends
this file to the npm registry of the repository. The file `wasm_exec.js`
of the build comes from the Go release that made `pqseal.wasm`.

When the Go package gets a function, add it to `wasm/main.go`, to
`wasm/pqseal.js`, to `wasm/pqseal.d.ts` and to the tests. The tests use
the vectors of `spec/vectors`. They do not run in a browser: examine a new
function in one browser before a release.

## 4. Swift library

After the first release, `Package.swift` gives the binary framework of
that release. The tests need the sources: set the environment variable
`PQSEAL_SOURCE` to `1`, as the commands in this document do.

### 4.1 Tests on a Mac

To do the tests on a Mac with a Secure Enclave, use this command at the top
of the repository:

```
PQSEAL_SOURCE=1 swift test
```

The tests make identities in the Secure Enclave and in the keychain of the
user, and delete them at the end. The command `swift test` makes a program
without a code signature, and such a program cannot use the data protection
keychain. Thus the tests, and only the tests, use the file-based keychain
of the user. A release build of the library does not contain this setting.

One test shows the system prompt for user presence. A person must approve
the prompts:

```
PQSEAL_SOURCE=1 PQSEAL_INTERACTIVE=1 swift test --filter InteractiveTests
```

### 4.2 Tests on an iOS device

The command `swift test` does not run on an iOS device. The tests need an
app with a code signature, which is their host. Such an app is not in the
repository, because it needs the developer team of its owner.

To make one, make an iOS app in Xcode with a unit test target:

- The test target contains the files of `swift/Tests/PQSealTests` and, as
  resources, the files `spec/vectors/*.json`.
- The test target uses the package of this repository from its folder,
  with the environment variable `PQSEAL_SOURCE` set to `1`.
- For the tests of the keychain access group, the app has a second group
  in its entitlement `keychain-access-groups`.

The tests of the suite "An iOS device" run only in such an app. The device
must be unlocked when the tests start. Two tests need a person. Give their
environment variables with the prefix `TEST_RUNNER_`:

- `TEST_RUNNER_PQSEAL_INTERACTIVE=1`: the system prompt for user presence.
  A person approves two prompts.
- `TEST_RUNNER_PQSEAL_LOCKED=1`: an identity without user presence while
  the device is locked. A person locks the device after the test starts.

## 5. Android library

The file `kotlin/local.properties` must give the location of the Android
SDK: `sdk.dir=...`.

To do the tests on the computer, for the debug build and for the release
build of the library:

```
cd kotlin
./gradlew :pqseal:testDebugUnitTest :pqseal:testReleaseUnitTest
```

To do the tests on a device or an emulator:

```
./gradlew :pqseal:connectedDebugAndroidTest
```

This command uses each device that is connected. To use one device, set
the environment variable `ANDROID_SERIAL` to its serial number.

On a device without ML-DSA in the secure hardware, such as an emulator, the
tests use an ML-DSA key in software. The other private keys stay in the
Android Keystore. An emulator keeps the Android Keystore keys in software,
thus on such a device the tests also accept keys with the security level
"software". Only the debug build of the library contains these two
settings. The public functions do not use them: only the tests of the
library do. The release build does not contain them, and one test of the
release build makes sure of this. On a device with KeyMint version 5, the
tests call the public functions and use only keys in the secure hardware.

The class `DeviceStateTest` has two tests that change the state of the
device. One test locks the screen and uses identities without user
presence, as a service in the background does. The other test examines the
identities before the first unlock after the device started. The comments
of the tests give the arguments and the sequence. On some
devices, the computer cannot use the device before the first unlock. Then
the step before the unlock cannot run from the computer. An app with a
receiver for `LOCKED_BOOT_COMPLETED` can do the same step on the device.

The tests of user presence need a screen lock. One test types the PIN into
the system prompt. Use it only on an emulator or a test device:

```
./gradlew :pqseal:connectedDebugAndroidTest \
    -Pandroid.testInstrumentationRunnerArguments.pqsealCredential=1234
```

One test examines the identities after the user removes the screen lock.
It needs a change of the screen lock between its steps. Use it only on an
emulator or a test device, because the system deletes the keys of all the
apps that need the approval of the user. The comment of the test
`screenLockRemoval` in `UserPresenceTest.kt` gives the sequence.

## 6. Tests between the libraries

The scripts in `interop/` make data with one library and examine it with a
different library. No library has the private keys of the other one.

| Script | Libraries |
|---|---|
| `interop/run.sh` | Swift and Go |
| `interop/run-android.sh [adb serial number]` | Kotlin and Go |
| `interop/run-devices.sh [adb serial number]` | Swift and Kotlin |

The Swift library uses the Secure Enclave of the computer. To use the
Secure Enclave of an iOS device, set the variable `PQSEAL_IOS_DEVICE` to
the identifier of the device. This needs the test app of section 4.2 in
the folder `swift/TestHost`, as the file `interop/ios.sh` tells.
The Kotlin library uses the Android Keystore of a device or an emulator.

## 7. Test vectors

| File | Content |
|---|---|
| `spec/vectors/v1.json` | Vectors for the formats of this project. The Go package makes them: `cd go && go test -run TestVectors -update`. |
| `spec/vectors/qrcode.json` | Vectors for the texts of the QR codes of a public key. The Go package makes them: `cd go && go test ./qrcode -run TestVectors -update`. |
| `spec/vectors/storage.json` | Vectors for the file of identities of the Go package. The Go package makes them: `cd go && go test ./storage -run TestVectors -update`. |
| `spec/vectors/primitives.json` | Vectors for the algorithms, from NIST and from Project Wycheproof. The script `spec/tools/primitives.py` makes them. |

Format version 1 is stable. Thus the vectors that are in `v1.json` must
not change: the command keeps them and only adds the new ones. After the
command, examine the differences, and do the tests of the three
libraries.

## 8. Releases

### 8.1 How to make a release

1. Do the tests of sections 3 to 6, with a Mac, an iOS device and an
   Android device. The workflow does only the tests that need no device.
2. In `CHANGELOG.md`, change the title "Not released" into the version
   and the date, and put this change on `main`.
3. On GitHub, open the page **Actions** and start the workflow
   **Release** on the branch `main`. Give the version, for example `1.2.0`.

Do not make the tags manually. The workflow makes a commit on `main` that
writes the address and the checksum of the framework to `Package.swift`,
and it puts the tags `v<version>` and `go/v<version>` on that commit. The
first lines of `.github/workflows/release.yml` give all the steps.

If the workflow fails after it made the commit, do not start it again with
the same version: a version in the Maven registry cannot change.

A version 2.0.0 or later needs a change of the Go module path to
`github.com/eaceto/pq-seal/go/v2`. The workflow refuses such a version.

### 8.2 The parts of a release on a Mac

To make the binary framework, with or without a code signature:

```
scripts/build-xcframework.sh 0.0.0 ["<code signing identity>"]
```

To make the Maven publication in the folder
`kotlin/pqseal/build/repository`:

```
cd kotlin
./gradlew :pqseal:publishReleasePublicationToLocalRepository -PpqsealVersion=0.0.0
```

### 8.3 Secrets of the release workflow

The workflow reads these secrets of the repository. Their values are not
in the repository, and they must not be.

| Secret | Content |
|---|---|
| `APPLE_CERTIFICATE_P12_BASE64` | The certificate and its private key for the code signature of the framework, as a `.p12` file in Base64 |
| `APPLE_CERTIFICATE_PASSWORD` | The password of the `.p12` file |
| `APPLE_SIGNING_IDENTITY` | The name or the SHA-1 hash of the certificate |
| `PQSEAL_SIGNING_KEY` | The OpenPGP private key for the Android library, in the ASCII-armored format |
| `PQSEAL_SIGNING_PASSWORD` | The password of that key |

A pull request from a different repository does not get the secrets. Only
a person with write access can start the release.

## 9. Documentation site

Each change of the branch `main` makes the site
<https://eaceto.github.io/pq-seal/> again, with the workflow
`.github/workflows/docs.yml`: the Swift library with DocC, the Android
library with Dokka, and the Go package with `go doc`. The file
`docs/index.html` is the first page. The file `docs/site.css` is the style
of the pages. The file `docs/how-it-works.html` is
the guide that tells the purpose, the algorithms and the use, step by
step. If a format or a function changes, change this guide also.

To make the site on a Mac, in the folder `build/site`:

```
scripts/build-docs.sh
```

The API documentation comes from the comments of the public functions.
Write them for a person who uses the library.

## 10. Workflows

| File | Starts | Work |
|---|---|---|
| `.github/workflows/ci.yml` | Each change and each pull request | The tests that need no device, and the binary framework without a signature |
| `.github/workflows/docs.yml` | Each change of `main` | The documentation site |
| `.github/workflows/release.yml` | A person, from the page **Actions** | A release |
