# How to use PQ-Seal in an app

This document tells you how to add the libraries to a project and how to
call them. The file `README.md` gives a summary of the project. The file
`spec/format.md` gives the byte formats. Its section 12 gives the
conditions and the limits of the security.

There are three libraries with the same functions:

| Library | Use it in | Location in the repository |
|---|---|---|
| Swift package `PQSeal` | An iOS app or a macOS app | `Package.swift` and `swift/` |
| Android library `dev.eaceto.libs:pqseal` | An Android app | `kotlin/` |
| Go package `github.com/eaceto/pq-seal/go` | A server | `go/` |

An app gets a library from a release or from the source code. The API
documentation is at <https://eaceto.github.io/pq-seal/>.

In the examples, `<repository>` is the folder that contains this file.

## Contents

- [Quick reference](#quick-reference)
- [1. Requirements](#1-requirements)
- [2. Add the Swift package](#2-add-the-swift-package)
  - [2.1 From the URL of the repository](#21-from-the-url-of-the-repository)
  - [2.2 From a folder](#22-from-a-folder)
  - [2.3 Settings of the app](#23-settings-of-the-app)
- [3. Add the Android library](#3-add-the-android-library)
  - [3.1 From the Maven registry](#31-from-the-maven-registry)
  - [3.2 From the source folder](#32-from-the-source-folder)
  - [3.3 What the library adds to the app](#33-what-the-library-adds-to-the-app)
  - [3.4 Settings of the app](#34-settings-of-the-app)
  - [3.5 Coroutines](#35-coroutines)
- [4. Add the Go package](#4-add-the-go-package)
  - [4.1 The private key of the server](#41-the-private-key-of-the-server)
  - [4.2 A storage for identities](#42-a-storage-for-identities)
- [5. Functions](#5-functions)
- [6. Identities](#6-identities)
  - [6.1 User presence](#61-user-presence)
  - [6.2 Make the identity one time](#62-make-the-identity-one-time)
  - [6.3 Private keys on Android](#63-private-keys-on-android)
- [7. Exchange of public keys](#7-exchange-of-public-keys)
  - [7.1 Register a public key](#71-register-a-public-key)
- [8. Send and receive data](#8-send-and-receive-data)
  - [8.1 Sign, verify, encrypt and decrypt](#81-sign-verify-encrypt-and-decrypt)
  - [8.2 One message for many recipients](#82-one-message-for-many-recipients)
  - [8.3 Context](#83-context)
  - [8.4 Padding](#84-padding)
- [9. Errors](#9-errors)
  - [9.1 Errors of an identity](#91-errors-of-an-identity)
- [10. Limits](#10-limits)

## Quick reference

Add the library:

| Library | How |
|---|---|
| Swift | The package `https://github.com/eaceto/pq-seal.git` in Swift Package Manager, product `PQSeal`. See section 2. |
| Android | `implementation("dev.eaceto.libs:pqseal:<version>")` from the Maven registry `https://maven.pkg.github.com/eaceto/pq-seal`. See section 3. |
| Go | `go get github.com/eaceto/pq-seal/go@v<version>`. See section 4. |
| Browser | `npm install @eaceto/pq-seal` from the npm registry `https://npm.pkg.github.com`, or the file `eaceto-pq-seal-<version>.tgz` of the GitHub release. See `wasm/README.md`. |

Swift:

```swift
import PQSeal

let publicKey = try await PQSeal.createIdentity(id: "device")
let sealed = try await PQSeal.seal(data, id: "device", recipientPublicKey: peerPublicKey)
let data = try await PQSeal.open(sealed, id: "device", senderPublicKey: peerPublicKey)
```

Kotlin:

```kotlin
import dev.eaceto.libs.pqseal.PQSeal

val publicKey = PQSeal.createIdentity(id = "device")
val sealed = PQSeal.seal(data, id = "device", recipientPublicKey = peerPublicKey)
val data = PQSeal.open(sealed, id = "device", senderPublicKey = peerPublicKey)
```

Go:

```go
import pqseal "github.com/eaceto/pq-seal/go"

identity, err := pqseal.NewIdentity()
sealed, err := identity.Seal(data, peerPublicKey)
data, err := identity.Open(sealed, peerPublicKey)
```

JavaScript, in a browser:

```js
import { load } from "./pqseal.js";

const pqseal = await load();
const identity = pqseal.newIdentity();
const sealed = identity.seal(data, peerPublicKey);
const opened = identity.open(sealedFromPeer, peerPublicKey);
```

The WebAssembly library has the functions of the Go package. It keeps the
private keys in the memory of the page, not in secure hardware. To keep
them, it gives them as bytes that are encrypted with a key from a
passphrase. The file `wasm/README.md` gives its functions and its limits.

Section 5 has the table of all the functions and the sizes. Section 9 has
the errors.

## 1. Requirements

| Library | Requirements |
|---|---|
| Swift | iOS 26 or macOS 26, or later. Swift 6.2 or later. A device with a Secure Enclave. |
| Android | Android 17 (API level 37) or later. A device with KeyMint version 5 or later. Android Gradle plugin 9. JDK 17 or later for the build. |
| Go | Go 1.27 or later. |

On the two device platforms, `PQSeal.isAvailable` tells if the device has the
necessary secure hardware. If the result is false, the functions that use
private keys fail.

In the Swift library, the first call of `PQSeal.isAvailable` makes two test
keys in the Secure Enclave. Thus the first call can be slow. Do not call it
on the main thread when the app starts.

## 2. Add the Swift package

Swift Package Manager reads the manifest at the top of a repository. Thus
the file `Package.swift` at the top of this repository is the manifest of
the library. It is the only manifest, for apps and for the tests.

A release has a binary framework, `PQSeal.xcframework`, with a code
signature. After the first release, the manifest of the branch `main` and
of each version tag gives that framework, and Swift Package Manager does
not compile the sources. The address of the repository is
`https://github.com/eaceto/pq-seal`.

To compile the library from the sources, set the environment variable
`PQSEAL_SOURCE` to `1` for the build tool, for example
`PQSEAL_SOURCE=1 swift build`. For Xcode, start it from a terminal with
that variable. If no release was made, the manifest always compiles the
sources.

### 2.1 From the URL of the repository

In Xcode:

1. Select **File > Add Package Dependencies**.
2. Type the URL of the repository.
3. For the dependency rule, select a version. Before the first release,
   select **Branch** and type `main`.
4. Add the library `PQSeal` to the target of the app.

In a `Package.swift` file:

```swift
dependencies: [
    .package(url: "https://github.com/eaceto/pq-seal.git", from: "1.0.0")
],
targets: [
    .target(
        name: "App",
        dependencies: [.product(name: "PQSeal", package: "pq-seal")]
    )
]
```

The package name in `.product` is the last part of the URL, without `.git`.
Before the first release, use `branch: "main"` as the rule.

Each GitHub release also has the file `PQSeal.xcframework.zip` and its
checksum. An app that does not use Swift Package Manager can add that
framework to its Xcode project.

### 2.2 From a folder

In Xcode:

1. Select **File > Add Package Dependencies**.
2. Select **Add Local**.
3. Select the folder `<repository>`.
4. Add the library `PQSeal` to the target of the app.

In a `Package.swift` file:

```swift
dependencies: [
    .package(name: "PQSeal", path: "../<repository>")
],
targets: [
    .target(
        name: "App",
        dependencies: [.product(name: "PQSeal", package: "PQSeal")]
    )
]
```

### 2.3 Settings of the app

- **Face ID.** If the app makes identities with user presence, add the key
  `NSFaceIDUsageDescription` to the `Info.plist` file. Without this key,
  the system does not let the app use Face ID.
- **Keychain on macOS.** The library keeps the identities in the data
  protection keychain. On macOS, this keychain needs an app with a code
  signature and a keychain entitlement, for example
  `keychain-access-groups`. Without them, `createIdentity` fails with
  `hardwareFailure`. The library does not use a different keychain as a
  replacement. Thus a command-line program without a code signature cannot
  make identities.
- **Keychain on iOS.** No setting is necessary.
- **Text of the system prompt.** To tell the user the reason for the
  approval, set `PQSeal.userPresenceReason` one time, when the app starts.
  The prompt for the passcode or for Touch ID shows this text. The prompt
  for Face ID shows the text of `NSFaceIDUsageDescription`.
- **App extensions.** An app extension cannot use the identities of the
  app, unless they have a keychain access group in common. Add the same
  group to the entitlement `keychain-access-groups` of the app and of the
  extension. Then set `PQSeal.keychainAccessGroup` in each of them when it
  starts, before all other functions of the library:

  ```swift
  PQSeal.userPresenceReason = "Approve to read the location"
  PQSeal.keychainAccessGroup = "<team identifier>.<group>"
  ```

  An identity stays in the access group in which the library made it. If
  you change the group, the library does not find the identities of the
  other group. This setting was not tested with an app extension.

The library has no dependencies. It uses frameworks of the system:
CryptoKit, Security, LocalAuthentication and CryptoTokenKit.

## 3. Add the Android library

There are two methods: the Maven registry of the repository, which has the
releases, and the source folder.

### 3.1 From the Maven registry

Each release sends the library to the Maven registry of the GitHub
repository, with the name `dev.eaceto.libs:pqseal:<version>`. Each file
there has an OpenPGP signature (`.asc`). The fingerprint of the key is
`6FEE 89F3 08A8 3DAA 2409  0ED0 3E2E F6D3 290D 41F1`.

GitHub gives the packages of its Maven registry only to a user with a
token, also for a public repository. Make a personal access token with the
permission `read:packages`. Do not write the token in a file of the
repository of the app.

In the file `settings.gradle.kts` of the app:

```kotlin
dependencyResolutionManagement {
    repositories {
        google()
        mavenCentral()
        maven {
            url = uri("https://maven.pkg.github.com/eaceto/pq-seal")
            credentials {
                username = providers.gradleProperty("gpr.user").orNull
                password = providers.gradleProperty("gpr.token").orNull
            }
        }
    }
}
```

Put `gpr.user` and `gpr.token` in the file `~/.gradle/gradle.properties`.
Then, in the file `build.gradle.kts` of the app module:

```kotlin
dependencies {
    implementation("dev.eaceto.libs:pqseal:1.0.0")
}
```

Each GitHub release also has the files `pqseal-<version>.aar` and
`pqseal-<version>.aar.asc`. The library needs
`org.bouncycastle:bcprov-jdk18on`, which the Maven publication gives
automatically. An app that uses the `.aar` file directly must add that
dependency.

### 3.2 From the source folder

The app includes the folder `kotlin/` as a Gradle build. Gradle then
compiles the library together with the app.

1. In the file `settings.gradle.kts` of the app, add the build of the
   library:

   ```kotlin
   includeBuild("../<repository>/kotlin")
   ```

2. In the file `build.gradle.kts` of the app module, add the dependency.
   It has no version, because the source code is the version.

   ```kotlin
   android {
       compileSdk = 37
       defaultConfig {
           minSdk = 37
       }
   }

   dependencies {
       implementation("dev.eaceto.libs:pqseal")
   }
   ```

3. Tell the build of the library where the Android SDK is. Do one of these
   steps:

   - Set the environment variable `ANDROID_HOME`.
   - Make the file `<repository>/kotlin/local.properties` with the line
     `sdk.dir=<path of the Android SDK>`.

   The file `local.properties` of the app is not sufficient, because the
   library is a different build.

With `includeBuild`, the app must use the same version of the Android
Gradle plugin as the library, which is 9.5.3. Gradle does not permit two
versions in one build. If the app uses a different version, include the
module of the library in the build of the app as an alternative to steps 1
and 2. The module then uses the plugin version of the app:

```kotlin
// settings.gradle.kts
include(":pqseal")
project(":pqseal").projectDir = file("../<repository>/kotlin/pqseal")

// build.gradle.kts of the app module
dependencies {
    implementation(project(":pqseal"))
}
```

The two methods were tested: `includeBuild` with version 9.5.3, and the
module with version 9.3.3.

### 3.3 What the library adds to the app

- The permission `android.permission.USE_BIOMETRIC`.
- One content provider that is not exported. It gives the application
  context to the library when the app starts. Thus there is no setup call.
- One dependency: Bouncy Castle (`org.bouncycastle:bcprov-jdk18on`). The
  build gets it from Maven Central.

A release build with R8 needs no keep rules for the library or for Bouncy
Castle.

### 3.4 Settings of the app

To change a default value, put a resource with the same name in the
resources of the app, for example in `res/values/pqseal.xml`:

```xml
<resources>
    <string name="pqseal_user_presence_title">Confirm your identity</string>
    <string name="pqseal_user_presence_reason">Approve to read the location</string>
    <integer name="pqseal_user_presence_seconds">10</integer>
</resources>
```

| Resource | Default | Function |
|---|---|---|
| `pqseal_user_presence_title` | Confirm your identity | The title of the system prompt for user presence. |
| `pqseal_user_presence_reason` | Empty | The text below the title of the system prompt. It tells the user the reason for the approval. If it is empty, the prompt shows only the title. |
| `pqseal_user_presence_seconds` | 10 | The time for which the private keys work after the user approves, in seconds. The minimum is 5. If the value is less than 5, the library uses 5. |

The library reads `pqseal_user_presence_seconds` when it makes an identity.
An identity keeps the value from that time. A change of the resource has
an effect only on new identities.

### 3.5 Coroutines

The functions that use private keys are `suspend` functions. Call them
from a coroutine. The library does the work on its own background threads,
thus you can call the functions from the main thread. The library does not
add the coroutines library to the app. Add `kotlinx-coroutines-android` or
a lifecycle library if the app does not have one.

## 4. Add the Go package

The module path is `github.com/eaceto/pq-seal/go`. Each release has the
tag `go/v<version>`, and the Go tools find the module with it:

```
go get github.com/eaceto/pq-seal/go@v<version>
```

Before the first release, or to use a local copy, the server uses the
folder `go/`. In the `go.mod` file of the server:

```
go 1.27

require github.com/eaceto/pq-seal/go v0.0.0

replace github.com/eaceto/pq-seal/go => ../<repository>/go
```

These commands make the same changes:

```
go mod edit -go=1.27
go mod edit -require=github.com/eaceto/pq-seal/go@v0.0.0
go mod edit -replace=github.com/eaceto/pq-seal/go=../<repository>/go
```

Then import the package:

```go
import pqseal "github.com/eaceto/pq-seal/go"
```

The name of the package is `pqseal`.

The package has no dependencies. It uses only the Go standard library.

### 4.1 The private key of the server

`identity.PrivateKey()` gives the private keys as 162 bytes without
protection. To keep them in a file, use the wrapped form, which is
encrypted with a key from a passphrase:

```go
// One time: make the identity and write the file.
identity, err := pqseal.NewIdentity()
wrapped, err := identity.WrappedPrivateKey(passphrase)
err = os.WriteFile("server.key", wrapped, 0o600)

// When the server starts.
wrapped, err := os.ReadFile("server.key")
identity, err := pqseal.LoadWrappedIdentity(wrapped, passphrase)
```

- The wrapped form has 213 bytes. The package makes the key with PBKDF2
  (HMAC-SHA-512, 600 000 iterations) and encrypts with AES-256-GCM. One
  call needs approximately 0.3 seconds.
- The protection is only as good as the passphrase. Use a random secret of
  128 bits or more, not a word that a person selects. Keep it in a
  different place than the file, for example in the secret store of the
  deployment.
- `LoadWrappedIdentity` gives `ErrInvalidPassphrase` if the passphrase is
  not correct or the file is damaged. It gives `ErrInvalidPrivateKey` if
  the bytes are not a wrapped private key.
- Do not write the passphrase or the private key to a log.
- To change the keys of the server, make a new identity and register its
  public key on the devices.

### 4.2 A storage for identities

The package `github.com/eaceto/pq-seal/go/storage` keeps identities by
identifier, as the libraries for devices do. Use it when the server has
more than one identity, or when you do not want to write the file
yourself.

```go
import "github.com/eaceto/pq-seal/go/storage"

// One time: make the file.
store, err := storage.CreateFile("identities.pqseal", passphrase)

// When the server starts.
store, err := storage.OpenFile("identities.pqseal", passphrase)

// Make the identity one time, and keep it.
identity, err := store.Load("server")
if errors.Is(err, storage.ErrIdentityNotFound) {
    identity, err = pqseal.NewIdentity()
    if err == nil {
        err = store.Save("server", identity)
    }
}
```

| Function | Result |
|---|---|
| `store.Save(id, identity)` | Keeps the identity. Gives `ErrIdentityExists` if the identifier is in use. |
| `store.Load(id)` | Gives the identity, or `ErrIdentityNotFound`. |
| `store.Delete(id)` | Deletes the identity. Does nothing if it is absent. |
| `store.IDs()` | Gives all the identifiers, in alphabetical sequence. |

The package has two types of storage:

- `storage.NewMemory()` keeps the identities in memory. They are gone
  when the program stops. Use it for tests.
- `storage.CreateFile` and `storage.OpenFile` keep all the identities in
  one file. The full file is encrypted with a key from the passphrase,
  with the same algorithms as the wrapped form of section 4.1.

A storage in memory can give its identities as the bytes of such a file,
for a program that has no file system: `memory.Export(passphrase)` gives
the bytes, and `storage.ImportMemory(data, passphrase)` makes the storage
again. The WebAssembly library uses these functions.

Rules for the file:

- `CreateFile` does not replace a file, and `OpenFile` does not make one.
  Thus an incorrect path gives an error, not an empty storage and a new
  identity.
- `Save` does not replace an identity. To replace one, delete it first.
- The passphrase has the same rules as in section 4.1.
- Only one program can use a file at a time. If two programs write the
  same file, one of the changes is lost.
- Keep a copy of the file. If the file or the passphrase is lost, the
  private keys are lost.
- A file can have 1024 identities. A change writes the full file again
  and needs approximately 0.3 seconds.
- The file does not protect the keys from a person who controls the
  running program. A person who can write the file can put an old copy
  back.

`storage.Storage` is an interface with these four functions. You can write
a different type, for example for a database or for the secret store of
the deployment: use `identity.PrivateKey()` to get the bytes,
`pqseal.LoadIdentity` to make the identity again, and `storage.ValidID` to
examine an identifier. A storage tells where the bytes of the private keys
rest. It is not secure hardware.

## 5. Functions

The three libraries have the same functions. The names follow the rules of
each language.

| Function | Swift and Kotlin | Go |
|---|---|---|
| Make an identity | `PQSeal.createIdentity(id, userPresence)` | `pqseal.NewIdentity()` |
| Get the public key | `PQSeal.publicKey(id)` | `identity.PublicKey()` |
| Delete an identity | `PQSeal.deleteIdentity(id)` | `store.Delete(id)`, with a storage of section 4.2 |
| Get the place of the private keys | `PQSeal.protection(id)` | Not applicable |
| Keep the private key in a file | Not applicable | `identity.WrappedPrivateKey(passphrase)` and `pqseal.LoadWrappedIdentity(wrapped, passphrase)` |
| Keep many identities, each with an identifier | `PQSeal.createIdentity` does this | `store.Save(id, identity)` and `store.Load(id)`, with a storage of section 4.2 |
| Sign | `PQSeal.sign(data, id)` | `identity.Sign(data)` |
| Verify | `PQSeal.verify(signature, data, publicKey)` | `pqseal.Verify(signature, data, publicKey)` |
| Encrypt | `PQSeal.encrypt(data, publicKey)` | `pqseal.Encrypt(data, publicKey)` |
| Decrypt | `PQSeal.decrypt(ciphertext, id)` | `identity.Decrypt(ciphertext)` |
| Seal | `PQSeal.seal(data, id, recipientPublicKey)` | `identity.Seal(data, recipientPublicKey)` |
| Open | `PQSeal.open(sealed, id, senderPublicKey)` | `identity.Open(sealed, senderPublicKey)` |
| Open data from one of many senders | `PQSeal.open(sealed, id, senderPublicKeys)` | `identity.OpenFrom(sealed, senderPublicKeys)` |
| Seal for many recipients | `PQSeal.seal(data, id, recipientPublicKeys)` | `identity.SealMany(data, recipientPublicKeys)` |
| Open a body with a slot | `PQSeal.open(body, slot, id, senderPublicKeys)` | `identity.OpenMany(body, slot, senderPublicKeys)` |
| Give a context (section 8.3) | The parameter `context` of `sign`, `verify`, `seal` and `open` | `pqseal.WithContext(context)` as the last argument |
| Add padding (section 8.4) | The parameter `padding` of `seal` | `pqseal.WithPadding(block)` as the last argument |
| Get the fingerprint of a public key | `PQSeal.fingerprint(publicKey)` | `pqseal.Fingerprint(publicKey)` |
| Examine the format of a public key | `PQSeal.isValidPublicKey(publicKey)` | `pqseal.ValidPublicKey(publicKey)` |
| List the identities | `PQSeal.identities()` | `store.IDs()`, with a storage of section 4.2 |
| Make the texts of the QR codes of a public key | `PQSealQRCode.texts(publicKey)` | `qrcode.Texts(publicKey)` |
| Read a public key from the texts of QR codes | `PQSealQRCode.publicKey(texts)` | `qrcode.PublicKey(texts)` |

In Swift and Kotlin, each function for data has a function for text:
`signText`, `verifyText`, `encryptText`, `decryptText`, `sealText` and
`openText`. They use the UTF-8 bytes of the text. In Go, change the text
into bytes with `[]byte(text)`.

Select the function from this table:

| You want | Use |
|---|---|
| The recipient must know who sent the data, and only the recipient can read it. | `seal` and `open` |
| Only the recipient can read the data. The sender is not important. | `encrypt` and `decrypt` |
| All persons can read the data. They must know who sent it. | `sign` and `verify` |

Sizes:

| Item | Size |
|---|---|
| Public key | 4292 bytes |
| Signature | 4693 bytes |
| Ciphertext from `encrypt` | The data and 1651 bytes |
| Sealed data from `seal` | The data and 6527 bytes: a slot of 1715 bytes, then a body |
| Body for `N` recipients | The data and `4780 + 32 × N` bytes |
| Slot of one recipient | 1715 bytes |
| Context | 255 bytes or less |
| Recipients of one body | 255 or less |
| Fingerprint of a public key | 64 bytes |
| Data for `encrypt` and `seal` | 16 MiB (16 777 216 bytes) or less |

Rules that are the same in the three libraries:

- `encrypt` and `seal` give an error for data of more than 16 MiB.
  `decrypt` and `open` reject a message that is longer than the maximum.
  `sign` and `verify` have no limit.
- A signature is valid only for the full public key of the signer. If one
  byte of the public key is different, `verify` returns false.
- Sealed data is valid only for its sender, for its recipients and for its
  context.
- The sealed data of the releases before 0.0.3 has a different format. A
  library of release 0.0.3 or later does not open it.
- The signer can make many different signatures for the same data. Do not
  use the bytes of a signature as an identifier of a message.

## 6. Identities

An identity has an identifier and four private keys.

- The identifier has 1 to 64 characters. The permitted characters are
  ASCII letters, digits, `.`, `_` and `-`.
- On a device, the private keys stay on that device. You cannot copy them
  and you cannot get them back after you delete the identity. A backup
  does not contain them. A new device needs a new identity.
- The public key is not secret. Send it as bytes. If the transport is
  text, use Base64.
- On Android, the system must keep each Android Keystore key in the secure
  hardware. If it keeps a key in software, `createIdentity` fails with
  `HARDWARE_NOT_AVAILABLE` and makes no identity.
- Before each operation with the private keys, the library compares the
  public key of the identity with the keys in the secure hardware. If they
  are different, the operation fails with `identityInvalid`.
- Only `deleteIdentity` deletes an identity. A function that fails does not
  delete or replace keys. If an identity cannot work again, the functions
  fail with `identityInvalid`, and the identity stays on the device until
  the app deletes it. Section 9.1 tells what to do.

`PQSeal.protection(id)` tells where the device keeps each of the four private
keys. It needs no approval of the user.

| Value | Platform | Place of the key |
|---|---|---|
| `secureEnclave` | Apple | The Secure Enclave. The four keys always have this value. |
| `strongBox` | Android | A StrongBox: a separate secure chip. |
| `trustedEnvironment` | Android | The trusted execution environment of the processor. |
| `softwareWrappedByStrongBox` | Android | The library uses the key in software. The key is in encrypted form, and the key that decrypts it is in a StrongBox. |
| `softwareWrappedByTrustedEnvironment` | Android | The same, with the key that decrypts in the trusted execution environment. |

The Kotlin names are in capital letters, for example `STRONGBOX`. On
Android, the ML-KEM-1024 key always has one of the two last values. The
library asks for a StrongBox for each key when the device has one, and
uses the trusted execution environment for a key that the StrongBox cannot
make. Thus the keys of one identity can have different values.

```kotlin
val protection = PQSeal.protection("device")
// protection.mldsa, protection.ecdsa, protection.mlkem, protection.ecdh
```

The result is what the system reports to the app. A server cannot rely on
it, because an app that is changed can send a different value. If the
server must know the place of the keys, the app needs key attestation,
which is not a part of this library.

### 6.1 User presence

`createIdentity` has the parameter `userPresence`. You cannot change it
after you make the identity.

| Value | Effect |
|---|---|
| `false` (default) | The private keys work after the first unlock of the device, also while the device is locked. Use this value for work in the background. |
| `true` | Each operation with the private keys needs the approval of the user, with biometrics or the device passcode. The device must have a passcode or a screen lock. |

The system shows the prompt. On Android, the app must be in the
foreground, or the operation fails. Thus a background service must use an
identity with `userPresence` set to `false`.

The functions `verify`, `encrypt` and `publicKey` do not use the private
keys. They show no prompt.

The functions `decrypt`, `seal` and `open` examine the format of their
inputs before the system shows the prompt. Thus a message with an incorrect
format does not make the system ask the user. Sealed data with fewer than
6527 bytes has an incorrect format. A message with a correct format and
incorrect content shows the prompt, and then the function fails.

On Android, if the user removes the screen lock, the system deletes the
keys of the identities with user presence. A new screen lock does not bring
them back. Section 9.1 tells what to do. The identities without user
presence stay correct.

### 6.2 Make the identity one time

Make the identity when the app starts for the first time. Later, the
identity exists and you only read its public key.

Swift:

```swift
import PQSeal

func devicePublicKey() async throws -> Data {
    guard PQSeal.isAvailable else {
        throw PQSealError.hardwareNotAvailable
    }
    do {
        return try await PQSeal.createIdentity(id: "device")
    } catch PQSealError.identityExists {
        return try PQSeal.publicKey(id: "device")
    }
}
```

Kotlin:

```kotlin
import dev.eaceto.libs.pqseal.PQSeal
import dev.eaceto.libs.pqseal.PQSealError
import dev.eaceto.libs.pqseal.PQSealException

suspend fun devicePublicKey(): ByteArray {
    if (!PQSeal.isAvailable) {
        throw PQSealException(PQSealError.HARDWARE_NOT_AVAILABLE)
    }
    return try {
        PQSeal.createIdentity(id = "device")
    } catch (e: PQSealException) {
        if (e.error != PQSealError.IDENTITY_EXISTS) throw e
        PQSeal.publicKey(id = "device")
    }
}
```

Go. The server keeps its private key in a file or in a secret store. The
private key has 162 bytes. These bytes are secret.

```go
func loadOrCreate(path string) (*pqseal.Identity, error) {
    privateKey, err := os.ReadFile(path)
    if errors.Is(err, os.ErrNotExist) {
        identity, err := pqseal.NewIdentity()
        if err != nil {
            return nil, err
        }
        return identity, os.WriteFile(path, identity.PrivateKey(), 0o600)
    }
    if err != nil {
        return nil, err
    }
    return pqseal.LoadIdentity(privateKey)
}
```

### 6.3 Private keys on Android

The private keys for ML-DSA-87, ECDSA and ECDH are in the Android Keystore.
They cannot go out of the secure hardware.

The library asks for a StrongBox for each key when the device has one. If
the StrongBox cannot make a key of that type, the library makes the key in
the trusted execution environment. A StrongBox is slower than the trusted
execution environment. `verify` and `encrypt` use no private key, thus
their time does not change.

The Android Keystore has no ML-KEM. Thus the library does ML-KEM-1024 in
software. It keeps the ML-KEM private key in encrypted form in the private
storage of the app. The AES-256 key that decrypts it is in the Android
Keystore. For each decryption, the library decrypts the ML-KEM private key,
uses it and erases its copy. During this time, the ML-KEM private key is in
the memory of the app, without the protection of the secure hardware. The
library cannot erase the copies that the runtime or Bouncy Castle can make.

The library makes the AES-256 key in software when it makes the identity.
It encrypts the ML-KEM private key, then puts the AES-256 key in the
Android Keystore with the permission to decrypt only. The file
`spec/format.md`, section 6.2, gives the reasons for this design.

After each decryption of the ML-KEM private key, the library makes sure
that it agrees with the public key of the identity. If not, the operation
fails with `IDENTITY_INVALID`.

An attacker who reads the ML-KEM private key from the memory cannot decrypt
data with this key only. The attacker also needs the ECDH operation of the
secure hardware. The ECDH private key stays in the secure hardware, but an
attacker who controls the app can tell the secure hardware to do the
operation.

## 7. Exchange of public keys

The library does not exchange public keys and does not tell you who owns a
public key. The app does this work.

1. Each device sends the public key of its identity to the server.
2. The server sends its public key to each device.
3. The server keeps the public key of each device together with the
   account of the user.

A function accepts each public key that has a correct format. Thus make
sure that a public key comes from the correct owner before you use it. For
example, send the public keys through a connection that authenticates the
two sides.

When a public key arrives, examine its format with `isValidPublicKey`
before you keep it.

A public key has 4292 bytes. This is too large for one QR code, which
holds a maximum of 2953 bytes. There are two procedures.

**Four QR codes.** The type `PQSealQRCode` changes a public key into four
texts, and four texts into a public key. Go has the same functions in the
package `github.com/eaceto/pq-seal/go/qrcode`. This procedure needs no
network.

```swift
let texts = try PQSealQRCode.texts(publicKey: publicKey)      // 4 texts
let peerPublicKey = try PQSealQRCode.publicKey(texts: scanned)
```

```kotlin
val texts = PQSealQRCode.texts(publicKey)                     // 4 texts
val peerPublicKey = PQSealQRCode.publicKey(scanned)
```

```go
texts, err := qrcode.Texts(publicKey)                         // 4 texts
peerPublicKey, err := qrcode.PublicKey(scanned)
```

1. The first device makes one QR code from each text, and shows the four
   QR codes, one after the other. Each text has 1637 characters. Make the
   QR code in the alphanumeric mode, with the text as it is.
2. The second device reads the four QR codes, in each sequence, and gives
   the four texts to `publicKey`.
3. If a text is absent, is from a different public key or has an error,
   the function gives the error `invalidPublicKey`.

The library makes and reads the texts. The app makes and reads the images
of the QR codes.

**One QR code and the network.** `fingerprint` gives the SHA-512 hash of a
public key, which has 64 bytes.

1. The first device shows a QR code with its fingerprint, and with its
   address in the local network.
2. The second device reads the QR code, and gets the public key from that
   address.
3. The second device calculates the fingerprint of the public key that it
   got. If it is not equal to the fingerprint from the QR code, the
   second device discards the public key.

The QR code is the trusted path: a person sees which device shows it. The
network is not trusted, and the comparison of step 3 makes this safe. Do
not compare only a part of the fingerprint.

- Do not trust a public key only because it comes together with a message.
- If an attacker can replace the public key of a recipient, the attacker
  can read the data for that recipient. If an attacker can replace the
  public key of a sender, the attacker can send data as that sender.

### 7.1 Register a public key

When the server gets a public key for an account, the server must make
sure of two things:

- The person who sends the public key is the owner of the account. The
  library cannot do this. Use the login of the account.
- The sender has the private keys of this public key. Use the procedure
  that follows.

1. The device sends its public key to the server.
2. The server makes a challenge. The challenge is a text of five lines:
   the operation (`registration`), the name of the service, the identifier
   of the account, the time when the challenge expires, and 32 random bytes
   as hexadecimal text. The time is the number of seconds from the start
   of 1970 (UTC). The server seals the challenge for the new public key
   and sends it.
3. The device opens the challenge with the public key of the server. The
   device makes sure that the operation, the service and the account are
   correct. Then it seals the same bytes for the server and sends them.
4. The server opens the answer with the new public key and compares it
   with the challenge. If they are equal, and the challenge did not
   expire, the server keeps the public key for the account.

The server must obey these rules:

- Make new random bytes for each challenge.
- Keep the challenge together with the account and the new public key.
- Accept an answer only before the time in the challenge. Use a short
  time, for example 2 minutes.
- Accept a challenge one time only. Then discard it.

The server examines the time. The device does not, because the clock of a
device can be incorrect. A field must not contain a line break.

The server:

```go
random := make([]byte, 32)
rand.Read(random)
expires := time.Now().Add(2 * time.Minute)
challenge := []byte(strings.Join([]string{
    "registration",
    "locations.example",
    accountID,
    strconv.FormatInt(expires.Unix(), 10),
    hex.EncodeToString(random),
}, "\n"))
sealed, err := server.Seal(challenge, newPublicKey)
// Keep the challenge for the account. Send the sealed challenge to the
// device and get the answer.

opened, err := server.Open(answer, newPublicKey)
if err != nil || !time.Now().Before(expires) ||
    subtle.ConstantTimeCompare(opened, challenge) != 1 {
    // Do not keep the public key.
}
// Discard the challenge. Do not accept it a second time.
```

The device, in Swift:

```swift
let challenge = try await PQSeal.openText(
    sealed, id: "device", senderPublicKey: serverPublicKey)
let fields = challenge.components(separatedBy: "\n")
guard fields.count == 5,
      fields[0] == "registration",
      fields[1] == "locations.example",
      fields[2] == accountID
else {
    throw RegistrationError.incorrectChallenge
}
let answer = try await PQSeal.sealText(
    challenge, id: "device", recipientPublicKey: serverPublicKey)
```

The device, in Kotlin:

```kotlin
val challenge = PQSeal.openText(
    sealed, id = "device", senderPublicKey = serverPublicKey)
val fields = challenge.split("\n")
check(
    fields.size == 5 &&
        fields[0] == "registration" &&
        fields[1] == "locations.example" &&
        fields[2] == accountId,
) { "Incorrect challenge" }
val answer = PQSeal.sealText(
    challenge, id = "device", recipientPublicKey = serverPublicKey)
```

`RegistrationError` is a type of the app. The device must have the public
key of the server before this procedure. Put it in the app, or get it
through a connection that authenticates the server.

`seal` puts the two public keys in the signed message. Thus an answer from
a different public key, or an answer for a different server key, is not
valid. The procedure shows that the device can use the private keys. It
does not show that the private keys are in secure hardware.

To replace or to remove a public key, the server must make sure again that
the request comes from the owner of the account.

## 8. Send and receive data

This example is the flow of a location: a device sends it to the server,
and the server sends it to a second device.

A device seals the location for the server.

Swift:

```swift
let sealed = try await PQSeal.sealText(
    "52.37, 4.89", id: "device", recipientPublicKey: serverPublicKey)
```

Kotlin:

```kotlin
val sealed = PQSeal.sealText(
    "52.37, 4.89", id = "device", recipientPublicKey = serverPublicKey)
```

The server opens the sealed data with the public key of the device that
sent it. Then the server seals the location for the second device.

```go
location, err := server.Open(sealed, firstDevicePublicKey)
switch {
case errors.Is(err, pqseal.ErrInvalidSignature):
    // The data did not come from this device. Discard it.
    return err
case err != nil:
    return err
}

forSecondDevice, err := server.Seal(location, secondDevicePublicKey)
```

The second device opens the sealed data with the public key of the server.

Swift:

```swift
let location = try await PQSeal.openText(
    sealed, id: "device", senderPublicKey: serverPublicKey)
```

Kotlin:

```kotlin
val location = PQSeal.openText(
    sealed, id = "device", senderPublicKey = serverPublicKey)
```

If the data can come from more than one sender, give `open` the list of
their public keys. Sealed data contains the fingerprint of its sender, in
its encrypted part. The function decrypts one time, finds the sender in
the list, verifies the signature, and returns the data together with the
public key of the sender. If the sender is not in the list, the error is
`invalidSignature`.

Notes about this flow:

- The second device knows that the data came from the server. It does not
  know which device made the location. If this is necessary, the server
  must put the name of the first device in the data.
- The server reads the location. If the server must not read it, the first
  device seals the data directly for the second device, and the server
  only moves the bytes. Then each device needs the public keys of the
  other devices.
- The library does not prevent a replay. A person who records sealed data
  can send the same bytes again later, and `open` accepts them. Put a time
  or a counter in the data, and let the receiver examine it.
- If the app has more than one type of message, give each type its own
  context (section 8.3). Then data of one type is not valid as data of a
  different type.
- The server must give one general error to a device when `Open` or
  `Decrypt` fails. It must not tell the cause to a remote caller. The
  server can write the cause to its own log.
- The size of the data is not secret: sealed data has 6527 bytes more than
  the data. If the size is secret, give `seal` a padding (section 8.4).
- There is no forward secrecy. An attacker who records the sealed data and
  later gets the private keys of the recipient can read all of it. If this
  is not acceptable, make a new identity at regular intervals, register its
  public key and delete the old identity.

### 8.1 Sign, verify, encrypt and decrypt

Swift:

```swift
let signature = try await PQSeal.sign(data, id: "device")
let isCorrect = PQSeal.verify(signature, data: data, publicKey: publicKey)

let ciphertext = try PQSeal.encrypt(data, publicKey: publicKey)
let plain = try await PQSeal.decrypt(ciphertext, id: "device")
```

Kotlin:

```kotlin
val signature = PQSeal.sign(data, id = "device")
val isCorrect = PQSeal.verify(signature, data, publicKey)

val ciphertext = PQSeal.encrypt(data, publicKey)
val plain = PQSeal.decrypt(ciphertext, id = "device")
```

Go:

```go
signature, err := identity.Sign(data)
isCorrect := pqseal.Verify(signature, data, publicKey)

ciphertext, err := pqseal.Encrypt(data, publicKey)
plain, err := identity.Decrypt(ciphertext)
```

### 8.2 One message for many recipients

When a sender sends the same data to more than one recipient, seal it one
time for the list of their public keys. The sender makes one signature
for all the recipients, and the data is encrypted one time.

The result is one body and one slot for each recipient, in the sequence of
the list. A slot has 1715 bytes. A recipient needs the body and its own
slot.

Swift:

```swift
let (body, slots) = try await PQSeal.seal(
    data, id: "device", recipientPublicKeys: [firstPublicKey, secondPublicKey])

// The second recipient:
let (data, sender) = try await PQSeal.open(
    body: body, slot: slots[1], id: "device", senderPublicKeys: [senderPublicKey])
```

Kotlin:

```kotlin
val sealed = PQSeal.seal(
    data, id = "device", recipientPublicKeys = listOf(firstPublicKey, secondPublicKey))

// The second recipient:
val opened = PQSeal.open(
    sealed.body, sealed.slots[1], id = "device", senderPublicKeys = listOf(senderPublicKey))
```

Go:

```go
body, slots, err := identity.SealMany(data, [][]byte{firstPublicKey, secondPublicKey})

// The second recipient:
data, sender, err := second.OpenMany(body, slots[1], [][]byte{senderPublicKey})
```

The app selects how to send the parts:

- Send the body one time and each slot to its recipient. This gives the
  smallest quantity of data: for 4 recipients and 500 bytes of data, 12 268
  bytes, and not 28 108 bytes for 4 calls of `seal`. A server that keeps
  the data must keep the body until the last recipient has it.
- Put each slot before the body. The result is sealed data, and the
  recipient opens it with the usual `open`. The sender then sends the body
  one time for each recipient, but it makes only one signature.

Notes:

- Keep each slot together with its body and with the recipient that it is
  for. A slot does not tell its body or its recipient.
- A recipient sees the number of recipients. It does not see who they are.
- A recipient cannot change the data for the other recipients, and it
  cannot give the data to a different person as data that the sender made
  for that person. `open` then gives `invalidSignature`.
- The list can have 255 public keys or less.

### 8.3 Context

An identity that signs or seals data for more than one purpose must keep
the purposes apart. If not, a person can take data that the identity made
for one purpose and use it for a different purpose.

A context does this. It is a short sequence of bytes that names the
purpose, for example `example.org/devices/1`. `sign`, `verify`, `seal` and
`open` accept it. The signature includes the context, and the result does
not contain it: the two parties must use the same value. `verify` and
`open` are correct only with the same context.

Swift:

```swift
let context = Data("example.org/devices/1".utf8)
let signature = try await PQSeal.sign(data, id: "server", context: context)
let isCorrect = PQSeal.verify(signature, data: data, publicKey: publicKey, context: context)
```

Kotlin:

```kotlin
val context = "example.org/devices/1".toByteArray()
val signature = PQSeal.sign(data, id = "server", context = context)
val isCorrect = PQSeal.verify(signature, data, publicKey, context = context)
```

Go:

```go
context := pqseal.WithContext([]byte("example.org/devices/1"))
signature, err := identity.Sign(data, context)
isCorrect := pqseal.Verify(signature, data, publicKey, context)
```

- Use a different context for each type of signed document and for each
  type of sealed message. Put a version number in the context.
- A context has 255 bytes or less. An empty context is the same as no
  context.
- `encrypt` and `decrypt` have no context, because a ciphertext has no
  sender.
- A context does not prevent a replay.

### 8.4 Padding

Sealed data shows the size of the data. If the size tells something about
the data, for example the type of a message, give `seal` a padding: the
size of a block in bytes. `seal` adds zero bytes to the data until the
size is a multiple of the block. `open` removes them.

```swift
let sealed = try await PQSeal.seal(data, id: "device", recipientPublicKey: key, padding: 256)
```

```kotlin
val sealed = PQSeal.seal(data, id = "device", recipientPublicKey = key, padding = 256)
```

```go
sealed, err := identity.Seal(data, key, pqseal.WithPadding(256))
```

With a block of 256 bytes, data of 0 to 256 bytes gives sealed data of the
same size, and data of 257 to 512 bytes gives the next size. Select a
block that is larger than most messages of the app. The receiver does not
need the size of the block.

The padding is inside the encryption and inside the signature. The data
and the padding together have 16 MiB or less.

## 9. Errors

In Swift, the functions throw a `PQSealError` value. In Kotlin, the
functions throw `PQSealException`, and its property `error` gives a
`PQSealError` value. The Kotlin names use capital letters, for example
`IDENTITY_NOT_FOUND`.

| Error | Cause | What to do |
|---|---|---|
| `hardwareNotAvailable` | The device does not have the necessary secure hardware. | The app cannot use the library on this device. |
| `deviceLockNotSet` | You asked for user presence, and the device has no passcode or screen lock. | Tell the user to set one. |
| `invalidId` | The identifier is not permitted. | Correct the identifier. |
| `identityExists` | An identity has this identifier. | Read its public key, or delete it first. |
| `identityNotFound` | No identity has this identifier. | Make the identity. |
| `identityLocked` | The device was not unlocked after it started. | Try again after the user unlocks the device. |
| `identityInvalid` | The identity cannot work again on this device. A private key is absent or permanently not valid, or the data of the identity is damaged. | Delete the identity, make a new one and register the new public key. See section 9.1. |
| `userAuthenticationFailed` | The user did not approve, or the system could not show the prompt. | Try again when the user is ready. On Android, make sure that the app is in the foreground. |
| `invalidPublicKey` | The public key has an incorrect format. | Get the public key again. |
| `dataTooLarge` | The data for `encrypt` or `seal` has more than 16 MiB. | Divide the data into parts, or use a different method for large files. |
| `invalidCiphertext` | The decryption failed. The data is damaged, it is too long, or it is for a different identity. | Discard the data. |
| `invalidSignature` | The sealed data did not come from the expected sender. | Discard the data. |
| `invalidText` | The decrypted data is not UTF-8 text. | Use the function for data. |
| `hardwareFailure` | The secure hardware or the storage gave an error, and the library does not know if the cause is permanent. | Try again later. See section 9.1. |

When a function has more than one incorrect input, the libraries examine
the inputs in this sequence: the identifier, the public key, the size or
the format of the data, the identity, and then the content of the data.

`verify` does not throw. It returns false for an incorrect signature and
for a public key with an incorrect format.

The Go package returns these errors. Compare them with `errors.Is`.

| Error | Cause |
|---|---|
| `pqseal.ErrInvalidPublicKey` | The public key has an incorrect format. |
| `pqseal.ErrInvalidPrivateKey` | The private key has an incorrect format. |
| `pqseal.ErrDataTooLarge` | The data for `Encrypt` or `Seal` has more than `pqseal.MaxDataSize` bytes. |
| `pqseal.ErrInvalidCiphertext` | The decryption failed. |
| `pqseal.ErrInvalidSignature` | The sealed data did not come from the expected sender. |

### 9.1 Errors of an identity

Four errors tell that an operation with the private keys did not work.
They need different actions.

| Error | Does the cause go away? | Action |
|---|---|---|
| `userAuthenticationFailed` | Yes | Do the operation again when the user is ready. |
| `identityLocked` | Yes | Do the operation again after the user unlocks the device. |
| `hardwareFailure` | Not known | Do the operation again later. Do not delete the identity automatically. |
| `identityInvalid` | No | Delete the identity, make a new one and register the new public key. |

The library never deletes an identity and never makes new keys for it.
Thus an error does not destroy keys that can work again later. Nobody can
decrypt the old data for an identity after the app deletes it.

The library gives `identityInvalid` only if it knows that the cause is
permanent:

- The data that the library keeps for the identity is damaged.
- The public key that the library keeps is not the public key of the keys
  in the secure hardware.
- On Apple platforms, the Secure Enclave tells that the data of a key is
  damaged when the library gives the key to it.
- On Android, a key of the identity is not in the Android Keystore, or the
  system tells that the key is permanently not valid. This occurs when the
  user removes the screen lock, for the identities with user presence.
- On Android, the encrypted ML-KEM private key is damaged, or it does not
  agree with the public key of the identity.

Causes of `hardwareFailure`:

- On macOS, the app has no code signature or no keychain entitlement. See
  section 2.3.
- The secure hardware or the storage gave an error that the library does
  not know. The cause can be temporary. If the error stays after the
  device starts again, the identity is possibly damaged. Then the app can
  decide to delete it and to make a new one.

The effect of a removed passcode on the identities with user presence was
not tested on Apple platforms.

To replace an identity that is not valid, in Swift:

```swift
do {
    sealed = try await PQSeal.seal(data, id: "device", recipientPublicKey: serverPublicKey)
} catch PQSealError.identityInvalid {
    try PQSeal.deleteIdentity(id: "device")
    let publicKey = try await PQSeal.createIdentity(id: "device")
    // Register the new public key (section 7.1). Then seal the data again.
}
```

In Kotlin:

```kotlin
try {
    sealed = PQSeal.seal(data, id = "device", recipientPublicKey = serverPublicKey)
} catch (e: PQSealException) {
    if (e.error != PQSealError.IDENTITY_INVALID) throw e
    PQSeal.deleteIdentity(id = "device")
    val publicKey = PQSeal.createIdentity(id = "device")
    // Register the new public key (section 7.1). Then seal the data again.
}
```

The server has the old public key until the app registers the new one.
Data that a different device sealed or encrypted for the old public key
cannot be read.

## 10. Limits

- Each function keeps the full data in memory, and `encrypt` and `seal`
  accept 16 MiB or less. Do not use the functions for large files.
- A library of release 0.0.3 or later does not open the sealed data of
  the earlier releases. Update all the parties together.
- An identity is for one device. The library has no function to move an
  identity or to replace its keys.
- On Android, ML-KEM-1024 is in software. Section 6.3 tells how the
  library protects its private key.
- The file `spec/format.md`, section 12, gives all the limits of the
  security.
