# PQ-Seal for a browser

This folder has the WebAssembly library of PQ-Seal. It is the Go package
`pqseal` as a WebAssembly program, with a JavaScript module that has the
API. An application uses the module and needs no other code between the
two.

The byte formats are the formats of `spec/format.md`. Data from this
library is correct for the Go package, the Swift library and the Kotlin
library.

## Get the library

Each release has the package `@eaceto/pq-seal` in the npm registry of
GitHub, and the same package as the file `eaceto-pq-seal-<version>.tgz` in
the GitHub release.

The npm registry of GitHub gives a package only to a user with a token,
also for a public repository. Put these lines in the file `.npmrc` of the
application, and set the environment variable to a GitHub token with the
permission `read:packages`:

```
@eaceto:registry=https://npm.pkg.github.com
//npm.pkg.github.com/:_authToken=${GITHUB_TOKEN}
```

```
npm install @eaceto/pq-seal
```

Without a token, get the file of the release:

```
npm install https://github.com/eaceto/pq-seal/releases/download/v<version>/eaceto-pq-seal-<version>.tgz
```

```js
import { load } from "@eaceto/pq-seal";
```

A tool that puts the modules of an application together must also copy
the file `pqseal.wasm`. If it does not, give its address to `load`.

## Build

```
scripts/build-wasm.sh
```

The command writes the files to `build/wasm`. Put the four files
`pqseal.js`, `pqseal.d.ts`, `pqseal.wasm` and `wasm_exec.js` in the same
folder of the application. The file `wasm_exec.js` comes from the Go
release that made `pqseal.wasm`: always use the two files of the same
build.

The server must give `pqseal.wasm` with the content type
`application/wasm`. The file has approximately 5 MB, and 1 MB to 1.4 MB
with compression.

## Use

```js
import { load } from "./pqseal.js";

const pqseal = await load();

const identity = pqseal.newIdentity();
const publicKey = identity.publicKey();

const context = new TextEncoder().encode("example.org/position/1");
const sealed = identity.seal(data, peerPublicKey, { context, padding: 256 });
const opened = identity.open(sealedFromPeer, peerPublicKey, { context });

// One message for many recipients.
const { body, slots } = identity.sealMany(data, [firstPublicKey, secondPublicKey]);
const { data: received, senderPublicKey } = identity.openMany(body, slot, [peerPublicKey]);
```

All byte values are `Uint8Array`. An error is a `PQSealError`, and its
field `code` has the name of the error: `invalidPublicKey`,
`invalidPrivateKey`, `invalidCiphertext`, `invalidSignature`,
`dataTooLarge`, `invalidPassphrase` or `identityReleased`. A storage has
more errors.

| Function | Use |
|---|---|
| `load(source)` | Starts the program. Call it one time. |
| `pqseal.newIdentity()` | Makes an identity |
| `pqseal.loadIdentity(privateKey)` | Makes an identity from its private key |
| `pqseal.loadWrappedIdentity(wrapped, passphrase)` | Makes an identity from its encrypted private key |
| `identity.publicKey()`, `identity.privateKey()`, `identity.wrappedPrivateKey(passphrase)` | The keys of an identity |
| `identity.sign(data, options)`, `pqseal.verify(signature, data, publicKey, options)` | Signature |
| `pqseal.encrypt(data, publicKey)`, `identity.decrypt(ciphertext)` | Encryption with no sender |
| `identity.seal(data, recipientPublicKey, options)`, `identity.open(sealed, senderPublicKey, options)` | Sealed data |
| `identity.openFrom(sealed, senderPublicKeys, options)` | Sealed data from one of many senders |
| `identity.sealMany(data, recipientPublicKeys, options)`, `identity.openMany(body, slot, senderPublicKeys, options)` | One message for many recipients |
| `pqseal.fingerprint(publicKey)`, `pqseal.isValidPublicKey(publicKey)` | Public keys |
| `pqseal.qrCodeTexts(publicKey)`, `pqseal.qrCodePublicKey(texts)` | A public key in four QR codes |
| `pqseal.newStorage()`, `pqseal.importStorage(exported, passphrase)` | A storage for identities |
| `storage.save(id, identity)`, `storage.load(id)`, `storage.delete(id)`, `storage.ids()` | The identities of a storage, by identifier |
| `storage.export(passphrase)` | All the identities of a storage as encrypted bytes |
| `identity.release()`, `storage.release()` | Erases the identity or the storage from the memory of the program |

The options are `context` (a `Uint8Array` of 255 bytes or less) and, for
`seal` and `sealMany`, `padding` (the size of a block in bytes).

## Keep the identities

The private keys are in the memory of the page, and they are gone when the
page closes. To keep them, the application gets them as bytes that are
encrypted with a key from a passphrase, and puts these bytes in a place
outside of the page: a file of the user, a server, or the storage of the
browser.

For one identity, use the wrapped private key (213 bytes):

```js
const wrapped = identity.wrappedPrivateKey(passphrase);
// Later:
const identity = pqseal.loadWrappedIdentity(wrapped, passphrase);
```

For more than one identity, use a storage. It keeps identities by
identifier, as the other libraries do:

```js
const storage = pqseal.newStorage();
storage.save("device", pqseal.newIdentity());

// Give the encrypted bytes to the user as a file.
const exported = storage.export(passphrase);
const link = document.createElement("a");
link.href = URL.createObjectURL(new Blob([exported]));
link.download = "identities.pqseal";
link.click();

// Later: restore from the file that the user selects.
const bytes = new Uint8Array(await file.arrayBuffer());
const restored = pqseal.importStorage(bytes, passphrase);
const identity = restored.load("device");
```

- The exported bytes have the format of the file of identities of the Go
  package (`spec/format.md`, section 6.6). The Go function
  `storage.OpenFile` reads them, and `importStorage` reads a file that the
  Go package made.
- The key comes from the passphrase with PBKDF2 (HMAC-SHA-512, 600 000
  iterations), and the encryption is AES-256-GCM. A person without the
  passphrase cannot read or change the identities. The protection is only
  as strong as the passphrase.
- `export`, `importStorage`, `wrappedPrivateKey` and `loadWrappedIdentity`
  need approximately 2 seconds each in WebAssembly.
- A storage is a copy in memory. A change does not write the exported
  bytes again: call `export` after each change, and keep the new bytes.
- If the bytes or the passphrase are lost, the private keys are lost.
- Errors of a storage: `invalidId`, `identityExists`, `identityNotFound`,
  `invalidFile`, `tooManyIdentities` and `storageReleased`.

## Limits

Read these limits before you use the library in an application.

- **The private keys are in the memory of the page.** A browser has no
  secure hardware for these algorithms. A script that runs in the page can
  use the keys, and it can read them. This is different from the Swift
  library and the Kotlin library, which keep the keys in secure hardware.
- **The application keeps the encrypted bytes.** The library does not
  write to the storage of the browser or to a file. See the section "Keep
  the identities".
- **The functions are synchronous.** The functions that derive a key from
  a passphrase are slow. Use the library in a Web Worker if the page must
  stay responsive.
- **The memory is not erased with certainty.** The program erases its
  copies of secrets where it can. The Go runtime and JavaScript can keep
  other copies.
- **No constant time.** The time of an operation in WebAssembly can depend
  on secret values more than in a native library.
- The program needs `WebAssembly`, `FinalizationRegistry` and
  `crypto.getRandomValues`. Current browsers and Node.js 22 or later have
  them.

## Tests

```
scripts/build-wasm.sh
node --test wasm/test/pqseal.test.mjs
```

The tests use the test vectors of `spec/vectors`.
