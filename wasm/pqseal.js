// PQ-Seal for a browser and for Node.js.
//
// This module starts the program pqseal.wasm, which is the Go package
// pqseal, and gives its functions to JavaScript. The byte formats are the
// formats of spec/format.md. Thus data from this module is correct for the
// Go package, the Swift library and the Kotlin library.
//
// The private keys of an identity are in the memory of the page. A browser
// has no secure hardware for these algorithms. See the file README.md of
// this folder for the limits.
//
//   import { load } from "./pqseal.js";
//   const pqseal = await load();
//   const identity = pqseal.newIdentity();
//   const sealed = identity.seal(data, recipientPublicKey);

import "./wasm_exec.js";

/** An error of PQ-Seal. The field `code` has the name of the error. */
export class PQSealError extends Error {
  constructor(code) {
    super("pqseal: " + code);
    this.name = "PQSealError";
    this.code = code;
  }
}

const empty = new Uint8Array(0);

function bytes(value, name) {
  if (value instanceof Uint8Array) return value;
  if (value instanceof ArrayBuffer) return new Uint8Array(value);
  throw new TypeError(name + " must be a Uint8Array");
}

function list(values, name) {
  if (!Array.isArray(values)) throw new TypeError(name + " must be an array");
  return values.map((value) => bytes(value, name));
}

function context(options) {
  const value = options?.context;
  return value === undefined ? empty : bytes(value, "context");
}

function padding(options) {
  const value = options?.padding ?? 0;
  if (!Number.isInteger(value)) throw new TypeError("padding must be an integer");
  // The program reads the value as an integer of 32 bits.
  if (value < 0 || value > 0x7fffffff) throw new PQSealError("dataTooLarge");
  return value;
}

function text(value, name) {
  if (typeof value !== "string") throw new TypeError(name + " must be a string");
  return value;
}

// Calls a function of the program and gives its value or its error.
function call(api, name, ...args) {
  const result = api[name](...args);
  if (result.error !== undefined) throw new PQSealError(result.error);
  return result.value;
}

/**
 * An identity: four private keys in the memory of the page.
 *
 * Make an identity with the functions of the object that `load` gives.
 */
export class Identity {
  #api;
  #handle;

  /** @hideconstructor */
  constructor(api, handle, registry) {
    this.#api = api;
    this.#handle = handle;
    registry.register(this, handle, this);
    this.release = () => {
      registry.unregister(this);
      api.release(handle);
    };
  }

  // The number of the identity in the program, for a Storage.
  static handle(identity) {
    if (!(identity instanceof Identity)) throw new TypeError("identity must be an Identity");
    return identity.#handle;
  }

  /** The public key. Give it to the other parties. */
  publicKey() {
    return call(this.#api, "publicKey", this.#handle);
  }

  /** The private keys as bytes. These bytes are secret. */
  privateKey() {
    return call(this.#api, "privateKey", this.#handle);
  }

  /** The private keys, encrypted with a key from the passphrase. This function is slow. */
  wrappedPrivateKey(passphrase) {
    return call(this.#api, "wrappedPrivateKey", this.#handle, text(passphrase, "passphrase"));
  }

  /** Signs the data. Options: `context`. */
  sign(data, options) {
    return call(this.#api, "sign", this.#handle, bytes(data, "data"), context(options));
  }

  /** Decrypts a ciphertext from `encrypt`. */
  decrypt(ciphertext) {
    return call(this.#api, "decrypt", this.#handle, bytes(ciphertext, "ciphertext"));
  }

  /** Signs the data and encrypts it for one recipient. Options: `context`, `padding`. */
  seal(data, recipientPublicKey, options) {
    return call(this.#api, "seal", this.#handle, bytes(data, "data"),
      bytes(recipientPublicKey, "recipientPublicKey"), context(options), padding(options));
  }

  /**
   * Signs the data one time and encrypts it one time for a list of
   * recipients. Gives `{ body, slots }`, with one slot for each recipient.
   * Options: `context`, `padding`.
   */
  sealMany(data, recipientPublicKeys, options) {
    return call(this.#api, "sealMany", this.#handle, bytes(data, "data"),
      list(recipientPublicKeys, "recipientPublicKeys"), context(options), padding(options));
  }

  /** Opens sealed data from the sender and gives the data. Options: `context`. */
  open(sealed, senderPublicKey, options) {
    return this.openFrom(sealed, [senderPublicKey], options).data;
  }

  /** Opens sealed data from one of the senders. Gives `{ data, senderPublicKey }`. Options: `context`. */
  openFrom(sealed, senderPublicKeys, options) {
    return call(this.#api, "openFrom", this.#handle, bytes(sealed, "sealed"),
      list(senderPublicKeys, "senderPublicKeys"), context(options));
  }

  /** Opens a body with the slot of this identity. Gives `{ data, senderPublicKey }`. Options: `context`. */
  openMany(body, slot, senderPublicKeys, options) {
    return call(this.#api, "openMany", this.#handle, bytes(body, "body"), bytes(slot, "slot"),
      list(senderPublicKeys, "senderPublicKeys"), context(options));
  }
}

/**
 * A storage keeps identities by identifier, in the memory of the page.
 *
 * `export` gives all the identities as bytes, encrypted with a key from a
 * passphrase. Keep these bytes outside of the page, for example in a file
 * or on a server. `importStorage` makes the storage again from them. The
 * bytes have the format of the file of identities of the Go package.
 */
export class Storage {
  #api;
  #handle;
  #identity;

  /** @hideconstructor */
  constructor(api, handle, registry, identity) {
    this.#api = api;
    this.#handle = handle;
    this.#identity = identity;
    registry.register(this, handle, this);
    this.release = () => {
      registry.unregister(this);
      api.releaseStorage(handle);
    };
  }

  /** Keeps the identity with the identifier. It does not replace an identity. */
  save(id, identity) {
    call(this.#api, "storageSave", this.#handle, text(id, "id"), Identity.handle(identity));
  }

  /** Gives the identity with the identifier. */
  load(id) {
    return this.#identity(call(this.#api, "storageLoad", this.#handle, text(id, "id")));
  }

  /** Deletes the identity with the identifier. It does nothing if the identity is absent. */
  delete(id) {
    call(this.#api, "storageDelete", this.#handle, text(id, "id"));
  }

  /** The identifiers of all the identities, in alphabetical sequence. */
  ids() {
    return Array.from(call(this.#api, "storageIds", this.#handle));
  }

  /** All the identities as bytes, encrypted with a key from the passphrase. This function is slow. */
  export(passphrase) {
    return call(this.#api, "storageExport", this.#handle, text(passphrase, "passphrase"));
  }
}

async function compile(source) {
  if (source instanceof WebAssembly.Module) return source;
  if (source instanceof ArrayBuffer || ArrayBuffer.isView(source)) return WebAssembly.compile(source);
  const url = source instanceof URL ? source : new URL(source, import.meta.url);
  if (url.protocol === "file:") {
    // Node.js does not get a file with fetch.
    const { readFile } = await import("node:fs/promises");
    return WebAssembly.compile(await readFile(url));
  }
  const response = await fetch(url);
  if (!response.ok) throw new Error("pqseal: cannot get " + url + ": " + response.status);
  return WebAssembly.compileStreaming
    ? WebAssembly.compileStreaming(response)
    : WebAssembly.compile(await response.arrayBuffer());
}

/**
 * Starts the program and gives the functions of PQ-Seal.
 *
 * @param source The file pqseal.wasm: an address, the bytes or a
 *   WebAssembly.Module. The default is the file pqseal.wasm next to this
 *   module.
 */
export async function load(source = "./pqseal.wasm") {
  const module = await compile(source);
  const go = new globalThis.Go();
  const instance = await WebAssembly.instantiate(module, go.importObject);
  const api = await new Promise((resolve, reject) => {
    globalThis.__pqsealStart = (value) => {
      delete globalThis.__pqsealStart;
      resolve(value);
    };
    // The program runs until the page closes.
    go.run(instance).then(() => reject(new Error("pqseal: the program stopped")), reject);
  });

  // The program releases an identity that JavaScript does not use.
  const registry = new FinalizationRegistry((handle) => api.release(handle));
  const identity = (handle) => new Identity(api, handle, registry);
  const storages = new FinalizationRegistry((handle) => api.releaseStorage(handle));
  const storage = (handle) => new Storage(api, handle, storages, identity);

  return Object.freeze({
    /** The sizes of the formats, in bytes, and the limits. */
    sizes: Object.freeze({ ...objectOf(api.sizes) }),

    /** Makes a new identity with random keys. */
    newIdentity: () => identity(call(api, "newIdentity")),
    /** Makes an identity from the bytes of `privateKey`. */
    loadIdentity: (privateKey) => identity(call(api, "loadIdentity", bytes(privateKey, "privateKey"))),
    /** Makes an identity from the bytes of `wrappedPrivateKey`. This function is slow. */
    loadWrappedIdentity: (wrapped, passphrase) =>
      identity(call(api, "loadWrappedIdentity", bytes(wrapped, "wrapped"), text(passphrase, "passphrase"))),

    /** Makes an empty storage for identities. */
    newStorage: () => storage(call(api, "newStorage")),
    /** Makes a storage from the bytes of `storage.export`. This function is slow. */
    importStorage: (exported, passphrase) =>
      storage(call(api, "importStorage", bytes(exported, "exported"), text(passphrase, "passphrase"))),

    /** Tells if the signature is correct. Options: `context`. */
    verify: (signature, data, publicKey, options) =>
      call(api, "verify", bytes(signature, "signature"), bytes(data, "data"),
        bytes(publicKey, "publicKey"), context(options)),
    /** Encrypts the data for the owner of the public key. */
    encrypt: (data, publicKey) => call(api, "encrypt", bytes(data, "data"), bytes(publicKey, "publicKey")),
    /** The fingerprint of a public key: 64 bytes. */
    fingerprint: (publicKey) => call(api, "fingerprint", bytes(publicKey, "publicKey")),
    /** Tells if the public key has a correct format. */
    isValidPublicKey: (publicKey) => call(api, "isValidPublicKey", bytes(publicKey, "publicKey")),
    /** The texts of the four QR codes of a public key. */
    qrCodeTexts: (publicKey) => Array.from(call(api, "qrCodeTexts", bytes(publicKey, "publicKey"))),
    /** The public key from the texts of its four QR codes. */
    qrCodePublicKey: (texts) => call(api, "qrCodePublicKey", texts.map((value) => text(value, "text"))),
  });
}

function objectOf(value) {
  const result = {};
  for (const key of Object.keys(value)) result[key] = value[key];
  return result;
}
