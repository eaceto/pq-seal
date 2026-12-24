/** The names of the errors of PQ-Seal. */
export type PQSealErrorCode =
  | "invalidPublicKey"
  | "invalidPrivateKey"
  | "invalidCiphertext"
  | "invalidSignature"
  | "dataTooLarge"
  | "invalidPassphrase"
  | "identityReleased"
  | "storageReleased"
  | "invalidId"
  | "identityExists"
  | "identityNotFound"
  | "invalidFile"
  | "tooManyIdentities"
  | "internalError";

/** An error of PQ-Seal. */
export class PQSealError extends Error {
  readonly code: PQSealErrorCode;
}

/** A context tells the purpose of the data: 255 bytes or less. */
export interface ContextOptions {
  context?: Uint8Array;
}

/** A padding is the size of a block in bytes. `seal` adds zero bytes until the size of the data is a multiple of it. */
export interface SealOptions extends ContextOptions {
  padding?: number;
}

export interface Sealed {
  /** The body, for all the recipients. */
  body: Uint8Array;
  /** One slot of 1715 bytes for each recipient, in the sequence of the list. */
  slots: Uint8Array[];
}

export interface Opened {
  data: Uint8Array;
  /** The public key of the sender, from the list. */
  senderPublicKey: Uint8Array;
}

/** An identity: four private keys in the memory of the page. */
export class Identity {
  private constructor();
  publicKey(): Uint8Array;
  /** The private keys as bytes. These bytes are secret. */
  privateKey(): Uint8Array;
  /** The private keys, encrypted with a key from the passphrase. This function is slow. */
  wrappedPrivateKey(passphrase: string): Uint8Array;
  sign(data: Uint8Array, options?: ContextOptions): Uint8Array;
  decrypt(ciphertext: Uint8Array): Uint8Array;
  seal(data: Uint8Array, recipientPublicKey: Uint8Array, options?: SealOptions): Uint8Array;
  sealMany(data: Uint8Array, recipientPublicKeys: Uint8Array[], options?: SealOptions): Sealed;
  open(sealed: Uint8Array, senderPublicKey: Uint8Array, options?: ContextOptions): Uint8Array;
  openFrom(sealed: Uint8Array, senderPublicKeys: Uint8Array[], options?: ContextOptions): Opened;
  openMany(body: Uint8Array, slot: Uint8Array, senderPublicKeys: Uint8Array[], options?: ContextOptions): Opened;
  /** Erases the identity from the memory of the program. The functions then give `identityReleased`. */
  release(): void;
}

/**
 * A storage keeps identities by identifier, in the memory of the page.
 * `export` gives all of them as encrypted bytes, to keep outside of the
 * page. `importStorage` makes the storage again from these bytes.
 */
export class Storage {
  private constructor();
  /** Keeps the identity. An identifier has 1 to 64 ASCII letters, digits, ".", "_" and "-". It does not replace an identity. */
  save(id: string, identity: Identity): void;
  load(id: string): Identity;
  /** Deletes the identity. It does nothing if the identity is absent. */
  delete(id: string): void;
  /** The identifiers, in alphabetical sequence. */
  ids(): string[];
  /** All the identities as bytes, encrypted with a key from the passphrase. This function is slow. */
  export(passphrase: string): Uint8Array;
  /** Erases the storage from the memory of the program. Identities that `load` gave stay usable. */
  release(): void;
}

export interface PQSeal {
  readonly sizes: Readonly<{
    publicKey: number;
    privateKey: number;
    wrappedPrivateKey: number;
    signature: number;
    fingerprint: number;
    encryptOverhead: number;
    sealOverhead: number;
    slot: number;
    bodyOverhead: number;
    bodyRecipient: number;
    maxData: number;
    maxRecipients: number;
    maxContext: number;
  }>;
  newIdentity(): Identity;
  loadIdentity(privateKey: Uint8Array): Identity;
  loadWrappedIdentity(wrapped: Uint8Array, passphrase: string): Identity;
  newStorage(): Storage;
  /** Makes a storage from the bytes of `Storage.export`, or from a file of identities of the Go package. This function is slow. */
  importStorage(exported: Uint8Array, passphrase: string): Storage;
  verify(signature: Uint8Array, data: Uint8Array, publicKey: Uint8Array, options?: ContextOptions): boolean;
  encrypt(data: Uint8Array, publicKey: Uint8Array): Uint8Array;
  fingerprint(publicKey: Uint8Array): Uint8Array;
  isValidPublicKey(publicKey: Uint8Array): boolean;
  qrCodeTexts(publicKey: Uint8Array): string[];
  qrCodePublicKey(texts: string[]): Uint8Array;
}

/**
 * Starts the program and gives the functions of PQ-Seal.
 *
 * @param source The file pqseal.wasm: an address, the bytes or a
 *   WebAssembly.Module. The default is the file pqseal.wasm next to the
 *   module.
 */
export function load(source?: string | URL | BufferSource | WebAssembly.Module): Promise<PQSeal>;
