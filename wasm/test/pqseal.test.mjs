// Tests of the WebAssembly library with Node.js. Make the library first:
//
//   scripts/build-wasm.sh
//   node --test wasm/test/pqseal.test.mjs
//
// The tests use the test vectors of spec/vectors. Thus they show that the
// WebAssembly library agrees with the other libraries.
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { test } from "node:test";

import { load, PQSealError } from "../../build/wasm/pqseal.js";

const pqseal = await load();
const vectors = JSON.parse(await readFile(new URL("../../spec/vectors/v1.json", import.meta.url), "utf8"));
const storageVectors = JSON.parse(await readFile(new URL("../../spec/vectors/storage.json", import.meta.url), "utf8"));
const qrcodes = JSON.parse(await readFile(new URL("../../spec/vectors/qrcode.json", import.meta.url), "utf8"));

const decode = (text) => (text === null || text === undefined ? undefined : new Uint8Array(Buffer.from(text, "base64")));
const utf8 = (text) => new TextEncoder().encode(text);
const same = (a, b) => Buffer.compare(Buffer.from(a), Buffer.from(b)) === 0;
const options = (vector) => (vector.context ? { context: decode(vector.context) } : undefined);

const identities = {};
for (const [name, vector] of Object.entries(vectors.identities)) {
  identities[name] = pqseal.loadIdentity(decode(vector.private_key));
}
const publicKey = (name) => decode(vectors.identities[name].public_key);

// Does the operation and compares the result with the vector.
function check(name, vector, operation, wanted = vector.data) {
  if (vector.error) {
    assert.throws(operation, (error) => error instanceof PQSealError && error.code === vector.error, name);
  } else {
    assert.ok(same(operation(), decode(wanted)), name);
  }
}

test("sizes", () => {
  assert.deepEqual(
    { ...pqseal.sizes },
    {
      publicKey: 4292, privateKey: 162, wrappedPrivateKey: pqseal.sizes.wrappedPrivateKey, signature: 4693,
      fingerprint: 64, encryptOverhead: 1651, sealOverhead: 6527, slot: 1715, bodyOverhead: 4812,
      bodyRecipient: 32, maxData: 16777216, maxRecipients: 255, maxContext: 255,
    });
});

test("vectors: identities and public keys", () => {
  for (const [name, vector] of Object.entries(vectors.identities)) {
    assert.ok(same(identities[name].publicKey(), decode(vector.public_key)), name);
    assert.ok(same(identities[name].privateKey(), decode(vector.private_key)), name);
  }
  assert.ok(vectors.public_keys.length > 0);
  for (const vector of vectors.public_keys) {
    assert.equal(pqseal.isValidPublicKey(decode(vector.public_key)), vector.valid, vector.name);
  }
});

test("vectors: signatures", () => {
  assert.ok(vectors.signatures.length > 0);
  for (const vector of vectors.signatures) {
    const key = vector.public_key ? decode(vector.public_key) : publicKey(vector.signer);
    const valid = pqseal.verify(decode(vector.signature), decode(vector.data), key, options(vector));
    assert.equal(valid, vector.valid, vector.name);
  }
});

test("vectors: ciphertexts", () => {
  assert.ok(vectors.ciphertexts.length > 0);
  for (const vector of vectors.ciphertexts) {
    check(vector.name, vector, () => identities[vector.recipient].decrypt(decode(vector.ciphertext)));
  }
});

test("vectors: sealed data", () => {
  assert.ok(vectors.sealed.length > 0);
  for (const vector of vectors.sealed) {
    check(vector.name, vector, () =>
      identities[vector.recipient].open(decode(vector.sealed), publicKey(vector.sender), options(vector)));
  }
});

test("vectors: sealed data for many recipients", () => {
  assert.ok(vectors.sealed_many.length > 0);
  for (const vector of vectors.sealed_many) {
    const body = decode(vector.body);
    const senders = [publicKey(vector.sender)];
    vector.slots.forEach((entry, n) => {
      const name = vector.name + ", slot " + n;
      const slot = decode(entry.slot);
      const recipient = identities[entry.recipient];
      check(name, entry, () => recipient.openMany(body, slot, senders, options(vector)).data, vector.data);
      // The slot, then the body, is sealed data.
      const joined = new Uint8Array([...slot, ...body]);
      check(name + ", joined", entry, () => recipient.open(joined, senders[0], options(vector)), vector.data);
    });
  }
});

test("vectors: QR codes", () => {
  for (const vector of qrcodes.public_keys ?? qrcodes.valid ?? []) {
    const key = decode(vector.public_key);
    assert.deepEqual(pqseal.qrCodeTexts(key), vector.texts, vector.name);
    assert.ok(same(pqseal.qrCodePublicKey(vector.texts), key), vector.name);
  }
  const key = publicKey("alice");
  const texts = pqseal.qrCodeTexts(key);
  assert.equal(texts.length, 4);
  assert.ok(same(pqseal.qrCodePublicKey(texts.toReversed()), key));
  assert.throws(() => pqseal.qrCodePublicKey(texts.slice(1)), { code: "invalidPublicKey" });
});

test("new data opens in the same library", () => {
  const alice = pqseal.newIdentity();
  const bob = pqseal.newIdentity();
  const carol = pqseal.newIdentity();
  const data = utf8("52.37, 4.89");
  const context = utf8("example.org/position/1");

  const signature = alice.sign(data, { context });
  assert.equal(signature.length, pqseal.sizes.signature);
  assert.equal(pqseal.verify(signature, data, alice.publicKey(), { context }), true);
  assert.equal(pqseal.verify(signature, data, alice.publicKey()), false);
  assert.equal(pqseal.verify(signature, data, bob.publicKey(), { context }), false);

  const ciphertext = pqseal.encrypt(data, bob.publicKey());
  assert.ok(same(bob.decrypt(ciphertext), data));
  assert.throws(() => carol.decrypt(ciphertext), { code: "invalidCiphertext" });

  const sealed = alice.seal(data, bob.publicKey(), { context, padding: 256 });
  assert.equal(sealed.length, pqseal.sizes.sealOverhead + 256);
  assert.ok(same(bob.open(sealed, alice.publicKey(), { context }), data));
  assert.throws(() => bob.open(sealed, alice.publicKey()), { code: "invalidSignature" });
  assert.throws(() => bob.open(sealed, carol.publicKey(), { context }), { code: "invalidSignature" });
  assert.throws(() => carol.open(sealed, alice.publicKey(), { context }), { code: "invalidCiphertext" });

  const { body, slots } = alice.sealMany(new Uint8Array(500), [bob.publicKey(), carol.publicKey(), bob.publicKey(), carol.publicKey()]);
  assert.equal(body.length + slots.reduce((total, slot) => total + slot.length, 0), 12268);
  const opened = carol.openMany(body, slots[1], [bob.publicKey(), alice.publicKey()]);
  assert.equal(opened.data.length, 500);
  assert.ok(same(opened.senderPublicKey, alice.publicKey()));
  assert.throws(() => carol.openMany(body, slots[0], [alice.publicKey()]), { code: "invalidCiphertext" });

  assert.ok(same(pqseal.fingerprint(alice.publicKey()), pqseal.fingerprint(alice.publicKey())));
  assert.equal(pqseal.fingerprint(alice.publicKey()).length, 64);
});

test("errors and incorrect arguments", () => {
  const alice = pqseal.newIdentity();
  const data = utf8("data");
  assert.throws(() => alice.seal(data, new Uint8Array(10)), { code: "invalidPublicKey" });
  assert.throws(() => alice.sealMany(data, []), { code: "invalidPublicKey" });
  assert.throws(() => alice.sign(data, { context: new Uint8Array(256) }), { code: "dataTooLarge" });
  assert.throws(() => alice.seal(data, alice.publicKey(), { padding: -1 }), { code: "dataTooLarge" });
  assert.throws(() => alice.seal(data, alice.publicKey(), { padding: 2 ** 40 }), { code: "dataTooLarge" });
  assert.throws(() => pqseal.loadIdentity(new Uint8Array(162)), { code: "invalidPrivateKey" });
  assert.throws(() => pqseal.fingerprint(new Uint8Array(0)), { code: "invalidPublicKey" });
  assert.throws(() => alice.sign("text"), TypeError);
  assert.throws(() => alice.seal(data, alice.publicKey(), { padding: 1.5 }), TypeError);
  assert.throws(() => alice.sealMany(data, alice.publicKey()), TypeError);
  assert.equal(pqseal.verify(new Uint8Array(0), data, new Uint8Array(0)), false);
  // An ArrayBuffer is also correct input.
  assert.equal(alice.sign(data.buffer.slice(0)).length, pqseal.sizes.signature);
  // The results do not share memory with the program.
  const key = alice.publicKey();
  key.fill(0);
  assert.equal(pqseal.isValidPublicKey(alice.publicKey()), true);
});

test("a storage keeps identities and goes to bytes and back", () => {
  const passphrase = "correct horse battery staple";
  const storage = pqseal.newStorage();
  const server = pqseal.newIdentity();
  const device = pqseal.newIdentity();
  storage.save("server", server);
  storage.save("device-1", device);
  assert.deepEqual(storage.ids(), ["device-1", "server"]);
  assert.ok(same(storage.load("server").publicKey(), server.publicKey()));
  assert.throws(() => storage.save("server", device), { code: "identityExists" });
  assert.throws(() => storage.save("not valid!", device), { code: "invalidId" });
  assert.throws(() => storage.load("absent"), { code: "identityNotFound" });
  assert.throws(() => storage.save("x", {}), TypeError);
  assert.throws(() => storage.export(""), { code: "invalidPassphrase" });

  const exported = storage.export(passphrase);
  assert.deepEqual([...exported.slice(0, 2)], [1, 9]);
  const restored = pqseal.importStorage(exported, passphrase);
  assert.deepEqual(restored.ids(), ["device-1", "server"]);
  // The restored identity has the same private keys.
  const signature = restored.load("device-1").sign(utf8("data"));
  assert.equal(pqseal.verify(signature, utf8("data"), device.publicKey()), true);
  assert.throws(() => pqseal.importStorage(exported, "a different passphrase"), { code: "invalidPassphrase" });

  restored.delete("server");
  restored.delete("server");
  assert.deepEqual(restored.ids(), ["device-1"]);
  assert.deepEqual(storage.ids(), ["device-1", "server"]);

  // An identity stays usable after its storage is released.
  const loaded = storage.load("server");
  storage.release();
  assert.throws(() => storage.ids(), { code: "storageReleased" });
  assert.equal(loaded.sign(utf8("data")).length, pqseal.sizes.signature);
  // A released identity cannot go into a storage.
  device.release();
  assert.throws(() => restored.save("again", device), { code: "identityReleased" });
});

test("vectors: files of identities of the Go package", () => {
  assert.ok(storageVectors.valid.length > 0 && storageVectors.invalid.length > 0);
  for (const vector of storageVectors.valid) {
    const storage = pqseal.importStorage(decode(vector.file), vector.passphrase);
    assert.deepEqual(storage.ids(), vector.identities.map((entry) => entry.id).sort(), vector.name);
    for (const entry of vector.identities) {
      assert.ok(same(storage.load(entry.id).privateKey(), decode(entry.private_key)), vector.name);
    }
  }
  for (const vector of storageVectors.invalid) {
    const code = vector.error === "file" ? "invalidFile" : "invalidPassphrase";
    assert.throws(() => pqseal.importStorage(decode(vector.file) ?? new Uint8Array(0), vector.passphrase), { code }, vector.name);
  }
});

test("an identity can go to a file and back, and can be released", () => {
  const alice = pqseal.newIdentity();
  const copy = pqseal.loadIdentity(alice.privateKey());
  assert.ok(same(copy.publicKey(), alice.publicKey()));

  const wrapped = alice.wrappedPrivateKey("correct horse battery staple");
  assert.equal(wrapped.length, pqseal.sizes.wrappedPrivateKey);
  const restored = pqseal.loadWrappedIdentity(wrapped, "correct horse battery staple");
  assert.ok(same(restored.publicKey(), alice.publicKey()));
  assert.throws(() => pqseal.loadWrappedIdentity(wrapped, "a different passphrase"), { code: "invalidPassphrase" });

  alice.release();
  assert.throws(() => alice.publicKey(), { code: "identityReleased" });
  assert.throws(() => alice.sign(utf8("data")), { code: "identityReleased" });
  alice.release();
  assert.ok(same(copy.sign(utf8("data")).slice(0, 2), [1, 3]));
});
