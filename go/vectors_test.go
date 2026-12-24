package pqseal

import (
	"bytes"
	"crypto/sha512"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"testing"
)

// The test vectors are the contract between the Go package, the Swift
// library and the Kotlin library. Each library must pass them.
//
// To add new vectors to the file, run:
//
//	go test -run TestVectors -update
//
// The command keeps the identities and the vectors that are in the file. It
// adds only the vectors with a name that is not in the file. Thus the bytes
// of a vector do not change after other persons have the file. To make all
// the vectors again, delete the file first.
var update = flag.Bool("update", false, "add the new test vectors to the file")

const vectorsPath = "../spec/vectors/v1.json"

type vectorFile struct {
	FormatVersion int                       `json:"format_version"`
	Comment       string                    `json:"comment"`
	Identities    map[string]vectorIdentity `json:"identities"`
	PublicKeys    []vectorPublicKey         `json:"public_keys"`
	Signatures    []vectorSignature         `json:"signatures"`
	Ciphertexts   []vectorCiphertext        `json:"ciphertexts"`
	Sealed        []vectorSealed            `json:"sealed"`
	SealedMany    []vectorSealedMany        `json:"sealed_many"`
}

type vectorIdentity struct {
	PrivateKey []byte `json:"private_key"`
	PublicKey  []byte `json:"public_key"`
}

type vectorPublicKey struct {
	Name      string `json:"name"`
	PublicKey []byte `json:"public_key"`
	Valid     bool   `json:"valid"`
}

type vectorSignature struct {
	Name string `json:"name"`
	// Signer is the name of the identity that has the public key. It is
	// absent if PublicKey is set.
	Signer string `json:"signer,omitempty"`
	// PublicKey is a public key that is not the key of an identity.
	PublicKey []byte `json:"public_key,omitempty"`
	Data      []byte `json:"data"`
	// Context is the context for the verification. It is absent if the
	// verification has no context.
	Context   []byte `json:"context,omitempty"`
	Signature []byte `json:"signature"`
	Valid     bool   `json:"valid"`
}

type vectorCiphertext struct {
	Name       string `json:"name"`
	Recipient  string `json:"recipient"`
	Ciphertext []byte `json:"ciphertext"`
	// Data is the expected result. It is null if Error is set.
	Data  []byte `json:"data"`
	Error string `json:"error,omitempty"`
}

type vectorSealed struct {
	Name      string `json:"name"`
	Sender    string `json:"sender"`
	Recipient string `json:"recipient"`
	// Context is the context for the function that opens. It is absent if
	// that function gets no context.
	Context []byte `json:"context,omitempty"`
	Sealed  []byte `json:"sealed"`
	// Data is the expected result. It is null if Error is set.
	Data  []byte `json:"data"`
	Error string `json:"error,omitempty"`
}

// A vectorSealedMany is one body with the slots of its recipients.
type vectorSealedMany struct {
	Name    string `json:"name"`
	Sender  string `json:"sender"`
	Context []byte `json:"context,omitempty"`
	Body    []byte `json:"body"`
	// Data is the expected result for each slot that has no Error.
	Data  []byte       `json:"data"`
	Slots []vectorSlot `json:"slots"`
}

type vectorSlot struct {
	Recipient string `json:"recipient"`
	Slot      []byte `json:"slot"`
	Error     string `json:"error,omitempty"`
}

const (
	vectorErrorCiphertext = "invalidCiphertext"
	vectorErrorSignature  = "invalidSignature"
)

func TestVectors(t *testing.T) {
	if *update {
		writeVectors(t)
	}
	content, err := os.ReadFile(vectorsPath)
	if err != nil {
		t.Fatalf("cannot read the vectors (run with -update to make them): %v", err)
	}
	var file vectorFile
	if err := json.Unmarshal(content, &file); err != nil {
		t.Fatal(err)
	}
	if file.FormatVersion != version {
		t.Fatalf("format version = %d, want %d", file.FormatVersion, version)
	}

	identities := map[string]*Identity{}
	for name, vector := range file.Identities {
		identity, err := LoadIdentity(vector.PrivateKey)
		if err != nil {
			t.Fatalf("identity %s: %v", name, err)
		}
		if !bytes.Equal(identity.PublicKey(), vector.PublicKey) {
			t.Errorf("identity %s: the public key is different", name)
		}
		identities[name] = identity
	}

	if len(file.PublicKeys) == 0 || len(file.Signatures) == 0 ||
		len(file.Ciphertexts) == 0 || len(file.Sealed) == 0 || len(file.SealedMany) == 0 {
		t.Fatal("the vector file has an empty section")
	}

	for _, vector := range file.PublicKeys {
		_, err := parsePublicKey(vector.PublicKey)
		if got := err == nil; got != vector.Valid {
			t.Errorf("public key %q: valid = %v, want %v", vector.Name, got, vector.Valid)
		}
		// Encrypt must accept and reject the same keys.
		_, err = Encrypt(nil, vector.PublicKey)
		if got := err == nil; got != vector.Valid {
			t.Errorf("public key %q: Encrypt accepted = %v, want %v", vector.Name, got, vector.Valid)
		}
	}

	for _, vector := range file.Signatures {
		public := vector.PublicKey
		if public == nil {
			identity, found := file.Identities[vector.Signer]
			if !found {
				t.Fatalf("signature %q: unknown signer %q", vector.Name, vector.Signer)
			}
			public = identity.PublicKey
		} else if _, err := parsePublicKey(public); err != nil {
			// The public key is correct. Only the signature can be the
			// cause of the result.
			t.Errorf("signature %q: the public key is not correct: %v", vector.Name, err)
		}
		if got := Verify(vector.Signature, vector.Data, public, WithContext(vector.Context)); got != vector.Valid {
			t.Errorf("signature %q: valid = %v, want %v", vector.Name, got, vector.Valid)
		}
	}

	for _, vector := range file.Ciphertexts {
		data, err := identities[vector.Recipient].Decrypt(vector.Ciphertext)
		checkVector(t, "ciphertext", vector.Name, data, err, vector.Data, vector.Error)
	}

	for _, vector := range file.Sealed {
		sender := file.Identities[vector.Sender].PublicKey
		data, err := identities[vector.Recipient].Open(vector.Sealed, sender, WithContext(vector.Context))
		checkVector(t, "sealed", vector.Name, data, err, vector.Data, vector.Error)
	}

	for _, vector := range file.SealedMany {
		senders := [][]byte{file.Identities[vector.Sender].PublicKey}
		for n, slot := range vector.Slots {
			name := fmt.Sprintf("%s, slot %d", vector.Name, n)
			data, _, err := identities[slot.Recipient].OpenMany(vector.Body, slot.Slot, senders, WithContext(vector.Context))
			want := vector.Data
			if slot.Error != "" {
				want = nil
			}
			checkVector(t, "sealed for many", name, data, err, want, slot.Error)
			// The slot, then the body, is sealed data.
			joined := append(bytes.Clone(slot.Slot), vector.Body...)
			data, err = identities[slot.Recipient].Open(joined, senders[0], WithContext(vector.Context))
			checkVector(t, "sealed for many, joined", name, data, err, want, slot.Error)
		}
	}
}

func checkVector(t *testing.T, kind, name string, data []byte, err error, wantData []byte, wantError string) {
	t.Helper()
	switch wantError {
	case "":
		if err != nil {
			t.Errorf("%s %q: %v", kind, name, err)
		} else if !bytes.Equal(data, wantData) {
			t.Errorf("%s %q: the data is different", kind, name)
		}
	case vectorErrorCiphertext:
		if !errors.Is(err, ErrInvalidCiphertext) {
			t.Errorf("%s %q: error = %v, want ErrInvalidCiphertext", kind, name, err)
		}
	case vectorErrorSignature:
		if !errors.Is(err, ErrInvalidSignature) {
			t.Errorf("%s %q: error = %v, want ErrInvalidSignature", kind, name, err)
		}
	default:
		t.Errorf("%s %q: unknown error name %q", kind, name, wantError)
	}
}

func writeVectors(t *testing.T) {
	t.Helper()
	must := func(data []byte, err error) []byte {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		return data
	}

	// Read the file that exists. Its identities and its vectors stay the
	// same.
	var old vectorFile
	if content, err := os.ReadFile(vectorsPath); err == nil {
		if err := json.Unmarshal(content, &old); err != nil {
			t.Fatal(err)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
	identity := func(name string) *Identity {
		vector, found := old.Identities[name]
		if !found {
			return newTestIdentity(t)
		}
		identity, err := LoadIdentity(vector.PrivateKey)
		if err != nil {
			t.Fatalf("identity %s: %v", name, err)
		}
		return identity
	}

	alice, bob, carol := identity("alice"), identity("bob"), identity("carol")
	file := vectorFile{
		FormatVersion: version,
		Comment: "Test vectors for the formats in spec/format.md. " +
			"All byte fields are Base64. The private keys are for tests only.",
		Identities: map[string]vectorIdentity{
			"alice": {alice.PrivateKey(), alice.PublicKey()},
			"bob":   {bob.PrivateKey(), bob.PublicKey()},
			"carol": {carol.PrivateKey(), carol.PublicKey()},
		},
	}

	replace := func(data []byte, offset int, value []byte) []byte {
		changed := bytes.Clone(data)
		copy(changed[offset:], value)
		return changed
	}
	join := func(parts ...[]byte) []byte { return bytes.Join(parts, nil) }
	smallCanonical, smallNotCanonical := smallPoint(t)

	// Public keys.
	public := alice.PublicKey()
	ecdsaKeyOffset := headerSize + mldsaPublicKeySize
	mlkemKeyOffset := ecdsaKeyOffset + p256PublicKeySize
	ecdhKeyOffset := mlkemKeyOffset + mlkemPublicKeySize
	fill := func(offset, size int, value byte) []byte {
		changed := bytes.Clone(public)
		for i := offset; i < offset+size; i++ {
			changed[i] = value
		}
		return changed
	}
	file.PublicKeys = []vectorPublicKey{
		{"correct key", public, true},
		{"one byte removed", public[:len(public)-1], false},
		{"one byte added", append(bytes.Clone(public), 0), false},
		{"empty", []byte{}, false},
		{"wrong version byte", setByte(public, 0, 0x02), false},
		{"kind byte of a private key", setByte(public, 1, kindPrivateKey), false},
		{"reserved kind 0x07", setByte(public, 1, 0x07), false},
		{"reserved kind 0x08", setByte(public, 1, 0x08), false},
		{"ECDSA point is not on the curve", flip(public, ecdsaKeyOffset+40), false},
		{"ECDSA point has the compressed format", setByte(public, ecdsaKeyOffset, 0x02), false},
		{"ECDSA point is all zero", fill(ecdsaKeyOffset, p256PublicKeySize, 0x00), false},
		{"ML-KEM key has values that are not reduced", fill(mlkemKeyOffset, 32, 0xFF), false},
		{"ECDH point is not on the curve", flip(public, ecdhKeyOffset+40), false},
		{"ECDH point has the compressed format", setByte(public, ecdhKeyOffset, 0x03), false},
		{"ECDH point is all zero", fill(ecdhKeyOffset, p256PublicKeySize, 0x00), false},
		{"ECDSA point with a small X value", replace(public, ecdsaKeyOffset, smallCanonical), true},
		{"ECDSA X value is not smaller than the prime of the field",
			replace(public, ecdsaKeyOffset, smallNotCanonical), false},
		{"ECDH point with a small X value", replace(public, ecdhKeyOffset, smallCanonical), true},
		{"ECDH X value is not smaller than the prime of the field",
			replace(public, ecdhKeyOffset, smallNotCanonical), false},
		{"ECDSA point and ECDH point are the same",
			replace(public, ecdhKeyOffset, public[ecdsaKeyOffset:mlkemKeyOffset]), false},
	}

	// Signatures.
	text := []byte("The quick brown fox jumps over the lazy dog.")
	long := bytes.Repeat([]byte{0x00, 0x01, 0x02, 0x03, 0xFC, 0xFD, 0xFE, 0xFF}, 512)
	signature := must(alice.Sign(text))
	mldsaOffset := headerSize
	ecdsaOffset := headerSize + mldsaSignatureSize
	sOffset := ecdsaOffset + p256ScalarSize

	highS := bytes.Clone(signature)
	s := new(big.Int).SetBytes(signature[sOffset:])
	new(big.Int).Sub(p256Order, s).FillBytes(highS[sOffset:])

	fromBob := must(bob.Sign(text))
	mixed := append(bytes.Clone(signature[:ecdsaOffset]), fromBob[ecdsaOffset:]...)

	// Public keys that contain keys of two identities. Each one is a
	// correct public key. A signature from Sign includes the public key of
	// the signer, thus these public keys must not accept it.
	bobPublicKey := bob.PublicKey()
	aliceSigningBobEncryption := join(public[:mlkemKeyOffset], bobPublicKey[mlkemKeyOffset:])
	aliceMldsaBobOther := join(public[:ecdsaKeyOffset], bobPublicKey[ecdsaKeyOffset:])
	// Bob makes his ECDSA part for the public key with the two identities.
	mixedKeyHash := sha512.Sum512(aliceMldsaBobOther)
	textHash := sha512.Sum512(text)
	r, s2 := ecdsaPart(t, bob, signedMessage(purposeSign, mixedKeyHash[:], textHash[:]))
	adapted := encodeSignature(signature[mldsaOffset:ecdsaOffset], r, s2)
	// A signed message without the public key of the signer.
	withoutKey := must(alice.sign(purposeSign, textHash[:]))
	context := []byte("example.org/devices/1")
	longContext := bytes.Repeat([]byte("context/"), 32)[:MaxContextSize]
	withContext := must(alice.Sign(text, WithContext(context)))
	hash := func(data []byte) []byte {
		digest := sha512.Sum512(data)
		return digest[:]
	}

	file.Signatures = []vectorSignature{
		{Name: "text", Signer: "alice", Data: text, Signature: signature, Valid: true},
		{Name: "empty data", Signer: "alice", Data: []byte{}, Signature: must(alice.Sign(nil)), Valid: true},
		{Name: "4096 bytes of data", Signer: "bob", Data: long, Signature: must(bob.Sign(long)), Valid: true},
		{Name: "r starts with a zero byte", Signer: "alice", Data: text,
			Signature: signatureWithZeroByte(t, alice, text, ecdsaOffset), Valid: true},
		{Name: "s starts with a zero byte", Signer: "alice", Data: text,
			Signature: signatureWithZeroByte(t, alice, text, sOffset), Valid: true},
		{Name: "different data", Signer: "alice", Data: []byte("The quick brown fox."), Signature: signature},
		{Name: "different signer", Signer: "bob", Data: text, Signature: signature},
		{Name: "ML-DSA part changed", Signer: "alice", Data: text, Signature: flip(signature, mldsaOffset+100)},
		{Name: "ECDSA r changed", Signer: "alice", Data: text, Signature: flip(signature, ecdsaOffset+5)},
		{Name: "ECDSA s changed", Signer: "alice", Data: text, Signature: flip(signature, sOffset+5)},
		{Name: "ECDSA s has the high value", Signer: "alice", Data: text, Signature: highS},
		{Name: "ML-DSA part of alice, ECDSA part of bob", Signer: "alice", Data: text, Signature: mixed},
		{Name: "wrong version byte", Signer: "alice", Data: text, Signature: flip(signature, 0)},
		{Name: "wrong kind byte", Signer: "alice", Data: text, Signature: flip(signature, 1)},
		{Name: "reserved kind 0x07", Signer: "alice", Data: text, Signature: setByte(signature, 1, 0x07)},
		{Name: "reserved kind 0x08", Signer: "alice", Data: text, Signature: setByte(signature, 1, 0x08)},
		{Name: "signed message with the reserved purpose 0x05", Signer: "alice", Data: text,
			Signature: must(alice.sign(0x05, alice.publicHash[:], textHash[:]))},
		{Name: "one byte removed", Signer: "alice", Data: text, Signature: signature[:len(signature)-1]},
		{Name: "one byte added", Signer: "alice", Data: text, Signature: append(bytes.Clone(signature), 0)},
		{Name: "signed message without the public key of the signer", Signer: "alice", Data: text,
			Signature: withoutKey},
		{Name: "with a context", Signer: "alice", Data: text, Context: context,
			Signature: withContext, Valid: true},
		{Name: "with a context of 255 bytes", Signer: "bob", Data: text, Context: longContext,
			Signature: must(bob.Sign(text, WithContext(longContext))), Valid: true},
		{Name: "signature with a context, verification with a different context", Signer: "alice", Data: text,
			Context: []byte("example.org/zones/1"), Signature: withContext},
		{Name: "signature with a context, verification with no context", Signer: "alice", Data: text,
			Signature: withContext},
		{Name: "signature with no context, verification with a context", Signer: "alice", Data: text,
			Context: context, Signature: signature},
		{Name: "context of 256 bytes", Signer: "alice", Data: text, Context: append(bytes.Clone(longContext), 0x61),
			Signature: must(alice.sign(purposeSignContext, alice.publicHash[:], hash(append(bytes.Clone(longContext), 0x61)), textHash[:]))},
		{Name: "signed message with the purpose of sealed data", Signer: "alice", Data: text,
			Signature: must(alice.sign(purposeSealSign, alice.publicHash[:], textHash[:]))},
		{Name: "signature of alice, public key with the encryption keys of bob",
			PublicKey: aliceSigningBobEncryption, Data: text, Signature: signature},
		{Name: "ML-DSA part of alice, ECDSA part of bob, public key with these two keys",
			PublicKey: aliceMldsaBobOther, Data: text, Signature: mixed},
		{Name: "ML-DSA part of alice, ECDSA part that bob made for the public key with the two keys",
			PublicKey: aliceMldsaBobOther, Data: text, Signature: adapted},
	}

	// Ciphertexts.
	bobPublic, err := parsePublicKey(bob.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	ciphertext := must(Encrypt(text, bob.PublicKey()))
	zeroSecret := must(bobPublic.encryptWith(ephemeralWithZeroSecret(t, bobPublic),
		kindCiphertext, purposeEncrypt, text))
	ephemeralOffset := headerSize
	mlkemOffset := headerSize + p256PublicKeySize
	dataOffset := headerSize + responseSize
	file.Ciphertexts = []vectorCiphertext{
		{"text", "bob", ciphertext, text, ""},
		{"empty data", "bob", must(Encrypt(nil, bob.PublicKey())), []byte{}, ""},
		{"4096 bytes of data", "alice", must(Encrypt(long, alice.PublicKey())), long, ""},
		{"ECDH secret starts with a zero byte", "bob", zeroSecret, text, ""},
		{"different recipient", "carol", ciphertext, nil, vectorErrorCiphertext},
		{"ephemeral key is not on the curve", "bob", flip(ciphertext, ephemeralOffset+10), nil, vectorErrorCiphertext},
		{"ephemeral key has an incorrect first byte", "bob", flip(ciphertext, ephemeralOffset), nil, vectorErrorCiphertext},
		{"ephemeral key has an X value that is not smaller than the prime of the field", "bob",
			replace(ciphertext, ephemeralOffset, smallNotCanonical), nil, vectorErrorCiphertext},
		{"ML-KEM ciphertext changed", "bob", flip(ciphertext, mlkemOffset+500), nil, vectorErrorCiphertext},
		{"data changed", "bob", flip(ciphertext, dataOffset), nil, vectorErrorCiphertext},
		{"tag changed", "bob", flip(ciphertext, len(ciphertext)-1), nil, vectorErrorCiphertext},
		{"wrong version byte", "bob", flip(ciphertext, 0), nil, vectorErrorCiphertext},
		{"kind byte of sealed data", "bob", setByte(ciphertext, 1, 0x05), nil, vectorErrorCiphertext},
		{"kind byte of a slot", "bob", setByte(ciphertext, 1, kindSlot), nil, vectorErrorCiphertext},
		{"kind byte of a body", "bob", setByte(ciphertext, 1, kindBody), nil, vectorErrorCiphertext},
		{"reserved kind 0x07", "bob", setByte(ciphertext, 1, 0x07), nil, vectorErrorCiphertext},
		{"reserved kind 0x08", "bob", setByte(ciphertext, 1, 0x08), nil, vectorErrorCiphertext},
		{"one byte removed", "bob", ciphertext[:len(ciphertext)-1], nil, vectorErrorCiphertext},
		{"shorter than the minimum", "bob", ciphertext[:EncryptOverhead-1], nil, vectorErrorCiphertext},
	}

	// Sealed data: the slot of the recipient, then the body.
	join2 := func(slot, body []byte) []byte { return append(bytes.Clone(slot), body...) }
	sealed := must(alice.Seal(text, bob.PublicKey()))
	slot, body := sealed[:SlotSize], sealed[SlotSize:]
	sealedContext := must(alice.Seal(text, bob.PublicKey(), WithContext(context)))
	parts := func(sender *Identity, padding int, context []byte, recipients ...*Identity) *sealedParts {
		return newSealedParts(t, sender, text, padding, context, recipients...)
	}
	// The ECDH secret of the slot starts with a zero byte.
	zero := parts(alice, 0, nil, bob)
	zeroSlot := must(bobPublic.encryptWith(ephemeralWithZeroSecret(t, bobPublic), kindSlot, purposeSlot,
		append(bytes.Clone(zero.salts[0]), zero.secret...)))
	// Bob opens his slot and makes a slot for Carol with the same salt
	// and the same secret.
	bobSalt, bobSecret := openSlot(t, bob, slot)
	carolPublic, err := parsePublicKey(carol.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	forwarded := join2(must(carolPublic.encrypt(kindSlot, purposeSlot, append(bytes.Clone(bobSalt), bobSecret...))), body)
	// The sender made the commitment for Carol, and the slot for Bob.
	otherCommitment := parts(alice, 0, nil, carol)
	// A signature from Sign in sealed data.
	plain := parts(alice, 0, nil, bob)
	plain.signature = signature
	// The fingerprint of a different sender before a correct signature.
	otherFingerprint := parts(alice, 0, nil, bob)
	otherFingerprint.fingerprint = bytes.Clone(carol.publicHash[:])
	// A recipient changes the data and keeps the signature.
	changed := parts(alice, 0, nil, bob)
	changed.block = testBlock([]byte("The quick brown fox jumps over the lazy cat."), len(text))
	// A recipient removes the padding and keeps the signature.
	unpadded := parts(alice, 64, nil, bob)
	unpadded.block = testBlock(text, len(text))
	// Bodies with an incorrect structure. The sender signed them.
	signed := func(padding int, change func(p *sealedParts)) []byte {
		p := parts(alice, padding, nil, bob)
		change(p)
		return p.sign().sealed()
	}
	// A body with a correct tag and one byte less than the minimum size.
	short := parts(alice, 0, nil, bob)
	short.block = short.block[:3]
	shortBody := short.body()
	if len(shortBody) != BodyOverhead-1 {
		t.Fatalf("the short body has %d bytes, want %d", len(shortBody), BodyOverhead-1)
	}
	other := must(alice.Seal(long, bob.PublicKey()))

	file.Sealed = []vectorSealed{
		{Name: "text", Sender: "alice", Recipient: "bob", Sealed: sealed, Data: text},
		{Name: "empty data", Sender: "bob", Recipient: "alice", Sealed: must(bob.Seal(nil, alice.PublicKey())), Data: []byte{}},
		{Name: "4096 bytes of data", Sender: "carol", Recipient: "alice", Sealed: must(carol.Seal(long, alice.PublicKey())), Data: long},
		{Name: "ECDH secret starts with a zero byte", Sender: "alice", Recipient: "bob", Sealed: join2(zeroSlot, zero.body()), Data: text},
		{Name: "with a context", Sender: "alice", Recipient: "bob", Context: context, Sealed: sealedContext, Data: text},
		{Name: "with a context of 255 bytes", Sender: "bob", Recipient: "carol", Context: longContext,
			Sealed: must(bob.Seal(text, carol.PublicKey(), WithContext(longContext))), Data: text},
		{Name: "padding to 64 bytes", Sender: "alice", Recipient: "bob",
			Sealed: must(alice.Seal(text, bob.PublicKey(), WithPadding(64))), Data: text},
		{Name: "empty data, padding to 64 bytes", Sender: "alice", Recipient: "bob",
			Sealed: must(alice.Seal(nil, bob.PublicKey(), WithPadding(64))), Data: []byte{}},
		{Name: "data that ends with zero bytes, padding to 64 bytes", Sender: "alice", Recipient: "bob",
			Sealed: must(alice.Seal([]byte{1, 0, 0}, bob.PublicKey(), WithPadding(64))), Data: []byte{1, 0, 0}},
		{Name: "with a context and padding to 256 bytes", Sender: "carol", Recipient: "bob", Context: context,
			Sealed: must(carol.Seal(text, bob.PublicKey(), WithContext(context), WithPadding(256))), Data: text},
		{Name: "different sender", Sender: "carol", Recipient: "bob", Sealed: sealed, Error: vectorErrorSignature},
		{Name: "different recipient", Sender: "alice", Recipient: "carol", Sealed: sealed, Error: vectorErrorCiphertext},
		{Name: "slot that bob made for carol", Sender: "alice", Recipient: "carol", Sealed: forwarded, Error: vectorErrorSignature},
		{Name: "commitment for a different recipient", Sender: "alice", Recipient: "bob",
			Sealed: join2(otherCommitment.slot(0, bob), otherCommitment.body()), Error: vectorErrorSignature},
		{Name: "sealed with a context, opened with a different context", Sender: "alice", Recipient: "bob",
			Context: []byte("example.org/zones/1"), Sealed: sealedContext, Error: vectorErrorSignature},
		{Name: "sealed with a context, opened with no context", Sender: "alice", Recipient: "bob",
			Sealed: sealedContext, Error: vectorErrorSignature},
		{Name: "sealed with no context, opened with a context", Sender: "alice", Recipient: "bob",
			Context: context, Sealed: sealed, Error: vectorErrorSignature},
		{Name: "signature from Sign in sealed data", Sender: "alice", Recipient: "bob", Sealed: plain.sealed(), Error: vectorErrorSignature},
		{Name: "fingerprint of a different sender", Sender: "alice", Recipient: "bob", Sealed: otherFingerprint.sealed(), Error: vectorErrorSignature},
		{Name: "data changed by a recipient", Sender: "alice", Recipient: "bob", Sealed: changed.sealed(), Error: vectorErrorSignature},
		{Name: "padding removed by a recipient", Sender: "alice", Recipient: "bob", Sealed: unpadded.sealed(), Error: vectorErrorSignature},
		{Name: "no recipients", Sender: "alice", Recipient: "bob",
			Sealed: signed(0, func(p *sealedParts) { p.list = []byte{0} }), Error: vectorErrorCiphertext},
		{Name: "more recipients than commitments", Sender: "alice", Recipient: "bob",
			Sealed: signed(0, func(p *sealedParts) { p.list[0] = 2 }), Error: vectorErrorCiphertext},
		{Name: "size of the data larger than the block", Sender: "alice", Recipient: "bob",
			Sealed: signed(64, func(p *sealedParts) { p.block[3] = 65 }), Error: vectorErrorCiphertext},
		{Name: "padding is not zero", Sender: "alice", Recipient: "bob",
			Sealed: signed(64, func(p *sealedParts) { p.block[len(p.block)-1] = 1 }), Error: vectorErrorCiphertext},
		{Name: "body one byte shorter than the minimum", Sender: "alice", Recipient: "bob",
			Sealed: join2(short.slot(0, bob), shortBody), Error: vectorErrorCiphertext},
		{Name: "body of different sealed data", Sender: "alice", Recipient: "bob",
			Sealed: join2(slot, other[SlotSize:]), Error: vectorErrorCiphertext},
		{Name: "no body", Sender: "alice", Recipient: "bob", Sealed: slot, Error: vectorErrorCiphertext},
		{Name: "tag of the slot changed", Sender: "alice", Recipient: "bob", Sealed: flip(sealed, SlotSize-1), Error: vectorErrorCiphertext},
		{Name: "tag of the body changed", Sender: "alice", Recipient: "bob", Sealed: flip(sealed, len(sealed)-1), Error: vectorErrorCiphertext},
		{Name: "body changed", Sender: "alice", Recipient: "bob", Sealed: flip(sealed, SlotSize+headerSize+100), Error: vectorErrorCiphertext},
		{Name: "slot with the kind byte of a ciphertext", Sender: "alice", Recipient: "bob", Sealed: setByte(sealed, 1, kindCiphertext), Error: vectorErrorCiphertext},
		{Name: "slot with the kind byte of a body", Sender: "alice", Recipient: "bob", Sealed: setByte(sealed, 1, kindBody), Error: vectorErrorCiphertext},
		{Name: "body with the kind byte of a slot", Sender: "alice", Recipient: "bob", Sealed: setByte(sealed, SlotSize+1, kindSlot), Error: vectorErrorCiphertext},
		{Name: "slot with the kind 0x05 of release 0.0.2", Sender: "alice", Recipient: "bob", Sealed: setByte(sealed, 1, 0x05), Error: vectorErrorCiphertext},
		{Name: "reserved kind 0x07", Sender: "alice", Recipient: "bob", Sealed: setByte(sealed, 1, 0x07), Error: vectorErrorCiphertext},
		{Name: "reserved kind 0x08", Sender: "alice", Recipient: "bob", Sealed: setByte(sealed, SlotSize+1, 0x08), Error: vectorErrorCiphertext},
		{Name: "wrong version byte of the body", Sender: "alice", Recipient: "bob", Sealed: flip(sealed, SlotSize), Error: vectorErrorCiphertext},
	}

	// Sealed data for many recipients.
	names := []string{"alice", "bob", "carol"}
	all := map[string]*Identity{"alice": alice, "bob": bob, "carol": carol}
	many := func(name string, sender string, count int, opts ...Option) vectorSealedMany {
		keys := make([][]byte, count)
		vector := vectorSealedMany{Name: name, Sender: sender, Data: text, Slots: make([]vectorSlot, count)}
		for n := range keys {
			vector.Slots[n].Recipient = names[(n+1)%len(names)]
			keys[n] = all[vector.Slots[n].Recipient].PublicKey()
		}
		body, slots, err := all[sender].SealMany(text, keys, opts...)
		if err != nil {
			t.Fatal(err)
		}
		vector.Body = body
		for n := range slots {
			vector.Slots[n].Slot = slots[n]
		}
		return vector
	}
	two := many("2 recipients", "alice", 2)
	// The slots of the two recipients in the opposite sequence, and a slot
	// that bob made for alice with his salt.
	mixed2 := vectorSealedMany{Name: "2 recipients, slots that are not correct", Sender: "alice", Body: two.Body, Data: text,
		Slots: []vectorSlot{
			{Recipient: "bob", Slot: two.Slots[1].Slot, Error: vectorErrorCiphertext},
			{Recipient: "carol", Slot: two.Slots[0].Slot, Error: vectorErrorCiphertext},
			{Recipient: "bob", Slot: flip(two.Slots[0].Slot, headerSize+10), Error: vectorErrorCiphertext},
		}}
	twoSalt, twoSecret := openSlot(t, bob, two.Slots[0].Slot)
	alicePublic, err := parsePublicKey(alice.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	mixed2.Slots = append(mixed2.Slots, vectorSlot{Recipient: "alice", Error: vectorErrorSignature,
		Slot: must(alicePublic.encrypt(kindSlot, purposeSlot, append(bytes.Clone(twoSalt), twoSecret...)))})
	sixteen := many("16 recipients, with a context and padding to 128 bytes", "carol", 16, WithContext(context), WithPadding(128))
	sixteen.Context = context
	file.SealedMany = []vectorSealedMany{
		many("1 recipient", "alice", 1),
		two,
		mixed2,
		sixteen,
	}

	// The sealed data of release 0.0.2 had a different format. If the old
	// file has no vectors for many recipients, its sealed data is in that
	// format, and it does not stay.
	if len(old.SealedMany) == 0 {
		old.Sealed = nil
	}
	file.PublicKeys = keepVectors(old.PublicKeys, file.PublicKeys, func(v vectorPublicKey) string { return v.Name })
	file.Signatures = keepVectors(old.Signatures, file.Signatures, func(v vectorSignature) string { return v.Name })
	file.Ciphertexts = keepVectors(old.Ciphertexts, file.Ciphertexts, func(v vectorCiphertext) string { return v.Name })
	file.Sealed = keepVectors(old.Sealed, file.Sealed, func(v vectorSealed) string { return v.Name })
	file.SealedMany = keepVectors(old.SealedMany, file.SealedMany, func(v vectorSealedMany) string { return v.Name })

	content, err := json.MarshalIndent(file, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(vectorsPath), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(vectorsPath, append(content, '\n'), 0o644); err != nil {
		t.Fatal(err)
	}
}

// keepVectors returns the new vectors. If the old file has a vector with
// the same name, the result contains the old vector.
func keepVectors[V any](old, made []V, name func(V) string) []V {
	kept := map[string]V{}
	for _, vector := range old {
		kept[name(vector)] = vector
	}
	result := make([]V, 0, len(made))
	for _, vector := range made {
		if previous, found := kept[name(vector)]; found {
			vector = previous
		}
		result = append(result, vector)
	}
	return result
}

func setByte(data []byte, index int, value byte) []byte {
	changed := bytes.Clone(data)
	changed[index] = value
	return changed
}
