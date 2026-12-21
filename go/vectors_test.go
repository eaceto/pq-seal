package pqseal

import (
	"bytes"
	"crypto/sha512"
	"encoding/json"
	"errors"
	"flag"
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
	Sealed    []byte `json:"sealed"`
	// Data is the expected result. It is null if Error is set.
	Data  []byte `json:"data"`
	Error string `json:"error,omitempty"`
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
		len(file.Ciphertexts) == 0 || len(file.Sealed) == 0 {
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
		if got := Verify(vector.Signature, vector.Data, public); got != vector.Valid {
			t.Errorf("signature %q: valid = %v, want %v", vector.Name, got, vector.Valid)
		}
	}

	for _, vector := range file.Ciphertexts {
		data, err := identities[vector.Recipient].Decrypt(vector.Ciphertext)
		checkVector(t, "ciphertext", vector.Name, data, err, vector.Data, vector.Error)
	}

	for _, vector := range file.Sealed {
		sender := file.Identities[vector.Sender].PublicKey
		data, err := identities[vector.Recipient].Open(vector.Sealed, sender)
		checkVector(t, "sealed", vector.Name, data, err, vector.Data, vector.Error)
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
		{"kind byte of sealed data", "bob", setByte(ciphertext, 1, kindSealed), nil, vectorErrorCiphertext},
		{"reserved kind 0x07", "bob", setByte(ciphertext, 1, 0x07), nil, vectorErrorCiphertext},
		{"reserved kind 0x08", "bob", setByte(ciphertext, 1, 0x08), nil, vectorErrorCiphertext},
		{"one byte removed", "bob", ciphertext[:len(ciphertext)-1], nil, vectorErrorCiphertext},
		{"shorter than the minimum", "bob", ciphertext[:EncryptOverhead-1], nil, vectorErrorCiphertext},
	}

	// Sealed data.
	sealed := must(alice.Seal(text, bob.PublicKey()))
	inner := must(bob.decrypt(kindSealed, purposeSealEncrypt, sealed))
	carolPublic, err := parsePublicKey(carol.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	forwarded := must(carolPublic.encrypt(kindSealed, purposeSealEncrypt, inner))
	sealedZeroSecret := must(bobPublic.encryptWith(ephemeralWithZeroSecret(t, bobPublic),
		kindSealed, purposeSealEncrypt, inner))
	// A plain signature from Sign, put in sealed data, must not be accepted.
	plainSignature := must(bobPublic.encrypt(kindSealed, purposeSealEncrypt,
		append(append(bytes.Clone(alice.publicHash[:]), signature...), text...)))
	// The fingerprint of a different sender before a correct signature.
	otherFingerprint := must(bobPublic.encrypt(kindSealed, purposeSealEncrypt,
		append(bytes.Clone(carol.publicHash[:]), inner[FingerprintSize:]...)))
	noSignature := must(bobPublic.encrypt(kindSealed, purposeSealEncrypt, text))
	// Sealed data with a correct tag and one byte less than a fingerprint
	// and a signature. It has 6407 bytes. A library must reject it before it uses the private
	// keys.
	shortInner := must(bobPublic.encrypt(kindSealed, purposeSealEncrypt, inner[:FingerprintSize+SignatureSize-1]))

	file.Sealed = []vectorSealed{
		{"text", "alice", "bob", sealed, text, ""},
		{"empty data", "bob", "alice", must(bob.Seal(nil, alice.PublicKey())), []byte{}, ""},
		{"4096 bytes of data", "carol", "alice", must(carol.Seal(long, alice.PublicKey())), long, ""},
		{"ECDH secret starts with a zero byte", "alice", "bob", sealedZeroSecret, text, ""},
		{"different sender", "carol", "bob", sealed, nil, vectorErrorSignature},
		{"different recipient", "alice", "carol", sealed, nil, vectorErrorCiphertext},
		{"forwarded from bob to carol", "alice", "carol", forwarded, nil, vectorErrorSignature},
		{"signature from Sign in sealed data", "alice", "bob", plainSignature, nil, vectorErrorSignature},
		{"fingerprint of a different sender", "alice", "bob", otherFingerprint, nil, vectorErrorSignature},
		{"no signature in sealed data", "alice", "bob", noSignature, nil, vectorErrorCiphertext},
		{"tag changed", "alice", "bob", flip(sealed, len(sealed)-1), nil, vectorErrorCiphertext},
		{"kind byte of a ciphertext", "alice", "bob", setByte(sealed, 1, kindCiphertext), nil, vectorErrorCiphertext},
		{"reserved kind 0x07", "alice", "bob", setByte(sealed, 1, 0x07), nil, vectorErrorCiphertext},
		{"reserved kind 0x08", "alice", "bob", setByte(sealed, 1, 0x08), nil, vectorErrorCiphertext},
		{"one byte shorter than the minimum", "alice", "bob", shortInner, nil, vectorErrorCiphertext},
	}

	file.PublicKeys = keepVectors(old.PublicKeys, file.PublicKeys, func(v vectorPublicKey) string { return v.Name })
	file.Signatures = keepVectors(old.Signatures, file.Signatures, func(v vectorSignature) string { return v.Name })
	file.Ciphertexts = keepVectors(old.Ciphertexts, file.Ciphertexts, func(v vectorCiphertext) string { return v.Name })
	file.Sealed = keepVectors(old.Sealed, file.Sealed, func(v vectorSealed) string { return v.Name })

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
