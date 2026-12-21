package pqseal

import (
	"bytes"
	"crypto/sha512"
	"errors"
	"math/big"
	"testing"
)

func newTestIdentity(t *testing.T) *Identity {
	t.Helper()
	identity, err := NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	return identity
}

// flip returns a copy of data with one bit changed at the index.
func flip(data []byte, index int) []byte {
	changed := bytes.Clone(data)
	changed[index] ^= 0x01
	return changed
}

func TestSizes(t *testing.T) {
	sizes := []struct {
		name      string
		got, want int
	}{
		{"PublicKeySize", PublicKeySize, 4292},
		{"PrivateKeySize", PrivateKeySize, 162},
		{"SignatureSize", SignatureSize, 4693},
		{"EncryptOverhead", EncryptOverhead, 1651},
		{"FingerprintSize", FingerprintSize, 64},
		{"SealOverhead", SealOverhead, 6408},
		{"MaxDataSize", MaxDataSize, 16777216},
	}
	for _, size := range sizes {
		if size.got != size.want {
			t.Errorf("%s = %d, want %d", size.name, size.got, size.want)
		}
	}

	alice := newTestIdentity(t)
	if got := len(alice.PublicKey()); got != PublicKeySize {
		t.Errorf("public key has %d bytes, want %d", got, PublicKeySize)
	}
	if got := len(alice.PrivateKey()); got != PrivateKeySize {
		t.Errorf("private key has %d bytes, want %d", got, PrivateKeySize)
	}
}

func TestLoadIdentity(t *testing.T) {
	alice := newTestIdentity(t)
	private := alice.PrivateKey()

	loaded, err := LoadIdentity(private)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(loaded.PublicKey(), alice.PublicKey()) {
		t.Error("the loaded identity has a different public key")
	}
	if !bytes.Equal(loaded.PrivateKey(), private) {
		t.Error("the loaded identity has a different private key")
	}

	// The loaded identity must use the same keys.
	signature, err := loaded.Sign([]byte("data"))
	if err != nil {
		t.Fatal(err)
	}
	if !Verify(signature, []byte("data"), alice.PublicKey()) {
		t.Error("a signature from the loaded identity is not valid")
	}
	ciphertext, err := Encrypt([]byte("data"), alice.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := loaded.Decrypt(ciphertext); err != nil {
		t.Errorf("the loaded identity cannot decrypt: %v", err)
	}

	invalid := map[string][]byte{
		"empty":         {},
		"short":         private[:len(private)-1],
		"long":          append(bytes.Clone(private), 0),
		"wrong version": append([]byte{0x02}, private[1:]...),
		"wrong kind":    append([]byte{version, kindPublicKey}, private[2:]...),
		"zero ecdsa":    zeroRange(private, headerSize+mldsaSeedSize, p256ScalarSize),
		"zero ecdh":     zeroRange(private, PrivateKeySize-p256ScalarSize, p256ScalarSize),
	}
	for name, data := range invalid {
		if _, err := LoadIdentity(data); !errors.Is(err, ErrInvalidPrivateKey) {
			t.Errorf("%s: error = %v, want ErrInvalidPrivateKey", name, err)
		}
	}
}

func zeroRange(data []byte, offset, size int) []byte {
	changed := bytes.Clone(data)
	clear(changed[offset : offset+size])
	return changed
}

func TestSignVerify(t *testing.T) {
	alice, bob := newTestIdentity(t), newTestIdentity(t)
	data := []byte("location 52.37, 4.89")

	signature, err := alice.Sign(data)
	if err != nil {
		t.Fatal(err)
	}
	if len(signature) != SignatureSize {
		t.Fatalf("signature has %d bytes, want %d", len(signature), SignatureSize)
	}
	if !Verify(signature, data, alice.PublicKey()) {
		t.Fatal("a correct signature is not valid")
	}

	empty, err := alice.Sign(nil)
	if err != nil {
		t.Fatal(err)
	}
	if !Verify(empty, []byte{}, alice.PublicKey()) {
		t.Error("a signature of empty data is not valid")
	}

	mldsaOffset := headerSize
	ecdsaOffset := headerSize + mldsaSignatureSize
	invalid := map[string]struct{ signature, data, publicKey []byte }{
		"different data":     {signature, []byte("location 0, 0"), alice.PublicKey()},
		"different key":      {signature, data, bob.PublicKey()},
		"ML-DSA changed":     {flip(signature, mldsaOffset+100), data, alice.PublicKey()},
		"ECDSA r changed":    {flip(signature, ecdsaOffset+5), data, alice.PublicKey()},
		"ECDSA s changed":    {flip(signature, ecdsaOffset+40), data, alice.PublicKey()},
		"wrong version":      {flip(signature, 0), data, alice.PublicKey()},
		"wrong kind":         {flip(signature, 1), data, alice.PublicKey()},
		"short":              {signature[:len(signature)-1], data, alice.PublicKey()},
		"long":               {append(bytes.Clone(signature), 0), data, alice.PublicKey()},
		"empty":              {nil, data, alice.PublicKey()},
		"bad public key":     {signature, data, alice.PublicKey()[:100]},
		"key is a signature": {signature, data, signature},
	}
	for name, test := range invalid {
		if Verify(test.signature, test.data, test.publicKey) {
			t.Errorf("%s: the signature is valid, want not valid", name)
		}
	}
}

// A signature is valid only if the two parts are valid.
func TestSignatureNeedsTwoParts(t *testing.T) {
	alice, bob := newTestIdentity(t), newTestIdentity(t)
	data := []byte("data")
	fromAlice, err := alice.Sign(data)
	if err != nil {
		t.Fatal(err)
	}
	fromBob, err := bob.Sign(data)
	if err != nil {
		t.Fatal(err)
	}
	split := headerSize + mldsaSignatureSize

	// The ML-DSA part of Alice with the ECDSA part of Bob.
	mixed := append(bytes.Clone(fromAlice[:split]), fromBob[split:]...)
	for name, key := range map[string][]byte{"alice": alice.PublicKey(), "bob": bob.PublicKey()} {
		if Verify(mixed, data, key) {
			t.Errorf("a mixed signature is valid for the key of %s", name)
		}
	}

	// A public key with the ML-DSA key of Alice and the ECDSA key of Bob
	// must not accept the signature of Alice.
	keySplit := headerSize + mldsaPublicKeySize
	mixedKey := append(bytes.Clone(alice.PublicKey()[:keySplit]), bob.PublicKey()[keySplit:]...)
	if Verify(fromAlice, data, mixedKey) {
		t.Error("a signature is valid for a mixed public key")
	}
}

// The format permits only the low value of s in the ECDSA part.
func TestSignatureLowS(t *testing.T) {
	alice := newTestIdentity(t)
	data := []byte("data")
	sOffset := headerSize + mldsaSignatureSize + p256ScalarSize

	for range 16 {
		signature, err := alice.Sign(data)
		if err != nil {
			t.Fatal(err)
		}
		s := new(big.Int).SetBytes(signature[sOffset:])
		if s.Cmp(p256HalfOrder) > 0 {
			t.Fatal("Sign made a signature with a high value of s")
		}
		high := new(big.Int).Sub(p256Order, s)
		changed := bytes.Clone(signature)
		high.FillBytes(changed[sOffset:])
		if Verify(changed, data, alice.PublicKey()) {
			t.Fatal("a signature with a high value of s is valid")
		}
	}
}

func TestSignPurposesAreSeparate(t *testing.T) {
	alice := newTestIdentity(t)

	// A signature from a sealed message must not be valid as a signature
	// from Sign, also if the signed bytes have the same size.
	public, err := parsePublicKey(alice.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	digest := make([]byte, 64)
	signature, err := alice.sign(purposeSealSign, digest)
	if err != nil {
		t.Fatal(err)
	}
	if !public.verify(signature, purposeSealSign, digest) {
		t.Fatal("a correct internal signature is not valid")
	}
	if public.verify(signature, purposeSign, digest) {
		t.Error("a signature is valid for a different purpose")
	}
}

func TestEncryptDecrypt(t *testing.T) {
	alice, bob := newTestIdentity(t), newTestIdentity(t)

	for _, size := range []int{0, 1, 100, 70000} {
		data := bytes.Repeat([]byte{0xA5}, size)
		ciphertext, err := Encrypt(data, bob.PublicKey())
		if err != nil {
			t.Fatal(err)
		}
		if got, want := len(ciphertext), size+EncryptOverhead; got != want {
			t.Errorf("ciphertext has %d bytes, want %d", got, want)
		}
		decrypted, err := bob.Decrypt(ciphertext)
		if err != nil {
			t.Fatalf("size %d: %v", size, err)
		}
		if !bytes.Equal(decrypted, data) {
			t.Errorf("size %d: the decrypted data is different", size)
		}
	}

	data := []byte("location 52.37, 4.89")
	ciphertext, err := Encrypt(data, bob.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	second, err := Encrypt(data, bob.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(ciphertext, second) {
		t.Error("two ciphertexts of the same data are equal")
	}

	if _, err := alice.Decrypt(ciphertext); !errors.Is(err, ErrInvalidCiphertext) {
		t.Errorf("different recipient: error = %v, want ErrInvalidCiphertext", err)
	}

	ephemeralOffset := headerSize
	mlkemOffset := headerSize + p256PublicKeySize
	dataOffset := headerSize + responseSize
	invalid := map[string][]byte{
		"ephemeral key changed": flip(ciphertext, ephemeralOffset+10),
		"ephemeral key format":  flip(ciphertext, ephemeralOffset),
		"ML-KEM changed":        flip(ciphertext, mlkemOffset+500),
		"data changed":          flip(ciphertext, dataOffset),
		"tag changed":           flip(ciphertext, len(ciphertext)-1),
		"wrong version":         flip(ciphertext, 0),
		"wrong kind":            flip(ciphertext, 1),
		"short":                 ciphertext[:EncryptOverhead-1],
		"one byte removed":      ciphertext[:len(ciphertext)-1],
		"one byte added":        append(bytes.Clone(ciphertext), 0),
		"empty":                 nil,
	}
	for name, changed := range invalid {
		if _, err := bob.Decrypt(changed); !errors.Is(err, ErrInvalidCiphertext) {
			t.Errorf("%s: error = %v, want ErrInvalidCiphertext", name, err)
		}
	}

	if _, err := Encrypt(data, bob.PublicKey()[:100]); !errors.Is(err, ErrInvalidPublicKey) {
		t.Errorf("bad public key: error = %v, want ErrInvalidPublicKey", err)
	}
}

// The ciphertext must depend on all the public keys of the recipient.
func TestCiphertextIsBoundToRecipient(t *testing.T) {
	alice, bob := newTestIdentity(t), newTestIdentity(t)

	// An identity with the encryption keys of Bob and the signature keys of
	// Alice has a different public key. Thus it must not decrypt.
	mixed := &Identity{mldsa: alice.mldsa, ecdsa: alice.ecdsa, mlkem: bob.mlkem, ecdh: bob.ecdh}
	rebuilt, err := newIdentity(mixed.mldsa, mixed.ecdsa, mixed.mlkem, mixed.ecdh)
	if err != nil {
		t.Fatal(err)
	}
	ciphertext, err := Encrypt([]byte("data"), bob.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := rebuilt.Decrypt(ciphertext); !errors.Is(err, ErrInvalidCiphertext) {
		t.Errorf("error = %v, want ErrInvalidCiphertext", err)
	}
}

func TestSealOpen(t *testing.T) {
	alice, bob, carol := newTestIdentity(t), newTestIdentity(t), newTestIdentity(t)

	for _, size := range []int{0, 1, 100, 70000} {
		data := bytes.Repeat([]byte{0x5A}, size)
		sealed, err := alice.Seal(data, bob.PublicKey())
		if err != nil {
			t.Fatal(err)
		}
		if got, want := len(sealed), size+SealOverhead; got != want {
			t.Errorf("sealed data has %d bytes, want %d", got, want)
		}
		opened, err := bob.Open(sealed, alice.PublicKey())
		if err != nil {
			t.Fatalf("size %d: %v", size, err)
		}
		if !bytes.Equal(opened, data) {
			t.Errorf("size %d: the opened data is different", size)
		}
	}

	data := []byte("location 52.37, 4.89")
	sealed, err := alice.Seal(data, bob.PublicKey())
	if err != nil {
		t.Fatal(err)
	}

	if _, err := bob.Open(sealed, carol.PublicKey()); !errors.Is(err, ErrInvalidSignature) {
		t.Errorf("different sender: error = %v, want ErrInvalidSignature", err)
	}
	if _, err := carol.Open(sealed, alice.PublicKey()); !errors.Is(err, ErrInvalidCiphertext) {
		t.Errorf("different recipient: error = %v, want ErrInvalidCiphertext", err)
	}
	if _, err := bob.Open(flip(sealed, len(sealed)-1), alice.PublicKey()); !errors.Is(err, ErrInvalidCiphertext) {
		t.Errorf("changed data: error = %v, want ErrInvalidCiphertext", err)
	}
	if _, err := bob.Open(sealed, alice.PublicKey()[:100]); !errors.Is(err, ErrInvalidPublicKey) {
		t.Errorf("bad sender key: error = %v, want ErrInvalidPublicKey", err)
	}
	if _, err := alice.Seal(data, bob.PublicKey()[:100]); !errors.Is(err, ErrInvalidPublicKey) {
		t.Errorf("bad recipient key: error = %v, want ErrInvalidPublicKey", err)
	}

	// Sealed data and a ciphertext are different formats.
	if _, err := bob.Decrypt(sealed); !errors.Is(err, ErrInvalidCiphertext) {
		t.Errorf("Decrypt of sealed data: error = %v, want ErrInvalidCiphertext", err)
	}
	ciphertext, err := Encrypt(data, bob.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := bob.Open(ciphertext, alice.PublicKey()); !errors.Is(err, ErrInvalidCiphertext) {
		t.Errorf("Open of a ciphertext: error = %v, want ErrInvalidCiphertext", err)
	}
	// The kind byte alone must not change one format into the other.
	asCiphertext := bytes.Clone(sealed)
	asCiphertext[1] = kindCiphertext
	if _, err := bob.Decrypt(asCiphertext); !errors.Is(err, ErrInvalidCiphertext) {
		t.Errorf("Decrypt of sealed data with a changed kind: error = %v, want ErrInvalidCiphertext", err)
	}
}

// The recipient must not be able to send the signed data to a different
// person as if it came from the sender.
func TestSealPreventsForwarding(t *testing.T) {
	alice, bob, carol := newTestIdentity(t), newTestIdentity(t), newTestIdentity(t)
	sealed, err := alice.Seal([]byte("meet me at 10"), bob.PublicKey())
	if err != nil {
		t.Fatal(err)
	}

	// Bob decrypts the sealed data and gets the signature of Alice.
	inner, err := bob.decrypt(kindSealed, purposeSealEncrypt, sealed)
	if err != nil {
		t.Fatal(err)
	}
	// Bob encrypts the signature and the data again, for Carol.
	carolPublic, err := parsePublicKey(carol.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	forwarded, err := carolPublic.encrypt(kindSealed, purposeSealEncrypt, inner)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := carol.Open(forwarded, alice.PublicKey()); !errors.Is(err, ErrInvalidSignature) {
		t.Errorf("forwarded data: error = %v, want ErrInvalidSignature", err)
	}
}

// The fingerprint is the SHA-512 hash of the public key bytes.
func TestFingerprint(t *testing.T) {
	alice, bob := newTestIdentity(t), newTestIdentity(t)
	fingerprint, err := Fingerprint(alice.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	want := sha512.Sum512(alice.PublicKey())
	if len(fingerprint) != FingerprintSize || !bytes.Equal(fingerprint, want[:]) {
		t.Error("the fingerprint is not the SHA-512 hash of the public key")
	}
	other, err := Fingerprint(bob.PublicKey())
	if err != nil || bytes.Equal(other, fingerprint) {
		t.Error("two public keys have the same fingerprint")
	}
	if _, err := Fingerprint(alice.PublicKey()[1:]); !errors.Is(err, ErrInvalidPublicKey) {
		t.Errorf("Fingerprint of an incorrect public key: error = %v", err)
	}
}

func TestValidPublicKey(t *testing.T) {
	alice := newTestIdentity(t)
	public := alice.PublicKey()
	if !ValidPublicKey(public) {
		t.Error("a correct public key is not valid")
	}
	changed := bytes.Clone(public)
	changed[1] = kindSignature
	for name, key := range map[string][]byte{
		"empty": nil, "short": public[:len(public)-1], "long": append(bytes.Clone(public), 0),
		"kind": changed, "private key": alice.PrivateKey(),
	} {
		if ValidPublicKey(key) {
			t.Errorf("%s: an incorrect public key is valid", name)
		}
	}
}

// OpenFrom finds the sender in a list with the fingerprint in the sealed
// data.
func TestOpenFrom(t *testing.T) {
	alice, bob, carol, dave := newTestIdentity(t), newTestIdentity(t), newTestIdentity(t), newTestIdentity(t)
	data := []byte("52.37, 4.89")
	sealed, err := carol.Seal(data, bob.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	senders := [][]byte{alice.PublicKey(), carol.PublicKey(), dave.PublicKey()}
	got, sender, err := bob.OpenFrom(sealed, senders)
	if err != nil || !bytes.Equal(got, data) || !bytes.Equal(sender, carol.PublicKey()) {
		t.Fatalf("OpenFrom: sender found = %v, error = %v", bytes.Equal(sender, carol.PublicKey()), err)
	}
	// The sender is not in the list.
	if got, sender, err := bob.OpenFrom(sealed, [][]byte{alice.PublicKey(), dave.PublicKey()}); !errors.Is(err, ErrInvalidSignature) || got != nil || sender != nil {
		t.Errorf("sender not in the list: error = %v", err)
	}
	if _, _, err := bob.OpenFrom(sealed, nil); !errors.Is(err, ErrInvalidSignature) {
		t.Errorf("empty list: error = %v", err)
	}
	if _, _, err := bob.OpenFrom(sealed, [][]byte{carol.PublicKey(), {1, 2, 3}}); !errors.Is(err, ErrInvalidPublicKey) {
		t.Errorf("incorrect public key in the list: error = %v", err)
	}
	// A different recipient cannot decrypt.
	if _, _, err := dave.OpenFrom(sealed, senders); !errors.Is(err, ErrInvalidCiphertext) {
		t.Errorf("different recipient: error = %v", err)
	}
	// The fingerprint of a sender in the list, but the signature of a
	// different person: an attacker cannot select the sender.
	bobPublic, err := parsePublicKey(bob.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	inner, err := bob.decrypt(kindSealed, purposeSealEncrypt, sealed)
	if err != nil {
		t.Fatal(err)
	}
	forged, err := bobPublic.encrypt(kindSealed, purposeSealEncrypt,
		append(bytes.Clone(alice.publicHash[:]), inner[FingerprintSize:]...))
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := bob.OpenFrom(forged, senders); !errors.Is(err, ErrInvalidSignature) {
		t.Errorf("fingerprint of a different sender: error = %v", err)
	}
}
