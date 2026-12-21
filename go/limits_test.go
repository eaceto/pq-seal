package pqseal

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"errors"
	"math/big"
	"testing"
)

// smallPoint returns a P-256 point with a small X value in two encodings.
// The first encoding is correct. The second encoding has X plus the prime of
// the field, which is the same point for a library that does not examine
// the range of the coordinates.
func smallPoint(t *testing.T) (canonical, notCanonical []byte) {
	t.Helper()
	parameters := elliptic.P256().Params()
	prime := parameters.P
	three := big.NewInt(3)
	x := new(big.Int)
	for {
		x.Add(x, big.NewInt(1))
		// y^2 = x^3 - 3x + b
		square := new(big.Int).Exp(x, three, prime)
		square.Sub(square, new(big.Int).Mul(three, x))
		square.Add(square, parameters.B).Mod(square, prime)
		y := new(big.Int).ModSqrt(square, prime)
		if y == nil {
			continue
		}
		large := new(big.Int).Add(x, prime)
		if large.BitLen() > 8*p256ScalarSize {
			t.Fatal("the X value plus the prime does not fit in 32 bytes")
		}
		encode := func(x *big.Int) []byte {
			point := make([]byte, p256PublicKeySize)
			point[0] = 0x04
			x.FillBytes(point[1 : 1+p256ScalarSize])
			y.FillBytes(point[1+p256ScalarSize:])
			return point
		}
		return encode(x), encode(large)
	}
}

// ephemeralWithZeroSecret returns an ephemeral key that gives an ECDH secret
// with a first byte of zero for the recipient. One key in 256 does this.
func ephemeralWithZeroSecret(t *testing.T, recipient *publicKey) *ecdh.PrivateKey {
	t.Helper()
	for range 1 << 20 {
		ephemeral, err := ecdh.P256().GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		secret, err := ephemeral.ECDH(recipient.ecdh)
		if err != nil {
			t.Fatal(err)
		}
		if secret[0] == 0 {
			return ephemeral
		}
	}
	t.Fatal("found no ephemeral key")
	return nil
}

// signatureWithZeroByte signs the data until the byte at the offset is
// zero.
func signatureWithZeroByte(t *testing.T, identity *Identity, data []byte, offset int) []byte {
	t.Helper()
	for range 1 << 20 {
		signature, err := identity.Sign(data)
		if err != nil {
			t.Fatal(err)
		}
		if signature[offset] == 0 {
			return signature
		}
	}
	t.Fatal("found no signature")
	return nil
}

// ecdsaPart signs the message with only the ECDSA key of the identity and
// returns r and s. An attacker with an identity can do this.
func ecdsaPart(t *testing.T, identity *Identity, message []byte) (r, s *big.Int) {
	t.Helper()
	hash := sha256.Sum256(message)
	r, s, err := ecdsa.Sign(rand.Reader, identity.ecdsa, hash[:])
	if err != nil {
		t.Fatal(err)
	}
	if s.Cmp(p256HalfOrder) > 0 {
		s.Sub(p256Order, s)
	}
	return r, s
}

// A signature from Sign is valid only for the full public key of the
// signer. A different public key that contains some of the same keys must
// not accept it.
func TestSignatureIsBoundToThePublicKey(t *testing.T) {
	alice, eve := newTestIdentity(t), newTestIdentity(t)
	a, e := alice.PublicKey(), eve.PublicKey()
	data := []byte("data")
	fromAlice, err := alice.Sign(data)
	if err != nil {
		t.Fatal(err)
	}
	fromEve, err := eve.Sign(data)
	if err != nil {
		t.Fatal(err)
	}
	if !Verify(fromAlice, data, a) {
		t.Fatal("the signature is not valid for the signer")
	}

	ecdsaKey := headerSize + mldsaPublicKeySize
	mlkemKey := ecdsaKey + p256PublicKeySize
	ecdsaPartOffset := headerSize + mldsaSignatureSize
	join := func(parts ...[]byte) []byte { return bytes.Join(parts, nil) }

	// The signing keys of alice with the encryption keys of eve.
	encryptionChanged := join(a[:mlkemKey], e[mlkemKey:])
	// The ML-DSA key of alice with the other keys of eve.
	ecdsaChanged := join(a[:ecdsaKey], e[ecdsaKey:])
	// The ML-DSA key of eve with the ECDSA key of alice.
	mldsaChanged := join(e[:ecdsaKey], a[ecdsaKey:mlkemKey], e[mlkemKey:])
	for name, key := range map[string][]byte{
		"encryption keys changed": encryptionChanged,
		"ECDSA key changed":       ecdsaChanged,
		"ML-DSA key changed":      mldsaChanged,
	} {
		if _, err := parsePublicKey(key); err != nil {
			t.Fatalf("%s: the public key is not correct: %v", name, err)
		}
		if Verify(fromAlice, data, key) {
			t.Errorf("%s: the public key accepts the signature of alice", name)
		}
	}

	// Parts of two signatures.
	if Verify(join(fromAlice[:ecdsaPartOffset], fromEve[ecdsaPartOffset:]), data, ecdsaChanged) {
		t.Error("the public key accepts the ML-DSA part of alice with the ECDSA part of eve")
	}
	if Verify(join(fromEve[:ecdsaPartOffset], fromAlice[ecdsaPartOffset:]), data, mldsaChanged) {
		t.Error("the public key accepts the ML-DSA part of eve with the ECDSA part of alice")
	}

	// Eve makes her ECDSA part for the changed public key. The ML-DSA part
	// of alice is for the public key of alice, thus it is not valid.
	keyHash := sha512.Sum512(ecdsaChanged)
	digest := sha512.Sum512(data)
	r, s := ecdsaPart(t, eve, signedMessage(purposeSign, keyHash[:], digest[:]))
	adapted := encodeSignature(fromAlice[headerSize:ecdsaPartOffset], r, s)
	if Verify(adapted, data, ecdsaChanged) {
		t.Error("the public key accepts the ML-DSA part of alice with a new ECDSA part of eve")
	}

	// A signed message without the public key is not valid.
	withoutKey, err := alice.sign(purposeSign, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	if Verify(withoutKey, data, a) {
		t.Error("a signature without the public key in the signed message is valid")
	}
}

func TestMaximumDataSize(t *testing.T) {
	alice, bob := newTestIdentity(t), newTestIdentity(t)
	maximum := bytes.Repeat([]byte{0xA5}, MaxDataSize)
	tooLarge := make([]byte, MaxDataSize+1)

	ciphertext, err := Encrypt(maximum, bob.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	if len(ciphertext) != MaxDataSize+EncryptOverhead {
		t.Errorf("ciphertext has %d bytes, want %d", len(ciphertext), MaxDataSize+EncryptOverhead)
	}
	if data, err := bob.Decrypt(ciphertext); err != nil || !bytes.Equal(data, maximum) {
		t.Errorf("Decrypt of the maximum size: error = %v", err)
	}
	sealed, err := alice.Seal(maximum, bob.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	if len(sealed) != MaxDataSize+SealOverhead {
		t.Errorf("sealed data has %d bytes, want %d", len(sealed), MaxDataSize+SealOverhead)
	}
	if data, err := bob.Open(sealed, alice.PublicKey()); err != nil || !bytes.Equal(data, maximum) {
		t.Errorf("Open of the maximum size: error = %v", err)
	}

	if _, err := Encrypt(tooLarge, bob.PublicKey()); !errors.Is(err, ErrDataTooLarge) {
		t.Errorf("Encrypt: error = %v, want ErrDataTooLarge", err)
	}
	if _, err := alice.Seal(tooLarge, bob.PublicKey()); !errors.Is(err, ErrDataTooLarge) {
		t.Errorf("Seal: error = %v, want ErrDataTooLarge", err)
	}
	// An incorrect public key is the first error.
	if _, err := Encrypt(tooLarge, nil); !errors.Is(err, ErrInvalidPublicKey) {
		t.Errorf("Encrypt with no public key: error = %v, want ErrInvalidPublicKey", err)
	}

	// Sign has no maximum, because a signature does not contain the data.
	signature, err := alice.Sign(tooLarge)
	if err != nil || !Verify(signature, tooLarge, alice.PublicKey()) {
		t.Errorf("Sign of a large message: error = %v", err)
	}

	// A message that is too long is not correct. Its other bytes are
	// correct, thus only the size is the cause of the error.
	bobPublic, err := parsePublicKey(bob.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	long, err := bobPublic.encrypt(kindCiphertext, purposeEncrypt, tooLarge)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := bob.Decrypt(long); !errors.Is(err, ErrInvalidCiphertext) {
		t.Errorf("Decrypt of a long ciphertext: error = %v, want ErrInvalidCiphertext", err)
	}
	if data, err := bob.decrypt(kindCiphertext, purposeEncrypt, long[:len(long)-1]); err == nil || data != nil {
		// One byte less is in the range, but then the tag is not correct.
		t.Error("Decrypt accepted a ciphertext with a removed byte")
	}
	longSealed, err := bobPublic.encrypt(kindSealed, purposeSealEncrypt, make([]byte, FingerprintSize+SignatureSize+MaxDataSize+1))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := bob.Open(longSealed, alice.PublicKey()); !errors.Is(err, ErrInvalidCiphertext) {
		t.Errorf("Open of long sealed data: error = %v, want ErrInvalidCiphertext", err)
	}
}

// The ECDH secret and the values r and s have a fixed size of 32 bytes. A
// value that starts with a zero byte keeps this byte.
func TestValuesWithLeadingZeroBytes(t *testing.T) {
	alice, bob := newTestIdentity(t), newTestIdentity(t)
	data := []byte("data")
	bobPublic, err := parsePublicKey(bob.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	ciphertext, err := bobPublic.encryptWith(ephemeralWithZeroSecret(t, bobPublic), kindCiphertext, purposeEncrypt, data)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := bob.Decrypt(ciphertext); err != nil || !bytes.Equal(got, data) {
		t.Errorf("Decrypt with a secret that starts with zero: error = %v", err)
	}

	rOffset := headerSize + mldsaSignatureSize
	for name, offset := range map[string]int{"r": rOffset, "s": rOffset + p256ScalarSize} {
		signature := signatureWithZeroByte(t, alice, data, offset)
		if len(signature) != SignatureSize || !Verify(signature, data, alice.PublicKey()) {
			t.Errorf("a signature with a value of %s that starts with zero is not valid", name)
		}
	}
}

// Sealed data contains a signature. Thus sealed data that has no space for a
// signature is not correct. The package must reject it before it uses the
// private keys.
func TestMinimumSizeOfSealedData(t *testing.T) {
	if minimum, maximum := innerSizes(kindSealed); minimum != FingerprintSize+SignatureSize || maximum != FingerprintSize+SignatureSize+MaxDataSize {
		t.Errorf("sealed data: inner sizes = %d to %d", minimum, maximum)
	}
	if minimum, maximum := innerSizes(kindCiphertext); minimum != 0 || maximum != MaxDataSize {
		t.Errorf("ciphertext: inner sizes = %d to %d", minimum, maximum)
	}

	alice, bob := newTestIdentity(t), newTestIdentity(t)

	// The minimum is sealed data for empty data.
	sealed, err := alice.Seal(nil, bob.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	if len(sealed) != SealOverhead {
		t.Fatalf("sealed data for empty data has %d bytes, want %d", len(sealed), SealOverhead)
	}
	data, err := bob.Open(sealed, alice.PublicKey())
	if err != nil || len(data) != 0 {
		t.Fatalf("Open of the minimum size: %d bytes, %v", len(data), err)
	}

	// Sealed data with one byte less and a correct tag. An attacker who has
	// the public key of the recipient can make it.
	recipient, err := parsePublicKey(bob.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	inner, err := bob.decrypt(kindSealed, purposeSealEncrypt, sealed)
	if err != nil {
		t.Fatal(err)
	}
	for _, size := range []int{FingerprintSize + SignatureSize - 1, 1, 0} {
		short, err := recipient.encrypt(kindSealed, purposeSealEncrypt, inner[:size])
		if err != nil {
			t.Fatal(err)
		}
		if len(short) != EncryptOverhead+size {
			t.Fatalf("the message has %d bytes, want %d", len(short), EncryptOverhead+size)
		}
		if _, err := bob.Open(short, alice.PublicKey()); !errors.Is(err, ErrInvalidCiphertext) {
			t.Errorf("Open with %d bytes: error = %v, want ErrInvalidCiphertext", len(short), err)
		}
		// The tag of the message is correct. Thus only the examination of
		// the size, which is before the private keys, can reject it here.
		if _, err := bob.decrypt(kindSealed, purposeSealEncrypt, short); !errors.Is(err, ErrInvalidCiphertext) {
			t.Errorf("decrypt of sealed data with %d bytes: error = %v, want ErrInvalidCiphertext", len(short), err)
		}
	}

	// A ciphertext has no signature. Its minimum does not change.
	ciphertext, err := Encrypt(nil, bob.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	if len(ciphertext) != EncryptOverhead {
		t.Fatalf("the ciphertext for empty data has %d bytes, want %d", len(ciphertext), EncryptOverhead)
	}
	if data, err := bob.Decrypt(ciphertext); err != nil || len(data) != 0 {
		t.Errorf("Decrypt of the minimum size: %d bytes, %v", len(data), err)
	}
}
