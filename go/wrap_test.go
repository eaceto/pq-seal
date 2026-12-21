package pqseal

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/pbkdf2"
	"crypto/sha512"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"testing"
)

func TestWrappedPrivateKey(t *testing.T) {
	identity := newTestIdentity(t)
	wrapped, err := identity.WrappedPrivateKey("correct horse battery staple")
	if err != nil {
		t.Fatal(err)
	}
	if len(wrapped) != WrappedPrivateKeySize || WrappedPrivateKeySize != 213 {
		t.Fatalf("size = %d, constant = %d", len(wrapped), WrappedPrivateKeySize)
	}
	if !bytes.Equal(wrapped[:7], []byte{0x01, 0x06, 0x01, 0x00, 0x09, 0x27, 0xc0}) {
		t.Fatalf("header = %x", wrapped[:7])
	}
	// The private key is not in the clear.
	private := identity.PrivateKey()
	if bytes.Contains(wrapped, private[2:34]) || bytes.Contains(wrapped, private[130:]) {
		t.Fatal("the wrapped key contains a part of the private key")
	}

	loaded, err := LoadWrappedIdentity(wrapped, "correct horse battery staple")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(loaded.PrivateKey(), private) || !bytes.Equal(loaded.PublicKey(), identity.PublicKey()) {
		t.Fatal("the loaded identity is different")
	}

	// A second wrap uses a different salt and a different nonce.
	again, err := identity.WrappedPrivateKey("correct horse battery staple")
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(again[7:23], wrapped[7:23]) || bytes.Equal(again[23:35], wrapped[23:35]) {
		t.Fatal("the salt or the nonce is the same")
	}

	if _, err := LoadWrappedIdentity(wrapped, "correct horse battery stapl"); !errors.Is(err, ErrInvalidPassphrase) {
		t.Fatalf("incorrect passphrase: %v", err)
	}
	if _, err := LoadWrappedIdentity(wrapped, ""); !errors.Is(err, ErrInvalidPassphrase) {
		t.Fatalf("empty passphrase: %v", err)
	}
	if _, err := identity.WrappedPrivateKey(""); !errors.Is(err, ErrInvalidPassphrase) {
		t.Fatalf("empty passphrase: %v", err)
	}
}

func TestWrappedPrivateKeyRejectsChanges(t *testing.T) {
	identity := newTestIdentity(t)
	const passphrase = "a passphrase for the test"
	wrapped, err := identity.WrappedPrivateKey(passphrase)
	if err != nil {
		t.Fatal(err)
	}
	change := func(offset int, value byte) []byte {
		changed := bytes.Clone(wrapped)
		changed[offset] = value
		return changed
	}
	iterations := func(n uint32) []byte {
		changed := bytes.Clone(wrapped)
		binary.BigEndian.PutUint32(changed[3:7], n)
		return changed
	}
	format := map[string][]byte{
		"empty":               nil,
		"version":             change(0, 0x02),
		"kind":                change(1, kindPrivateKey),
		"key derivation":      change(2, 0x02),
		"short":               wrapped[:len(wrapped)-1],
		"long":                append(bytes.Clone(wrapped), 0),
		"header only":         wrapped[:2],
		"no iterations":       iterations(0),
		"few iterations":      iterations(wrapIterations - 1),
		"too many iterations": iterations(wrapMaxIterations + 1),
		"a private key":       identity.PrivateKey(),
	}
	for name, data := range format {
		if _, err := LoadWrappedIdentity(data, passphrase); !errors.Is(err, ErrInvalidPrivateKey) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// The salt, the nonce, the encrypted key and the tag. A different
	// number of iterations is a different key and different additional data.
	damaged := map[string][]byte{
		"salt":            change(7, wrapped[7]^1),
		"nonce":           change(23, wrapped[23]^1),
		"encrypted key":   change(35, wrapped[35]^1),
		"tag":             change(len(wrapped)-1, wrapped[len(wrapped)-1]^1),
		"more iterations": iterations(wrapIterations + 1),
	}
	for name, data := range damaged {
		if _, err := LoadWrappedIdentity(data, passphrase); !errors.Is(err, ErrInvalidPassphrase) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// A wrapped private key is not a private key.
	if _, err := LoadIdentity(wrapped); !errors.Is(err, ErrInvalidPrivateKey) {
		t.Errorf("LoadIdentity: %v", err)
	}
}

// The content must be a private key with a correct format.
func TestWrappedPrivateKeyContent(t *testing.T) {
	const passphrase = "a passphrase for the test"
	wrap := func(content []byte) []byte {
		wrapped := make([]byte, wrapHeaderSize+aeadNonceSize, WrappedPrivateKeySize)
		wrapped[0], wrapped[1], wrapped[2] = version, kindWrappedPrivateKey, kdfPBKDF2SHA512
		binary.BigEndian.PutUint32(wrapped[3:7], wrapIterations)
		aead, err := wrapCipher(passphrase, wrapped[:wrapHeaderSize])
		if err != nil {
			t.Fatal(err)
		}
		return aead.Seal(wrapped, wrapped[wrapHeaderSize:], content, wrapped[:wrapHeaderSize])
	}
	private := newTestIdentity(t).PrivateKey()
	if _, err := LoadWrappedIdentity(wrap(private), passphrase); err != nil {
		t.Fatal(err)
	}
	private[1] = kindPublicKey
	if _, err := LoadWrappedIdentity(wrap(private), passphrase); !errors.Is(err, ErrInvalidPrivateKey) {
		t.Fatalf("incorrect content: %v", err)
	}
}

// The key derivation agrees with a different implementation of PBKDF2 (the
// module hashlib of Python gave the expected key), and a wrapped private key
// that the test makes from the parts of the format can be loaded.
func TestWrappedPrivateKeyVector(t *testing.T) {
	private := newTestIdentity(t).PrivateKey()
	const passphrase = "pqseal test passphrase"
	salt := bytes.Repeat([]byte{0xa5}, wrapSaltSize)
	nonce := bytes.Repeat([]byte{0x5a}, aeadNonceSize)

	header := []byte{0x01, 0x06, 0x01, 0x00, 0x09, 0x27, 0xc0}
	header = append(header, salt...)
	key, err := pbkdf2.Key(sha512.New, passphrase, salt, 600000, 32)
	if err != nil {
		t.Fatal(err)
	}
	if got := hex.EncodeToString(key); got != "c769d40ce0ac6d04e126a21bbea9b901a096a89bad82cca3b992487893f2216c" {
		t.Fatalf("key = %s", got)
	}
	block, _ := aes.NewCipher(key)
	aead, _ := cipher.NewGCM(block)
	wrapped := aead.Seal(append(bytes.Clone(header), nonce...), nonce, private, header)

	identity, err := LoadWrappedIdentity(wrapped, passphrase)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(identity.PrivateKey(), private) {
		t.Fatal("the loaded identity is different")
	}
}
