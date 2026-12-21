package pqseal

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha512"
	"encoding/binary"
	"errors"
)

// ErrInvalidPassphrase tells that the passphrase is empty, or that it is not
// the passphrase of the wrapped private key. The package gives the same error
// if the wrapped private key is damaged.
var ErrInvalidPassphrase = errors.New("pqseal: invalid passphrase")

const (
	// WrappedPrivateKeySize is the size of a wrapped private key.
	WrappedPrivateKeySize = wrapHeaderSize + aeadNonceSize + PrivateKeySize + aeadTagSize

	kindWrappedPrivateKey = 0x06

	// kdfPBKDF2SHA512 is the identifier of PBKDF2 with HMAC-SHA-512.
	kdfPBKDF2SHA512 = 0x01

	wrapSaltSize = 16
	// wrapHeaderSize is the size of the header, the identifier of the key
	// derivation function, the number of iterations and the salt.
	wrapHeaderSize = headerSize + 1 + 4 + wrapSaltSize

	// wrapIterations is the number of iterations for a new wrapped private
	// key. LoadWrappedIdentity accepts this number or more, to a maximum of
	// wrapMaxIterations.
	wrapIterations    = 600_000
	wrapMaxIterations = 10_000_000
)

// WrappedPrivateKey returns the private keys as bytes, encrypted with a key
// from the passphrase.
//
// Use this function to keep the private keys in a file. The package makes
// the key with PBKDF2 (HMAC-SHA-512, 600 000 iterations) and encrypts with
// AES-256-GCM. The protection is only as good as the passphrase: use a
// random secret of 128 bits or more, and keep it in a different place than
// the file. Use [LoadWrappedIdentity] to make the identity again.
//
// WrappedPrivateKey returns [ErrInvalidPassphrase] if the passphrase is
// empty.
func (i *Identity) WrappedPrivateKey(passphrase string) ([]byte, error) {
	if passphrase == "" {
		return nil, ErrInvalidPassphrase
	}
	wrapped := make([]byte, wrapHeaderSize+aeadNonceSize, WrappedPrivateKeySize)
	wrapped[0], wrapped[1], wrapped[2] = version, kindWrappedPrivateKey, kdfPBKDF2SHA512
	binary.BigEndian.PutUint32(wrapped[3:7], wrapIterations)
	// The salt and the nonce are random.
	rand.Read(wrapped[7:])

	aead, err := wrapCipher(passphrase, wrapped[:wrapHeaderSize])
	if err != nil {
		return nil, err
	}
	private := i.PrivateKey()
	defer clear(private)
	return aead.Seal(wrapped, wrapped[wrapHeaderSize:], private, wrapped[:wrapHeaderSize]), nil
}

// LoadWrappedIdentity makes an identity from the bytes that
// [Identity.WrappedPrivateKey] returned.
//
// LoadWrappedIdentity returns [ErrInvalidPrivateKey] if the bytes have an
// incorrect format. It returns [ErrInvalidPassphrase] if the passphrase is
// not correct or if the bytes are damaged.
func LoadWrappedIdentity(wrapped []byte, passphrase string) (*Identity, error) {
	body, ok := body(wrapped, kindWrappedPrivateKey)
	if !ok || len(wrapped) != WrappedPrivateKeySize || body[0] != kdfPBKDF2SHA512 {
		return nil, ErrInvalidPrivateKey
	}
	// A small number makes the passphrase easy to find. A large number
	// uses too much time.
	iterations := binary.BigEndian.Uint32(wrapped[3:7])
	if iterations < wrapIterations || iterations > wrapMaxIterations {
		return nil, ErrInvalidPrivateKey
	}
	if passphrase == "" {
		return nil, ErrInvalidPassphrase
	}
	aead, err := wrapCipher(passphrase, wrapped[:wrapHeaderSize])
	if err != nil {
		return nil, err
	}
	nonce := wrapped[wrapHeaderSize : wrapHeaderSize+aeadNonceSize]
	private, err := aead.Open(nil, nonce, wrapped[wrapHeaderSize+aeadNonceSize:], wrapped[:wrapHeaderSize])
	if err != nil {
		return nil, ErrInvalidPassphrase
	}
	defer clear(private)
	return LoadIdentity(private)
}

// wrapCipher makes the AES-256-GCM cipher for a wrapped private key. The
// parameters contain the number of iterations and the salt. They are also
// the additional data of the encryption.
func wrapCipher(passphrase string, parameters []byte) (cipher.AEAD, error) {
	iterations := int(binary.BigEndian.Uint32(parameters[3:7]))
	key, err := pbkdf2.Key(sha512.New, passphrase, parameters[7:], iterations, aeadKeySize)
	if err != nil {
		return nil, err
	}
	defer clear(key)
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}
