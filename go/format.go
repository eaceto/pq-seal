package pqseal

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/mlkem"
	"crypto/sha512"
)

// The first byte of each format is the version. The second byte is the kind.
const (
	version = 0x01

	kindPublicKey  = 0x01
	kindPrivateKey = 0x02
	kindSignature  = 0x03
	kindCiphertext = 0x04
	// The kind 0x05 was the sealed data of release 0.0.2. It is not in use.
	// The kind 0x06 is in wrap.go. The kinds 0x07 and 0x08 are reserved for
	// sessions. The kind 0x09 is in the package storage.
	kindSlot = 0x0A
	kindBody = 0x0B

	headerSize = 2
)

// Sizes of the parts, in bytes.
const (
	mldsaPublicKeySize  = mldsa.MLDSA87PublicKeySize // 2592
	mldsaSignatureSize  = mldsa.MLDSA87SignatureSize // 4627
	mldsaSeedSize       = mldsa.PrivateKeySize       // 32
	mlkemPublicKeySize  = mlkem.EncapsulationKeySize1024
	mlkemCiphertextSize = mlkem.CiphertextSize1024
	mlkemSeedSize       = mlkem.SeedSize // 64
	p256PublicKeySize   = 65             // 0x04, X, Y
	p256ScalarSize      = 32
	ecdsaSignatureSize  = 64 // r, s
	aeadKeySize         = 32
	aeadNonceSize       = 12
	aeadTagSize         = 16

	// responseSize is the size of the ephemeral public key and the ML-KEM
	// ciphertext.
	responseSize = p256PublicKeySize + mlkemCiphertextSize

	// A slot encrypts the salt of the recipient and the secret of the body.
	saltSize       = 32
	bodySecretSize = 32
	slotInnerSize  = saltSize + bodySecretSize
	commitmentSize = 32
	// bodyFixedSize is the size of the parts of a body that do not depend
	// on the data and on the number of recipients: the header, the
	// fingerprint of the sender, the signature, the number of recipients,
	// the size of the data and the tag.
	bodyFixedSize = headerSize + FingerprintSize + SignatureSize + 1 + 4 + aeadTagSize
)

// Sizes of the formats, in bytes.
const (
	// PublicKeySize is the size of a public key.
	PublicKeySize = headerSize + mldsaPublicKeySize + p256PublicKeySize +
		mlkemPublicKeySize + p256PublicKeySize
	// PrivateKeySize is the size of a private key.
	PrivateKeySize = headerSize + mldsaSeedSize + p256ScalarSize +
		mlkemSeedSize + p256ScalarSize
	// SignatureSize is the size of a signature.
	SignatureSize = headerSize + mldsaSignatureSize + ecdsaSignatureSize
	// EncryptOverhead is the number of bytes that Encrypt adds to the data.
	EncryptOverhead = headerSize + responseSize + aeadTagSize
	// FingerprintSize is the size of the fingerprint of a public key.
	FingerprintSize = sha512.Size
	// SlotSize is the size of the slot of one recipient.
	SlotSize = EncryptOverhead + slotInnerSize
	// BodyOverhead is the number of bytes that a body for one recipient
	// has more than the data, with no padding. Each subsequent recipient
	// adds [BodyRecipientSize] bytes.
	BodyOverhead = bodyFixedSize + commitmentSize
	// BodyRecipientSize is the number of bytes that each recipient adds to
	// a body.
	BodyRecipientSize = commitmentSize
	// SealOverhead is the number of bytes that Seal adds to the data, with
	// no padding: one slot and one body.
	SealOverhead = SlotSize + BodyOverhead
	// MaxRecipients is the maximum number of recipients of SealMany.
	MaxRecipients = 255
	// MaxContextSize is the maximum size of a context.
	MaxContextSize = 255
	// MaxDataSize is the maximum size of the data for Encrypt and Seal:
	// 16 MiB.
	MaxDataSize = 1 << 24
)

// The purpose byte separates the uses of the keys.
const (
	purposeSign    = 0x01
	purposeEncrypt = 0x03
	// The purposes 0x02 and 0x04 were for the sealed data of release
	// 0.0.2. They are not in use. The purposes 0x05 to 0x07 are reserved
	// for sessions.
	purposeSignContext = 0x08
	purposeSealSign    = 0x09
	purposeSlot        = 0x0A
	purposeBody        = 0x0B
	purposeCommitment  = 0x0C
)

// label returns the 6 bytes that start each signed message and each
// key derivation.
func label(purpose byte) []byte {
	return []byte{'P', 'Q', 'S', 'L', version, purpose}
}

// body examines the header and returns the bytes after it.
func body(data []byte, kind byte) ([]byte, bool) {
	if len(data) < headerSize || data[0] != version || data[1] != kind {
		return nil, false
	}
	return data[headerSize:], true
}

// A publicKey holds the four public keys of one owner.
type publicKey struct {
	mldsa *mldsa.PublicKey
	ecdsa *ecdsa.PublicKey
	mlkem *mlkem.EncapsulationKey1024
	ecdh  *ecdh.PublicKey
	// raw holds the public key bytes.
	raw []byte
	// hash is the SHA-512 hash of the public key bytes.
	hash [sha512.Size]byte
}

func parsePublicKey(data []byte) (*publicKey, error) {
	body, ok := body(data, kindPublicKey)
	if !ok || len(data) != PublicKeySize {
		return nil, ErrInvalidPublicKey
	}
	mldsaBytes, body := body[:mldsaPublicKeySize], body[mldsaPublicKeySize:]
	ecdsaBytes, body := body[:p256PublicKeySize], body[p256PublicKeySize:]
	mlkemBytes, ecdhBytes := body[:mlkemPublicKeySize], body[mlkemPublicKeySize:]

	// One key must not do the work of the signature and of the key
	// agreement. A point has only one encoding, thus equal points have
	// equal bytes.
	if bytes.Equal(ecdsaBytes, ecdhBytes) {
		return nil, ErrInvalidPublicKey
	}
	mldsaKey, err := mldsa.NewPublicKey(mldsa.MLDSA87(), mldsaBytes)
	if err != nil {
		return nil, ErrInvalidPublicKey
	}
	ecdsaKey, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), ecdsaBytes)
	if err != nil {
		return nil, ErrInvalidPublicKey
	}
	mlkemKey, err := mlkem.NewEncapsulationKey1024(mlkemBytes)
	if err != nil {
		return nil, ErrInvalidPublicKey
	}
	ecdhKey, err := ecdh.P256().NewPublicKey(ecdhBytes)
	if err != nil {
		return nil, ErrInvalidPublicKey
	}
	return &publicKey{
		mldsa: mldsaKey,
		ecdsa: ecdsaKey,
		mlkem: mlkemKey,
		ecdh:  ecdhKey,
		raw:   append([]byte(nil), data...),
		hash:  sha512.Sum512(data),
	}, nil
}
