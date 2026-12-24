// Package pqseal signs, verifies, encrypts and decrypts data with hybrid
// post-quantum keys.
//
// The package uses one fixed set of algorithms:
//
//   - Signatures: ML-DSA-87 and ECDSA P-256. A signature is valid only if
//     the two parts are valid.
//   - Encryption: ML-KEM-1024 and ECDH P-256, then AES-256-GCM.
//
// The file spec/format.md gives the byte formats. The Swift library and the
// Kotlin library use the same formats.
//
// This package keeps the private keys in memory. Use it on a server. The
// caller must keep the bytes from [Identity.PrivateKey] in a safe place.
// The package storage, in the folder storage, keeps identities by
// identifier, for example in one encrypted file.
//
// A function accepts each public key that has a correct format. The package
// does not tell who owns a public key: the application must make sure of
// this. The file spec/format.md, section 12, gives the conditions and the
// limits of the security.
//
// [Identity.Seal] signs and encrypts data for one recipient.
// [Identity.SealMany] does this one time for a list of recipients.
// [WithContext] keeps the purposes of an identity apart, and [WithPadding]
// hides the size of sealed data in a block.
//
// [Encrypt] and [Identity.Seal] accept data of [MaxDataSize] bytes or less.
// A signature from [Identity.Sign] is valid only for the full public key of
// the signer.
package pqseal

import (
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha512"
	"crypto/subtle"
	"errors"
)

// Errors that the package returns.
var (
	// ErrInvalidPublicKey tells that the public key has an incorrect format.
	ErrInvalidPublicKey = errors.New("pqseal: invalid public key")
	// ErrInvalidPrivateKey tells that the private key has an incorrect format.
	ErrInvalidPrivateKey = errors.New("pqseal: invalid private key")
	// ErrInvalidCiphertext tells that the decryption failed. The package
	// gives the same error for all causes.
	ErrInvalidCiphertext = errors.New("pqseal: invalid ciphertext")
	// ErrInvalidSignature tells that a sealed message did not come from the
	// expected sender.
	ErrInvalidSignature = errors.New("pqseal: invalid signature")
	// ErrDataTooLarge tells that the data for Encrypt or Seal has more than
	// [MaxDataSize] bytes.
	ErrDataTooLarge = errors.New("pqseal: data too large")
)

// An Identity holds the four private keys of one owner.
//
// An Identity is safe for concurrent use.
type Identity struct {
	mldsa  *mldsa.PrivateKey
	ecdsa  *ecdsa.PrivateKey
	mlkem  *mlkem.DecapsulationKey1024
	ecdh   *ecdh.PrivateKey
	public []byte
	// publicHash is the SHA-512 hash of the public key bytes.
	publicHash [sha512.Size]byte
}

// NewIdentity makes a new identity with random keys.
func NewIdentity() (*Identity, error) {
	mldsaKey, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		return nil, err
	}
	ecdsaKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	mlkemKey, err := mlkem.GenerateKey1024()
	if err != nil {
		return nil, err
	}
	ecdhKey, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	return newIdentity(mldsaKey, ecdsaKey, mlkemKey, ecdhKey)
}

// LoadIdentity makes an identity from the bytes that [Identity.PrivateKey]
// returned.
func LoadIdentity(privateKey []byte) (*Identity, error) {
	body, ok := body(privateKey, kindPrivateKey)
	if !ok || len(body) != PrivateKeySize-headerSize {
		return nil, ErrInvalidPrivateKey
	}
	mldsaSeed, body := body[:mldsaSeedSize], body[mldsaSeedSize:]
	ecdsaScalar, body := body[:p256ScalarSize], body[p256ScalarSize:]
	mlkemSeed, ecdhScalar := body[:mlkemSeedSize], body[mlkemSeedSize:]

	// One key must not do the work of the signature and of the key
	// agreement.
	if subtle.ConstantTimeCompare(ecdsaScalar, ecdhScalar) == 1 {
		return nil, ErrInvalidPrivateKey
	}
	mldsaKey, err := mldsa.NewPrivateKey(mldsa.MLDSA87(), mldsaSeed)
	if err != nil {
		return nil, ErrInvalidPrivateKey
	}
	ecdsaKey, err := ecdsa.ParseRawPrivateKey(elliptic.P256(), ecdsaScalar)
	if err != nil {
		return nil, ErrInvalidPrivateKey
	}
	mlkemKey, err := mlkem.NewDecapsulationKey1024(mlkemSeed)
	if err != nil {
		return nil, ErrInvalidPrivateKey
	}
	ecdhKey, err := ecdh.P256().NewPrivateKey(ecdhScalar)
	if err != nil {
		return nil, ErrInvalidPrivateKey
	}
	identity, err := newIdentity(mldsaKey, ecdsaKey, mlkemKey, ecdhKey)
	if err != nil {
		return nil, ErrInvalidPrivateKey
	}
	return identity, nil
}

func newIdentity(mldsaKey *mldsa.PrivateKey, ecdsaKey *ecdsa.PrivateKey,
	mlkemKey *mlkem.DecapsulationKey1024, ecdhKey *ecdh.PrivateKey) (*Identity, error) {
	ecdsaPublic, err := ecdsaKey.PublicKey.Bytes()
	if err != nil {
		return nil, err
	}
	public := make([]byte, 0, PublicKeySize)
	public = append(public, version, kindPublicKey)
	public = append(public, mldsaKey.PublicKey().Bytes()...)
	public = append(public, ecdsaPublic...)
	public = append(public, mlkemKey.EncapsulationKey().Bytes()...)
	public = append(public, ecdhKey.PublicKey().Bytes()...)
	if len(public) != PublicKeySize {
		return nil, errors.New("pqseal: internal error: incorrect public key size")
	}
	return &Identity{
		mldsa:      mldsaKey,
		ecdsa:      ecdsaKey,
		mlkem:      mlkemKey,
		ecdh:       ecdhKey,
		public:     public,
		publicHash: sha512.Sum512(public),
	}, nil
}

// Fingerprint returns the fingerprint of a public key: the SHA-512 hash of
// its bytes. The fingerprint has [FingerprintSize] bytes.
//
// Two persons can compare the fingerprints of a public key to make sure
// that they have the same public key. The fingerprint does not tell who
// owns the public key.
//
// Fingerprint returns [ErrInvalidPublicKey] if the public key has an
// incorrect format.
func Fingerprint(publicKey []byte) ([]byte, error) {
	public, err := parsePublicKey(publicKey)
	if err != nil {
		return nil, err
	}
	return public.hash[:], nil
}

// ValidPublicKey tells if the public key has a correct format.
//
// A correct format does not tell who owns the public key.
func ValidPublicKey(publicKey []byte) bool {
	_, err := parsePublicKey(publicKey)
	return err == nil
}

// PrivateKey returns the private keys as bytes.
//
// These bytes are secret. Keep them in a safe place. Use [LoadIdentity] to
// make the identity again.
func (i *Identity) PrivateKey() []byte {
	ecdsaScalar, err := i.ecdsa.Bytes()
	if err != nil {
		// The key came from GenerateKey or ParseRawPrivateKey.
		// Thus the encoding cannot fail.
		panic("pqseal: internal error: " + err.Error())
	}
	private := make([]byte, 0, PrivateKeySize)
	private = append(private, version, kindPrivateKey)
	private = append(private, i.mldsa.Bytes()...)
	private = append(private, ecdsaScalar...)
	private = append(private, i.mlkem.Bytes()...)
	private = append(private, i.ecdh.Bytes()...)
	return private
}

// PublicKey returns the public key of the identity.
//
// Give these bytes to the persons who verify your signatures or encrypt
// data for you.
func (i *Identity) PublicKey() []byte {
	return append([]byte(nil), i.public...)
}
