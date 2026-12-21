package pqseal

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha512"
	"encoding/binary"
)

// Encrypt encrypts the data for the owner of the public key.
//
// Encrypt does not show who sent the data. Use [Identity.Seal] if the
// recipient must know the sender.
//
// Encrypt returns [ErrDataTooLarge] if the data has more than [MaxDataSize]
// bytes.
func Encrypt(data, publicKey []byte) ([]byte, error) {
	recipient, err := parsePublicKey(publicKey)
	if err != nil {
		return nil, err
	}
	if len(data) > MaxDataSize {
		return nil, ErrDataTooLarge
	}
	return recipient.encrypt(kindCiphertext, purposeEncrypt, data)
}

// Decrypt decrypts the ciphertext with the private keys of the identity.
//
// Decrypt returns [ErrInvalidCiphertext] for all failures. Decrypt does not
// return data before the check of the ciphertext is complete.
func (i *Identity) Decrypt(ciphertext []byte) ([]byte, error) {
	return i.decrypt(kindCiphertext, purposeEncrypt, ciphertext)
}

// innerSizes returns the minimum and the maximum number of bytes that a
// message of the kind encrypts. Sealed data encrypts the fingerprint of
// the sender, a signature and the data. Thus sealed data without space for
// a fingerprint and a signature is not correct.
func innerSizes(kind byte) (minimum, maximum int) {
	if kind == kindSealed {
		return FingerprintSize + SignatureSize, FingerprintSize + SignatureSize + MaxDataSize
	}
	return 0, MaxDataSize
}

func (k *publicKey) encrypt(kind, purpose byte, data []byte) ([]byte, error) {
	// ECDH P-256 with a new key for each message.
	ephemeral, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	return k.encryptWith(ephemeral, kind, purpose, data)
}

// encryptWith encrypts with the given ephemeral key. Use each ephemeral key
// for one message only. The tests use this function to make test vectors
// with special values.
//
// The function erases its copies of the secrets when it is complete. The Go
// runtime and the standard library can keep other copies. The function
// cannot erase those.
func (k *publicKey) encryptWith(ephemeral *ecdh.PrivateKey, kind, purpose byte, data []byte) ([]byte, error) {
	ecdhSecret, err := ephemeral.ECDH(k.ecdh)
	if err != nil {
		return nil, err
	}
	defer clear(ecdhSecret)

	// ML-KEM-1024.
	mlkemSecret, mlkemCiphertext := k.mlkem.Encapsulate()
	defer clear(mlkemSecret)

	ciphertext := make([]byte, 0, EncryptOverhead+len(data))
	ciphertext = append(ciphertext, version, kind)
	ciphertext = append(ciphertext, ephemeral.PublicKey().Bytes()...)
	ciphertext = append(ciphertext, mlkemCiphertext...)

	material, err := deriveMaterial(purpose, ecdhSecret, mlkemSecret, k.raw, ciphertext[headerSize:])
	if err != nil {
		return nil, err
	}
	defer clear(material)
	aead, err := newCipher(material)
	if err != nil {
		return nil, err
	}
	return aead.Seal(ciphertext, material[aeadKeySize:], data, nil), nil
}

func (i *Identity) decrypt(kind, purpose byte, ciphertext []byte) ([]byte, error) {
	// Examine the size before the operations with the private keys.
	body, ok := body(ciphertext, kind)
	minimum, maximum := innerSizes(kind)
	if !ok || len(ciphertext) < EncryptOverhead+minimum || len(ciphertext) > EncryptOverhead+maximum {
		return nil, ErrInvalidCiphertext
	}
	response, encrypted := body[:responseSize], body[responseSize:]
	ephemeralPublic, mlkemCiphertext := response[:p256PublicKeySize], response[p256PublicKeySize:]

	ephemeral, err := ecdh.P256().NewPublicKey(ephemeralPublic)
	if err != nil {
		return nil, ErrInvalidCiphertext
	}
	ecdhSecret, err := i.ecdh.ECDH(ephemeral)
	if err != nil {
		return nil, ErrInvalidCiphertext
	}
	defer clear(ecdhSecret)
	// An incorrect ML-KEM ciphertext gives a secret that is not correct,
	// and no error. Then the check of the tag fails.
	mlkemSecret, err := i.mlkem.Decapsulate(mlkemCiphertext)
	if err != nil {
		return nil, ErrInvalidCiphertext
	}
	defer clear(mlkemSecret)

	material, err := deriveMaterial(purpose, ecdhSecret, mlkemSecret, i.public, response)
	if err != nil {
		return nil, ErrInvalidCiphertext
	}
	defer clear(material)
	aead, err := newCipher(material)
	if err != nil {
		return nil, ErrInvalidCiphertext
	}
	data, err := aead.Open(nil, material[aeadKeySize:], encrypted, nil)
	if err != nil {
		return nil, ErrInvalidCiphertext
	}
	if data == nil {
		data = []byte{}
	}
	return data, nil
}

// newCipher returns the AES-256-GCM cipher for one message. The key is the
// first 32 bytes of the material. The nonce is the other 12 bytes.
func newCipher(material []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(material[:aeadKeySize])
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// deriveMaterial returns 32 bytes of key, then 12 bytes of nonce.
//
// The derivation follows the CatKDF construction of ETSI TS 103 744 in
// static mode, with HKDF and SHA-384:
//
//	secret  = ECDH secret, then ML-KEM secret
//	MA      = public key of the recipient
//	MB      = ephemeral public key, then ML-KEM ciphertext
//	context = SHA-384(L(info), info, L(MA), MA, L(MB), MB), info is empty
//	output  = HKDF-SHA-384(secret, salt = label, info = context)
//
// L(x) is the length of x as 4 bytes, big-endian. Each message has a new
// key. Thus the nonce is used only one time.
//
// The header, MA and MB are inputs of the key. A change of one of them
// gives a different key. Thus the additional data of AES-GCM can be empty.
func deriveMaterial(purpose byte, ecdhSecret, mlkemSecret, recipientPublic,
	response []byte) ([]byte, error) {
	secret := make([]byte, 0, len(ecdhSecret)+len(mlkemSecret))
	secret = append(secret, ecdhSecret...)
	secret = append(secret, mlkemSecret...)
	defer clear(secret)

	var length [4]byte
	context := sha512.New384()
	context.Write(length[:]) // The info field is empty.
	binary.BigEndian.PutUint32(length[:], uint32(len(recipientPublic)))
	context.Write(length[:])
	context.Write(recipientPublic)
	binary.BigEndian.PutUint32(length[:], uint32(len(response)))
	context.Write(length[:])
	context.Write(response)

	return hkdf.Key(sha512.New384, secret, label(purpose),
		string(context.Sum(nil)), aeadKeySize+aeadNonceSize)
}
