package pqseal

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"math/big"
)

// Sign signs the data with the private keys of the identity.
//
// The signature has an ML-DSA-87 part and an ECDSA P-256 part. The signature
// includes the public key of the identity. Thus it is valid only for this
// public key.
func (i *Identity) Sign(data []byte) ([]byte, error) {
	digest := sha512.Sum512(data)
	return i.sign(purposeSign, i.publicHash[:], digest[:])
}

// Verify tells if the signature is correct for the data and the public key.
//
// Verify returns false if the signature or the public key has an incorrect
// format.
func Verify(signature, data, publicKey []byte) bool {
	public, err := parsePublicKey(publicKey)
	if err != nil {
		return false
	}
	digest := sha512.Sum512(data)
	return public.verify(signature, purposeSign, public.hash[:], digest[:])
}

// sign signs the label and the parts. Each part must have a fixed size.
func (i *Identity) sign(purpose byte, parts ...[]byte) ([]byte, error) {
	message := signedMessage(purpose, parts...)

	// ML-DSA-87, hedged, with an empty context.
	mldsaSignature, err := i.mldsa.Sign(nil, message, nil)
	if err != nil {
		return nil, err
	}

	// ECDSA P-256 with SHA-256.
	hash := sha256.Sum256(message)
	r, s, err := ecdsa.Sign(rand.Reader, i.ecdsa, hash[:])
	if err != nil {
		return nil, err
	}
	// The format permits only the low value of s.
	if s.Cmp(p256HalfOrder) > 0 {
		s.Sub(p256Order, s)
	}
	return encodeSignature(mldsaSignature, r, s), nil
}

func encodeSignature(mldsaSignature []byte, r, s *big.Int) []byte {
	signature := make([]byte, SignatureSize)
	signature[0], signature[1] = version, kindSignature
	offset := headerSize
	offset += copy(signature[offset:], mldsaSignature)
	r.FillBytes(signature[offset : offset+p256ScalarSize])
	offset += p256ScalarSize
	s.FillBytes(signature[offset : offset+p256ScalarSize])
	return signature
}

// verify tells if the signature is correct for the label and the parts.
// The two parts of the signature must be correct.
func (k *publicKey) verify(signature []byte, purpose byte, parts ...[]byte) bool {
	body, ok := body(signature, kindSignature)
	if !ok || len(signature) != SignatureSize {
		return false
	}
	mldsaSignature, ecdsaSignature := body[:mldsaSignatureSize], body[mldsaSignatureSize:]
	message := signedMessage(purpose, parts...)

	mldsaValid := mldsa.Verify(k.mldsa, message, mldsaSignature, nil) == nil

	r := new(big.Int).SetBytes(ecdsaSignature[:p256ScalarSize])
	s := new(big.Int).SetBytes(ecdsaSignature[p256ScalarSize:])
	hash := sha256.Sum256(message)
	ecdsaValid := r.Sign() > 0 && r.Cmp(p256Order) < 0 &&
		s.Sign() > 0 && s.Cmp(p256HalfOrder) <= 0 &&
		ecdsa.Verify(k.ecdsa, hash[:], r, s)

	return mldsaValid && ecdsaValid
}

// signedMessage returns the bytes that the two algorithms sign:
// the label, then the parts.
func signedMessage(purpose byte, parts ...[]byte) []byte {
	message := label(purpose)
	for _, part := range parts {
		message = append(message, part...)
	}
	return message
}

var (
	p256Order     = elliptic.P256().Params().N
	p256HalfOrder = new(big.Int).Rsh(p256Order, 1)
)
