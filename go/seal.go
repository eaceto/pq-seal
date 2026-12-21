package pqseal

import (
	"crypto/sha512"
	"crypto/subtle"
)

// Seal signs the data with the private keys of the identity, then encrypts
// the signature and the data for the recipient.
//
// Only the recipient can read the data. The recipient can make sure that
// the data came from this identity.
//
// Seal returns [ErrDataTooLarge] if the data has more than [MaxDataSize]
// bytes.
func (i *Identity) Seal(data, recipientPublicKey []byte) ([]byte, error) {
	recipient, err := parsePublicKey(recipientPublicKey)
	if err != nil {
		return nil, err
	}
	if len(data) > MaxDataSize {
		return nil, ErrDataTooLarge
	}
	dataHash := sha512.Sum512(data)
	// The signature includes the two public keys. Thus the recipient cannot
	// send the signed data to a different person as if it came from the
	// sender.
	signature, err := i.sign(purposeSealSign, i.publicHash[:], recipient.hash[:], dataHash[:])
	if err != nil {
		return nil, err
	}
	// The fingerprint tells the recipient which public key verifies the
	// signature. It is not a proof: the signature is the proof.
	inner := make([]byte, 0, FingerprintSize+SignatureSize+len(data))
	inner = append(inner, i.publicHash[:]...)
	inner = append(inner, signature...)
	inner = append(inner, data...)
	return recipient.encrypt(kindSealed, purposeSealEncrypt, inner)
}

// Open decrypts the sealed data with the private keys of the identity, then
// verifies the signature with the public key of the sender.
//
// Open returns [ErrInvalidCiphertext] if the decryption fails. Open returns
// [ErrInvalidSignature] if the data did not come from the sender. Open does
// not return the data before the two checks are complete.
func (i *Identity) Open(sealed, senderPublicKey []byte) ([]byte, error) {
	data, _, err := i.OpenFrom(sealed, [][]byte{senderPublicKey})
	return data, err
}

// OpenFrom decrypts the sealed data with the private keys of the identity,
// then verifies the signature with the public key of one of the senders.
//
// Use OpenFrom when the data can come from more than one sender. The
// sealed data contains the fingerprint of the public key of its sender.
// OpenFrom decrypts one time, finds the sender with this fingerprint in
// the list, and verifies the signature with the public key of that sender.
// It returns the data and the public key of the sender.
//
// OpenFrom returns [ErrInvalidPublicKey] if a public key in the list has
// an incorrect format. It returns [ErrInvalidCiphertext] if the decryption
// fails. It returns [ErrInvalidSignature] if the sender is not in the list
// or if the signature is not valid. OpenFrom does not return the data
// before all the checks are complete.
func (i *Identity) OpenFrom(sealed []byte, senderPublicKeys [][]byte) (data, senderPublicKey []byte, err error) {
	senders := make([]*publicKey, len(senderPublicKeys))
	for n, bytes := range senderPublicKeys {
		if senders[n], err = parsePublicKey(bytes); err != nil {
			return nil, nil, err
		}
	}
	// The function decrypt rejects sealed data that has no space for a
	// fingerprint and a signature. It does this before it uses the private
	// keys.
	inner, err := i.decrypt(kindSealed, purposeSealEncrypt, sealed)
	if err != nil {
		return nil, nil, err
	}
	if len(inner) < FingerprintSize+SignatureSize {
		return nil, nil, ErrInvalidCiphertext
	}
	fingerprint, inner := inner[:FingerprintSize], inner[FingerprintSize:]
	signature, data := inner[:SignatureSize], inner[SignatureSize:]
	var sender *publicKey
	for _, candidate := range senders {
		if subtle.ConstantTimeCompare(fingerprint, candidate.hash[:]) == 1 {
			sender = candidate
			break
		}
	}
	if sender == nil {
		return nil, nil, ErrInvalidSignature
	}
	dataHash := sha512.Sum512(data)
	if !sender.verify(signature, purposeSealSign, sender.hash[:], i.publicHash[:], dataHash[:]) {
		return nil, nil, ErrInvalidSignature
	}
	return data, append([]byte(nil), sender.raw...), nil
}
