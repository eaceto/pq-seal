package pqseal

import (
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha512"
	"crypto/subtle"
	"encoding/binary"
)

// Seal signs the data with the private keys of the identity, then encrypts
// the signature and the data for the recipient.
//
// Only the recipient can read the data. The recipient can make sure that
// the data came from this identity.
//
// The result is the slot of the recipient, then the body: the two results
// of [Identity.SealMany] for one recipient. [WithContext] and
// [WithPadding] are the options.
//
// Seal returns [ErrDataTooLarge] if the data, after the padding, has more
// than [MaxDataSize] bytes, or if the context has more than
// [MaxContextSize] bytes.
func (i *Identity) Seal(data, recipientPublicKey []byte, opts ...Option) ([]byte, error) {
	body, slots, err := i.SealMany(data, [][]byte{recipientPublicKey}, opts...)
	if err != nil {
		return nil, err
	}
	return append(slots[0], body...), nil
}

// SealMany signs the data one time and encrypts it one time, for a list of
// recipients.
//
// The results are one body and one slot for each recipient, in the
// sequence of the list. A recipient needs the body and its own slot. Thus
// the sender can send the body one time. A slot has [SlotSize] bytes. The
// slot of a recipient, then the body, is sealed data that
// [Identity.Open] accepts.
//
// Each recipient can make sure that the data came from this identity and
// that it is one of the recipients. A recipient learns the number of
// recipients. It does not learn their public keys.
//
// SealMany returns [ErrInvalidPublicKey] if the list is empty or if a
// public key has an incorrect format. It returns [ErrDataTooLarge] if the
// list has more than [MaxRecipients] public keys, if the data, after the
// padding, has more than [MaxDataSize] bytes, or if the context has more
// than [MaxContextSize] bytes.
func (i *Identity) SealMany(data []byte, recipientPublicKeys [][]byte, opts ...Option) (body []byte, slots [][]byte, err error) {
	if len(recipientPublicKeys) == 0 {
		return nil, nil, ErrInvalidPublicKey
	}
	recipients := make([]*publicKey, len(recipientPublicKeys))
	for n, bytes := range recipientPublicKeys {
		if recipients[n], err = parsePublicKey(bytes); err != nil {
			return nil, nil, err
		}
	}
	o, ok := apply(opts)
	padded, sizeOK := paddedSize(len(data), o.padding)
	if !ok || !sizeOK || len(recipients) > MaxRecipients {
		return nil, nil, ErrDataTooLarge
	}

	// One secret for the body, and one salt for each recipient.
	random := make([]byte, bodySecretSize+saltSize*len(recipients))
	if _, err := rand.Read(random); err != nil {
		return nil, nil, err
	}
	defer clear(random)
	secret, salts := random[:bodySecretSize], random[bodySecretSize:]

	// The commitments tell each recipient that the sender made the data
	// for it. They do not show the public keys of the recipients.
	list := make([]byte, 0, 1+commitmentSize*len(recipients))
	list = append(list, byte(len(recipients)))
	for n, recipient := range recipients {
		list = append(list, commitment(salts[n*saltSize:(n+1)*saltSize], recipient.hash[:])...)
	}
	block := make([]byte, 4, 4+padded)
	binary.BigEndian.PutUint32(block, uint32(len(data)))
	block = append(block, data...)
	block = block[:4+padded] // The capacity has zero bytes: the padding.

	signature, err := i.sign(purposeSealSign, sealParts(i.publicHash[:], o.context, list, block)...)
	if err != nil {
		return nil, nil, err
	}
	// The fingerprint tells the recipient which public key verifies the
	// signature. It is not a proof: the signature is the proof.
	inner := make([]byte, 0, FingerprintSize+SignatureSize+len(list)+len(block))
	inner = append(inner, i.publicHash[:]...)
	inner = append(inner, signature...)
	inner = append(inner, list...)
	inner = append(inner, block...)
	if body, err = encryptBody(secret, inner); err != nil {
		return nil, nil, err
	}

	slots = make([][]byte, len(recipients))
	slotInner := make([]byte, slotInnerSize)
	defer clear(slotInner)
	for n, recipient := range recipients {
		copy(slotInner, salts[n*saltSize:(n+1)*saltSize])
		copy(slotInner[saltSize:], secret)
		if slots[n], err = recipient.encrypt(kindSlot, purposeSlot, slotInner); err != nil {
			return nil, nil, err
		}
	}
	return body, slots, nil
}

// Open decrypts the sealed data with the private keys of the identity, then
// verifies the signature with the public key of the sender.
//
// Open returns [ErrInvalidCiphertext] if the decryption fails. Open returns
// [ErrInvalidSignature] if the data did not come from the sender, if it is
// not for this identity, or if the context is different. Open does not
// return the data before all the checks are complete.
func (i *Identity) Open(sealed, senderPublicKey []byte, opts ...Option) ([]byte, error) {
	data, _, err := i.OpenFrom(sealed, [][]byte{senderPublicKey}, opts...)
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
// fails. It returns [ErrInvalidSignature] if the sender is not in the
// list, if the signature is not valid, if the data is not for this
// identity, or if the context is different. OpenFrom does not return the
// data before all the checks are complete.
func (i *Identity) OpenFrom(sealed []byte, senderPublicKeys [][]byte, opts ...Option) (data, senderPublicKey []byte, err error) {
	// Sealed data is a slot, then a body. A slot has a fixed size.
	slot, body := sealed, []byte(nil)
	if len(sealed) > SlotSize {
		slot, body = sealed[:SlotSize], sealed[SlotSize:]
	}
	return i.OpenMany(body, slot, senderPublicKeys, opts...)
}

// OpenMany opens a body from [Identity.SealMany] with the slot of this
// identity. It is the same as [Identity.OpenFrom] for the slot, then the
// body, and it gives the same errors.
func (i *Identity) OpenMany(body, slot []byte, senderPublicKeys [][]byte, opts ...Option) (data, senderPublicKey []byte, err error) {
	senders := make([]*publicKey, len(senderPublicKeys))
	for n, bytes := range senderPublicKeys {
		if senders[n], err = parsePublicKey(bytes); err != nil {
			return nil, nil, err
		}
	}
	// Examine the sizes and the headers before the operations with the
	// private keys. A body without space for a fingerprint, a signature
	// and one recipient is not correct.
	if _, ok := bodyOf(body); !ok {
		return nil, nil, ErrInvalidCiphertext
	}
	slotInner, err := i.decrypt(kindSlot, purposeSlot, slot)
	if err != nil {
		return nil, nil, err
	}
	defer clear(slotInner)
	salt, secret := slotInner[:saltSize], slotInner[saltSize:]
	inner, err := decryptBody(secret, body)
	if err != nil {
		return nil, nil, err
	}

	fingerprint, inner := inner[:FingerprintSize], inner[FingerprintSize:]
	signature, inner := inner[:SignatureSize], inner[SignatureSize:]
	count := int(inner[0])
	listSize := 1 + commitmentSize*count
	if count == 0 || len(inner) < listSize+4 {
		return nil, nil, ErrInvalidCiphertext
	}
	list, block := inner[:listSize], inner[listSize:]
	size := int(binary.BigEndian.Uint32(block))
	padded := block[4:]
	if size > len(padded) || len(padded) > MaxDataSize {
		return nil, nil, ErrInvalidCiphertext
	}
	var padding byte
	for _, value := range padded[size:] {
		padding |= value
	}
	if padding != 0 {
		return nil, nil, ErrInvalidCiphertext
	}

	// The data must be for this identity.
	own := commitment(salt, i.publicHash[:])
	found := 0
	for n := 0; n < count; n++ {
		found |= subtle.ConstantTimeCompare(own, list[1+n*commitmentSize:1+(n+1)*commitmentSize])
	}
	if found != 1 {
		return nil, nil, ErrInvalidSignature
	}
	var sender *publicKey
	for _, candidate := range senders {
		if subtle.ConstantTimeCompare(fingerprint, candidate.hash[:]) == 1 {
			sender = candidate
			break
		}
	}
	o, ok := apply(opts)
	if sender == nil || !ok {
		return nil, nil, ErrInvalidSignature
	}
	if !sender.verify(signature, purposeSealSign, sealParts(sender.hash[:], o.context, list, block)...) {
		return nil, nil, ErrInvalidSignature
	}
	return append([]byte{}, padded[:size]...), append([]byte(nil), sender.raw...), nil
}

// sealParts returns the parts of the signed message of sealed data: the
// fingerprint of the sender, and the hashes of the context, of the list
// of commitments and of the block. The list starts with the number of
// recipients. The block is the size of the data, the data and the padding.
func sealParts(senderHash, context, list, block []byte) [][]byte {
	contextHash := sha512.Sum512(context)
	listHash := sha512.Sum512(list)
	blockHash := sha512.Sum512(block)
	return [][]byte{senderHash, contextHash[:], listHash[:], blockHash[:]}
}

// commitment returns the commitment to one recipient: the first 32 bytes
// of the SHA-512 hash of a label, the salt and the fingerprint of the
// recipient.
func commitment(salt, recipientHash []byte) []byte {
	hash := sha512.New()
	hash.Write(label(purposeCommitment))
	hash.Write(salt)
	hash.Write(recipientHash)
	return hash.Sum(nil)[:commitmentSize]
}

// bodyOf examines the header and the size of a body and returns the
// encrypted bytes with the tag.
func bodyOf(data []byte) ([]byte, bool) {
	encrypted, ok := body(data, kindBody)
	if !ok || len(data) < BodyOverhead ||
		len(data) > bodyFixedSize+commitmentSize*MaxRecipients+MaxDataSize {
		return nil, false
	}
	return encrypted, true
}

// bodyMaterial returns the key and the nonce of a body. Each body has a
// new secret. Thus the nonce is used only one time.
func bodyMaterial(secret []byte) ([]byte, error) {
	return hkdf.Key(sha512.New384, secret, label(purposeBody), "", aeadKeySize+aeadNonceSize)
}

func encryptBody(secret, inner []byte) ([]byte, error) {
	material, err := bodyMaterial(secret)
	if err != nil {
		return nil, err
	}
	defer clear(material)
	aead, err := newCipher(material)
	if err != nil {
		return nil, err
	}
	result := make([]byte, 0, headerSize+len(inner)+aeadTagSize)
	result = append(result, version, kindBody)
	return aead.Seal(result, material[aeadKeySize:], inner, nil), nil
}

func decryptBody(secret, data []byte) ([]byte, error) {
	encrypted, ok := bodyOf(data)
	if !ok {
		return nil, ErrInvalidCiphertext
	}
	material, err := bodyMaterial(secret)
	if err != nil {
		return nil, ErrInvalidCiphertext
	}
	defer clear(material)
	aead, err := newCipher(material)
	if err != nil {
		return nil, ErrInvalidCiphertext
	}
	inner, err := aead.Open(nil, material[aeadKeySize:], encrypted, nil)
	if err != nil {
		return nil, ErrInvalidCiphertext
	}
	return inner, nil
}
