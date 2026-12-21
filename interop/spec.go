package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hmac"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha512"
	"encoding/binary"
	"errors"
)

// encryptFromSpec makes a ciphertext for the public key. It follows
// spec/format.md, section 8, and it does not use the pqseal package. Thus the
// libraries get a ciphertext from a second implementation of the
// specification.
//
// The function tries ephemeral keys until the ECDH secret starts with a zero
// byte. One key in 256 gives such a secret. A library that removes zero bytes
// from the start of the secret cannot decrypt the result.
func encryptFromSpec(publicKey, data []byte) ([]byte, error) {
	// Section 5: the header, then the keys for ML-DSA-87 (2592 bytes),
	// ECDSA (65), ML-KEM-1024 (1568) and ECDH (65).
	if len(publicKey) != 4292 || publicKey[0] != 0x01 || publicKey[1] != 0x01 {
		return nil, errors.New("the public key has an incorrect format")
	}
	mlkemKey, err := mlkem.NewEncapsulationKey1024(publicKey[2659:4227])
	if err != nil {
		return nil, err
	}
	ecdhKey, err := ecdh.P256().NewPublicKey(publicKey[4227:4292])
	if err != nil {
		return nil, err
	}

	// k1: the X coordinate of the ECDH shared point, 32 bytes.
	var ephemeral *ecdh.PrivateKey
	var k1 []byte
	for {
		if ephemeral, err = ecdh.P256().GenerateKey(rand.Reader); err != nil {
			return nil, err
		}
		if k1, err = ephemeral.ECDH(ecdhKey); err != nil {
			return nil, err
		}
		if len(k1) != 32 {
			return nil, errors.New("the ECDH secret does not have 32 bytes")
		}
		if k1[0] == 0 {
			break
		}
	}
	// k2: the ML-KEM shared secret, 32 bytes.
	k2, mlkemCiphertext := mlkemKey.Encapsulate()

	// MB: the ephemeral public key, then the ML-KEM ciphertext.
	response := append(ephemeral.PublicKey().Bytes(), mlkemCiphertext...)
	if len(response) != 1633 {
		return nil, errors.New("the response does not have 1633 bytes")
	}

	// context = SHA-384(U32(0) || U32(len(MA)) || MA || U32(len(MB)) || MB)
	u32 := func(n int) []byte { return binary.BigEndian.AppendUint32(nil, uint32(n)) }
	hash := sha512.New384()
	hash.Write(u32(0))
	hash.Write(u32(len(publicKey)))
	hash.Write(publicKey)
	hash.Write(u32(len(response)))
	hash.Write(response)
	context := hash.Sum(nil)

	// HKDF-SHA-384 (RFC 5869) with IKM = k1 || k2, salt = label, info =
	// context, L = 44. One block of the hash is sufficient for 44 bytes.
	label := []byte{'P', 'Q', 'S', 'L', 0x01, 0x03}
	extract := hmac.New(sha512.New384, label)
	extract.Write(k1)
	extract.Write(k2)
	expand := hmac.New(sha512.New384, extract.Sum(nil))
	expand.Write(context)
	expand.Write([]byte{0x01})
	material := expand.Sum(nil)[:44]

	// AES-256-GCM with the key material[0..31], the nonce material[32..43]
	// and empty additional data.
	block, err := aes.NewCipher(material[:32])
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	ciphertext := append([]byte{0x01, 0x04}, response...)
	return gcm.Seal(ciphertext, material[32:], data, nil), nil
}
