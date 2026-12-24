package pqseal

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"sync"
	"testing"
)

// The fuzz tests make sure that incorrect input does not cause a panic and
// that the package accepts only the data of the test vectors.
//
// The fuzz engine uses more than one process. Thus the tests use the fixed
// keys and the fixed data of the test vectors, not random keys.
//
// To do a fuzz test for a longer time, run for example:
//
//	go test -run xxx -fuzz '^FuzzOpen$' -fuzztime 5m

var fuzzVectors = sync.OnceValue(func() vectorFile {
	content, err := os.ReadFile(vectorsPath)
	if err != nil {
		panic(err)
	}
	var file vectorFile
	if err := json.Unmarshal(content, &file); err != nil {
		panic(err)
	}
	return file
})

func fuzzIdentity(name string) *Identity {
	identity, err := LoadIdentity(fuzzVectors().Identities[name].PrivateKey)
	if err != nil {
		panic(err)
	}
	return identity
}

func FuzzLoadIdentity(f *testing.F) {
	for _, identity := range fuzzVectors().Identities {
		f.Add(identity.PrivateKey)
		f.Add(identity.PublicKey)
	}
	f.Add([]byte{})
	f.Add([]byte{version, kindPrivateKey})
	f.Fuzz(func(t *testing.T, data []byte) {
		identity, err := LoadIdentity(data)
		if err != nil {
			return
		}
		if !bytes.Equal(identity.PrivateKey(), data) {
			t.Error("LoadIdentity accepted bytes that PrivateKey does not return")
		}
		if len(identity.PublicKey()) != PublicKeySize {
			t.Error("the public key has an incorrect size")
		}
	})
}

func FuzzVerify(f *testing.F) {
	vectors := fuzzVectors()
	valid := map[string]bool{}
	for _, vector := range vectors.Signatures {
		public := vectors.Identities[vector.Signer].PublicKey
		f.Add(vector.Signature, vector.Data, public, vector.Context)
		if vector.Valid {
			valid[string(vector.Signature)+"|"+string(vector.Data)+"|"+string(public)+"|"+string(vector.Context)] = true
		}
	}
	f.Add([]byte{}, []byte{}, []byte{}, []byte{})
	f.Fuzz(func(t *testing.T, signature, data, public, context []byte) {
		if !Verify(signature, data, public, WithContext(context)) {
			return
		}
		if !valid[string(signature)+"|"+string(data)+"|"+string(public)+"|"+string(context)] {
			t.Error("Verify accepted a signature that is not a valid test vector")
		}
	})
}

func FuzzDecrypt(f *testing.F) {
	vectors := fuzzVectors()
	bob := fuzzIdentity("bob")
	valid := map[string][]byte{}
	for _, vector := range vectors.Ciphertexts {
		f.Add(vector.Ciphertext)
		if vector.Error == "" && vector.Recipient == "bob" {
			valid[string(vector.Ciphertext)] = vector.Data
		}
	}
	for _, vector := range vectors.Sealed {
		f.Add(vector.Sealed)
	}
	f.Add([]byte{})
	f.Add(make([]byte, EncryptOverhead))
	f.Fuzz(func(t *testing.T, input []byte) {
		decrypted, err := bob.Decrypt(input)
		if err != nil {
			return
		}
		want, ok := valid[string(input)]
		if !ok || !bytes.Equal(decrypted, want) {
			t.Error("Decrypt accepted a ciphertext that is not a valid test vector")
		}
	})
}

func FuzzOpen(f *testing.F) {
	vectors := fuzzVectors()
	bob := fuzzIdentity("bob")
	valid := map[string][]byte{}
	for _, vector := range vectors.Sealed {
		sender := vectors.Identities[vector.Sender].PublicKey
		f.Add(vector.Sealed, sender, vector.Context)
		if vector.Error == "" && vector.Recipient == "bob" {
			valid[string(vector.Sealed)+"|"+string(sender)+"|"+string(vector.Context)] = vector.Data
		}
	}
	for _, vector := range vectors.SealedMany {
		sender := vectors.Identities[vector.Sender].PublicKey
		for _, slot := range vector.Slots {
			joined := append(bytes.Clone(slot.Slot), vector.Body...)
			f.Add(joined, sender, vector.Context)
			if slot.Error == "" && slot.Recipient == "bob" {
				valid[string(joined)+"|"+string(sender)+"|"+string(vector.Context)] = vector.Data
			}
		}
	}
	for _, vector := range vectors.Ciphertexts {
		f.Add(vector.Ciphertext, vectors.Identities["alice"].PublicKey, []byte{})
	}
	f.Add([]byte{}, []byte{}, []byte{})
	f.Fuzz(func(t *testing.T, input, sender, context []byte) {
		opened, err := bob.Open(input, sender, WithContext(context))
		if err != nil {
			return
		}
		want, ok := valid[string(input)+"|"+string(sender)+"|"+string(context)]
		if !ok || !bytes.Equal(opened, want) {
			t.Error("Open accepted sealed data that is not a valid test vector")
		}
	})
}

func FuzzEncrypt(f *testing.F) {
	bob := fuzzIdentity("bob")
	f.Add([]byte("data"), bob.PublicKey())
	f.Add([]byte{}, []byte{})
	f.Fuzz(func(t *testing.T, data, public []byte) {
		ciphertext, err := Encrypt(data, public)
		if err != nil {
			return
		}
		if len(ciphertext) != len(data)+EncryptOverhead {
			t.Errorf("ciphertext has %d bytes, want %d", len(ciphertext), len(data)+EncryptOverhead)
		}
		// Only the public key of Bob is a key that the test can decrypt for.
		if bytes.Equal(public, bob.PublicKey()) {
			decrypted, err := bob.Decrypt(ciphertext)
			if err != nil || !bytes.Equal(decrypted, data) {
				t.Errorf("Decrypt after Encrypt failed: %v", err)
			}
		}
	})
}

// FuzzLoadWrappedIdentity gives data to LoadWrappedIdentity. The seeds have
// an incorrect format. Thus most executions do not need the slow key
// derivation.
func FuzzLoadWrappedIdentity(f *testing.F) {
	f.Add([]byte{}, "passphrase")
	f.Add([]byte{version, kindWrappedPrivateKey, kdfPBKDF2SHA512}, "passphrase")
	f.Add(make([]byte, WrappedPrivateKeySize), "")
	short := make([]byte, WrappedPrivateKeySize)
	short[0], short[1], short[2] = version, kindWrappedPrivateKey, kdfPBKDF2SHA512
	f.Add(short, "passphrase")
	f.Fuzz(func(t *testing.T, wrapped []byte, passphrase string) {
		identity, err := LoadWrappedIdentity(wrapped, passphrase)
		if err == nil && identity == nil {
			t.Fatal("no identity and no error")
		}
		if err != nil && !errors.Is(err, ErrInvalidPrivateKey) && !errors.Is(err, ErrInvalidPassphrase) {
			t.Fatalf("unexpected error: %v", err)
		}
	})
}
