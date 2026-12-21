// Command interop examines data from the Swift library or the Kotlin
// library, and makes data for it. The scripts run.sh and run-android.sh use
// this command.
//
// Usage: interop <vectors file> <directory>
//
// The command reads device.json from the directory and writes go.json.
package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/eaceto/pq-seal/go"
)

type identity struct {
	PrivateKey []byte `json:"private_key"`
	PublicKey  []byte `json:"public_key"`
}

type fromDevice struct {
	PublicKey        []byte `json:"public_key"`
	Data             []byte `json:"data"`
	Signature        []byte `json:"signature"`
	CiphertextForBob []byte `json:"ciphertext_for_bob"`
	SealedForBob     []byte `json:"sealed_for_bob"`
}

type fromGo struct {
	Data             []byte `json:"data"`
	SignatureFromBob []byte `json:"signature_from_bob"`
	Ciphertext       []byte `json:"ciphertext"`
	// A ciphertext from encryptFromSpec. Its ECDH secret starts with a zero
	// byte.
	CiphertextZeroSecret []byte `json:"ciphertext_zero_secret"`
	SealedFromBob        []byte `json:"sealed_from_bob"`
	SealedFromCarol      []byte `json:"sealed_from_carol"`
}

func main() {
	if len(os.Args) != 3 {
		fmt.Fprintln(os.Stderr, "usage: interop <vectors file> <directory>")
		os.Exit(2)
	}
	if err := run(os.Args[1], os.Args[2]); err != nil {
		fmt.Fprintln(os.Stderr, "interop:", err)
		os.Exit(1)
	}
}

func run(vectorsPath, directory string) error {
	var vectors struct {
		Identities map[string]identity `json:"identities"`
	}
	if err := readJSON(vectorsPath, &vectors); err != nil {
		return err
	}
	var input fromDevice
	if err := readJSON(filepath.Join(directory, "device.json"), &input); err != nil {
		return err
	}
	bob, err := pqseal.LoadIdentity(vectors.Identities["bob"].PrivateKey)
	if err != nil {
		return err
	}
	carol, err := pqseal.LoadIdentity(vectors.Identities["carol"].PrivateKey)
	if err != nil {
		return err
	}

	// Examine the data from the device library.
	failed := false
	check := func(name string, correct bool) {
		result := "ok"
		if !correct {
			result = "FAILED"
			failed = true
		}
		fmt.Printf("  %-58s %s\n", name, result)
	}
	check("Go verifies the signature of the device", pqseal.Verify(input.Signature, input.Data, input.PublicKey))
	check("Go rejects the signature for different data", !pqseal.Verify(input.Signature, []byte("different"), input.PublicKey))
	data, err := bob.Decrypt(input.CiphertextForBob)
	check("Go decrypts the ciphertext from the device", err == nil && bytes.Equal(data, input.Data))
	data, err = bob.Open(input.SealedForBob, input.PublicKey)
	check("Go opens the sealed data from the device", err == nil && bytes.Equal(data, input.Data))
	_, err = bob.Open(input.SealedForBob, carol.PublicKey())
	check("Go rejects the sealed data for a different sender", errors.Is(err, pqseal.ErrInvalidSignature))
	_, err = carol.Open(input.SealedForBob, input.PublicKey)
	check("Go rejects the sealed data for a different recipient", errors.Is(err, pqseal.ErrInvalidCiphertext))
	if failed {
		return errors.New("the data from the device library is not correct")
	}

	// Make data for the device library.
	output := fromGo{Data: []byte("Made by the Go package.")}

	// The second implementation of the specification must agree with the Go
	// package before the device library gets its ciphertext.
	fromSpec, err := encryptFromSpec(bob.PublicKey(), output.Data)
	if err != nil {
		return err
	}
	data, err = bob.Decrypt(fromSpec)
	check("Go decrypts a ciphertext made from the specification", err == nil && bytes.Equal(data, output.Data))
	if failed {
		return errors.New("the Go package and the specification do not agree")
	}
	if output.CiphertextZeroSecret, err = encryptFromSpec(input.PublicKey, output.Data); err != nil {
		return err
	}
	if output.SignatureFromBob, err = bob.Sign(output.Data); err != nil {
		return err
	}
	if output.Ciphertext, err = pqseal.Encrypt(output.Data, input.PublicKey); err != nil {
		return err
	}
	if output.SealedFromBob, err = bob.Seal(output.Data, input.PublicKey); err != nil {
		return err
	}
	if output.SealedFromCarol, err = carol.Seal(output.Data, input.PublicKey); err != nil {
		return err
	}
	content, err := json.Marshal(output)
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(directory, "go.json"), content, 0o600)
}

func readJSON(path string, value any) error {
	content, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	return json.Unmarshal(content, value)
}
