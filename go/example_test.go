package pqseal_test

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/eaceto/pq-seal/go"
)

func Example() {
	server, _ := pqseal.NewIdentity()
	device, _ := pqseal.NewIdentity()

	// The device signs the location and encrypts it for the server.
	sealed, _ := device.Seal([]byte("52.37, 4.89"), server.PublicKey())

	// The server decrypts the location and makes sure that the device sent it.
	location, err := server.Open(sealed, device.PublicKey())
	fmt.Println(string(location), err)
	// Output: 52.37, 4.89 <nil>
}

func ExampleIdentity_Sign() {
	identity, _ := pqseal.NewIdentity()
	data := []byte("data")

	signature, _ := identity.Sign(data)
	fmt.Println(len(signature) == pqseal.SignatureSize)
	fmt.Println(pqseal.Verify(signature, data, identity.PublicKey()))
	fmt.Println(pqseal.Verify(signature, []byte("different data"), identity.PublicKey()))
	// Output:
	// true
	// true
	// false
}

func ExampleEncrypt() {
	recipient, _ := pqseal.NewIdentity()

	ciphertext, _ := pqseal.Encrypt([]byte("data"), recipient.PublicKey())
	data, _ := recipient.Decrypt(ciphertext)
	fmt.Println(string(data))
	// Output: data
}

func ExampleLoadIdentity() {
	identity, _ := pqseal.NewIdentity()
	// Keep these bytes in a safe place.
	private := identity.PrivateKey()

	loaded, _ := pqseal.LoadIdentity(private)
	fmt.Println(string(loaded.PublicKey()) == string(identity.PublicKey()))
	// Output: true
}

func ExampleIdentity_Open_incorrectSender() {
	alice, _ := pqseal.NewIdentity()
	bob, _ := pqseal.NewIdentity()
	carol, _ := pqseal.NewIdentity()

	sealed, _ := alice.Seal([]byte("data"), bob.PublicKey())
	_, err := bob.Open(sealed, carol.PublicKey())
	fmt.Println(err == pqseal.ErrInvalidSignature)
	// Output: true
}

// The server makes sure that a device has the private keys of a new public
// key. The challenge is a text of five lines: the operation, the service,
// the account, the time when the challenge expires, and a random value. The
// device examines the first three lines before it gives an answer. The
// server accepts a challenge one time only, and only before it expires.
func Example_registration() {
	server, _ := pqseal.NewIdentity()
	device, _ := pqseal.NewIdentity()

	// The server makes a challenge for the public key that it received,
	// and keeps the challenge for the account.
	random := make([]byte, 32)
	rand.Read(random)
	expires := time.Now().Add(2 * time.Minute)
	challenge := []byte(strings.Join([]string{
		"registration",
		"locations.example",
		"account-17",
		strconv.FormatInt(expires.Unix(), 10),
		hex.EncodeToString(random),
	}, "\n"))
	sealed, _ := server.Seal(challenge, device.PublicKey())

	// The device opens the challenge and examines it. Then the device
	// seals the same bytes for the server.
	received, err := device.Open(sealed, server.PublicKey())
	fields := strings.Split(string(received), "\n")
	if err != nil || len(fields) != 5 || fields[0] != "registration" ||
		fields[1] != "locations.example" || fields[2] != "account-17" {
		fmt.Println("the device gives no answer")
		return
	}
	answer, _ := device.Seal(received, server.PublicKey())

	// The server opens the answer with the new public key and compares it
	// with the challenge. Then the server discards the challenge.
	opened, err := server.Open(answer, device.PublicKey())
	fmt.Println(err == nil && time.Now().Before(expires) &&
		subtle.ConstantTimeCompare(opened, challenge) == 1)
	// Output: true
}
