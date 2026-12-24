package pqseal

import (
	"bytes"
	"crypto/sha512"
	"encoding/hex"
	"errors"
	"sync"
	"testing"
)

// The expected values come from an independent calculation in Python with
// hashlib and hmac. See spec/format.md, section 8.1.
func TestKeyDerivationKnownAnswer(t *testing.T) {
	ecdhSecret := make([]byte, 32)
	mlkemSecret := make([]byte, 32)
	for i := range 32 {
		ecdhSecret[i] = byte(i)
		mlkemSecret[i] = byte(32 + i)
	}
	recipient := make([]byte, PublicKeySize)
	for i := range recipient {
		recipient[i] = byte(i % 251)
	}
	response := make([]byte, responseSize)
	for i := range response {
		response[i] = byte(i * 7)
	}

	expected := map[byte]string{
		purposeEncrypt: "70d69b507706e25b0944d64d3103b817a90d8492e13055aef135bea63d5b56463a026096da6b85ad856b3c60",
		purposeSlot:    "bb23ad2f21e0c394050a465d0294bd49ae4e733eff45f78cb5fce51316b3369858e5191d27afd7ee0ef7876d",
	}
	for purpose, want := range expected {
		material, err := deriveMaterial(purpose, ecdhSecret, mlkemSecret, recipient, response)
		if err != nil {
			t.Fatal(err)
		}
		if got := hex.EncodeToString(material); got != want {
			t.Errorf("purpose %#x: material = %s, want %s", purpose, got, want)
		}
		aead, err := newCipher(material)
		if err != nil {
			t.Fatal(err)
		}
		if len(material[aeadKeySize:]) != aead.NonceSize() || aead.Overhead() != aeadTagSize {
			t.Errorf("purpose %#x: the nonce or the tag has an incorrect size", purpose)
		}
	}

	// Each input must change the result.
	base, _ := deriveMaterial(purposeEncrypt, ecdhSecret, mlkemSecret, recipient, response)
	changed := map[string]func() ([]byte, error){
		"ECDH secret": func() ([]byte, error) {
			return deriveMaterial(purposeEncrypt, flip(ecdhSecret, 0), mlkemSecret, recipient, response)
		},
		"ML-KEM secret": func() ([]byte, error) {
			return deriveMaterial(purposeEncrypt, ecdhSecret, flip(mlkemSecret, 0), recipient, response)
		},
		"recipient": func() ([]byte, error) {
			return deriveMaterial(purposeEncrypt, ecdhSecret, mlkemSecret, flip(recipient, 4000), response)
		},
		"response": func() ([]byte, error) {
			return deriveMaterial(purposeEncrypt, ecdhSecret, mlkemSecret, recipient, flip(response, 1600))
		},
		"secret order": func() ([]byte, error) {
			return deriveMaterial(purposeEncrypt, mlkemSecret, ecdhSecret, recipient, response)
		},
	}
	for name, derive := range changed {
		material, err := derive()
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Equal(material, base) {
			t.Errorf("a different %s gives the same material", name)
		}
	}
}

// The expected value comes from an independent calculation in Python with
// hashlib. See spec/format.md, section 7.1.
func TestSignedMessageKnownAnswer(t *testing.T) {
	public := make([]byte, PublicKeySize)
	for i := range public {
		public[i] = byte(i % 251)
	}
	publicHash := sha512.Sum512(public)
	digest := sha512.Sum512([]byte("abc"))
	got := hex.EncodeToString(signedMessage(purposeSign, publicHash[:], digest[:]))
	want := "5051534c0101" +
		// SHA-512 of the public key.
		"bd8720ee97188329ac3d70fb7ca51f0cebf417c52f226abe3521b26f82d18a8b" +
		"516d64b4b21ff9a15d9c2bb7b1ae757552a956966bc1cbebdfd9cb00de55c676" +
		// SHA-512 of the data.
		"ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a" +
		"2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"
	if got != want {
		t.Errorf("signed message = %s, want %s", got, want)
	}
	if got := hex.EncodeToString(label(purposeSlot)); got != "5051534c010a" {
		t.Errorf("label = %s, want 5051534c010a", got)
	}

	// With a context.
	purpose, parts := signParts(publicHash[:], []byte("context"), []byte("abc"))
	contextHash := "a62cd8d9a24217446c03c403a3d18c270210c75a95fb4e8e9ab93f81deb1d7cb" +
		"293a479222ae40625fd512bcfb611c46f404f233a931c21037fbbf907a4a4481"
	got = hex.EncodeToString(signedMessage(purpose, parts...))
	if withContext := "5051534c0108" + want[12:140] + contextHash + want[140:]; got != withContext {
		t.Errorf("signed message with a context = %s, want %s", got, withContext)
	}
	// An empty context is the same as no context.
	purpose, parts = signParts(publicHash[:], []byte{}, []byte("abc"))
	if got := hex.EncodeToString(signedMessage(purpose, parts...)); got != want {
		t.Errorf("signed message with an empty context = %s, want %s", got, want)
	}

	// Sealed data: the fingerprint of the sender, then the hashes of the
	// context, of the list of commitments and of the block.
	list := []byte{2}
	for i := range 64 {
		list = append(list, byte(i))
	}
	block := []byte{0, 0, 0, 3, 'a', 'b', 'c', 0, 0, 0, 0, 0}
	listAndBlock := "8cda6e33c0ff95081df7f6325a294a0fb0d0a2dddcd236eef945c3a251150138" +
		"ebde7b36f2bd818a50d88ce869b8f793b16af032a205e5f72a6407c52da5ccb0" +
		"fca458cdef41eb2a5d53a1a2bf6892a30ff4a0a64eee3ec48e1ab467f4ad0447" +
		"f527a5c1f2fd91b77bf60b0c8e82d282b0eb4f6cb8765a0e046d410dd4d088e0"
	got = hex.EncodeToString(signedMessage(purposeSealSign, sealParts(publicHash[:], []byte("context"), list, block)...))
	if sealed := "5051534c0109" + want[12:140] + contextHash + listAndBlock; got != sealed {
		t.Errorf("signed message of sealed data = %s, want %s", got, sealed)
	}
	emptyHash := "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce" +
		"47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e"
	got = hex.EncodeToString(signedMessage(purposeSealSign, sealParts(publicHash[:], nil, list, block)...))
	if sealed := "5051534c0109" + want[12:140] + emptyHash + listAndBlock; got != sealed {
		t.Errorf("signed message of sealed data with no context = %s, want %s", got, sealed)
	}
}

// The expected values come from the script spec/tools/known_answers.py.
// See spec/format.md, section 9.
func TestBodyKnownAnswers(t *testing.T) {
	secret := make([]byte, 32)
	salt := make([]byte, 32)
	for i := range 32 {
		secret[i] = byte(i)
		salt[i] = byte(32 + i)
	}
	material, err := bodyMaterial(secret)
	if err != nil {
		t.Fatal(err)
	}
	if got := hex.EncodeToString(material); got != "c35dfd893b1a80a3ca604bdc4cc293493b2ebdf0f95676f1c429ea72ed42095def7c1d5a41dc556644292c5d" {
		t.Errorf("material of a body = %s", got)
	}
	public := make([]byte, PublicKeySize)
	for i := range public {
		public[i] = byte(i % 251)
	}
	publicHash := sha512.Sum512(public)
	if got := hex.EncodeToString(commitment(salt, publicHash[:])); got != "017d790871a63f4669c4bbcd45acdcc2c9c89db4db0e195f481e5d15bbcc01a6" {
		t.Errorf("commitment = %s", got)
	}
}

func TestParsePublicKey(t *testing.T) {
	alice := newTestIdentity(t)
	public := alice.PublicKey()

	parsed, err := parsePublicKey(public)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(parsed.raw, public) {
		t.Error("the parsed key has different bytes")
	}
	if parsed.hash != sha512.Sum512(public) {
		t.Error("the parsed key has an incorrect hash")
	}
	// The parsed key must not change if the caller changes the input.
	public[100] ^= 0xFF
	if bytes.Equal(parsed.raw, public) {
		t.Error("the parsed key shares memory with the input")
	}
	public = alice.PublicKey()

	ecdsaOffset := headerSize + mldsaPublicKeySize
	mlkemOffset := ecdsaOffset + p256PublicKeySize
	ecdhOffset := mlkemOffset + mlkemPublicKeySize
	fill := func(offset, size int, value byte) []byte {
		changed := bytes.Clone(public)
		for i := offset; i < offset+size; i++ {
			changed[i] = value
		}
		return changed
	}
	canonical, notCanonical := smallPoint(t)
	replace := func(offset int, value []byte) []byte {
		changed := bytes.Clone(public)
		copy(changed[offset:], value)
		return changed
	}
	// A point with a small X value is a correct point.
	for name, data := range map[string][]byte{
		"ECDSA point with a small X value": replace(ecdsaOffset, canonical),
		"ECDH point with a small X value":  replace(ecdhOffset, canonical),
	} {
		if _, err := parsePublicKey(data); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	invalid := map[string][]byte{
		"ECDSA point equal to ECDH point":      replace(ecdhOffset, public[ecdsaOffset:ecdsaOffset+p256PublicKeySize]),
		"ECDSA coordinate not below the prime": replace(ecdsaOffset, notCanonical),
		"ECDH coordinate not below the prime":  replace(ecdhOffset, notCanonical),
		"empty":                                {},
		"header only":                          public[:headerSize],
		"one byte removed":                     public[:len(public)-1],
		"one byte added":                       append(bytes.Clone(public), 0),
		"wrong version":                        setByte(public, 0, 0x02),
		"version zero":                         setByte(public, 0, 0x00),
		"kind of a private key":                setByte(public, 1, kindPrivateKey),
		"kind of a signature":                  setByte(public, 1, kindSignature),
		"ECDSA point not on the curve":         flip(public, ecdsaOffset+40),
		"ECDSA point compressed format":        setByte(public, ecdsaOffset, 0x02),
		"ECDSA point at infinity":              fill(ecdsaOffset, p256PublicKeySize, 0x00),
		"ML-KEM key not reduced":               fill(mlkemOffset, 32, 0xFF),
		"ECDH point not on the curve":          flip(public, ecdhOffset+40),
		"ECDH point compressed format":         setByte(public, ecdhOffset, 0x03),
		"ECDH point at infinity":               fill(ecdhOffset, p256PublicKeySize, 0x00),
	}
	for name, data := range invalid {
		if _, err := parsePublicKey(data); !errors.Is(err, ErrInvalidPublicKey) {
			t.Errorf("%s: error = %v, want ErrInvalidPublicKey", name, err)
		}
		// Each public function must reject the key in its own manner.
		if Verify(make([]byte, SignatureSize), nil, data) {
			t.Errorf("%s: Verify accepted the key", name)
		}
		if _, err := Encrypt(nil, data); !errors.Is(err, ErrInvalidPublicKey) {
			t.Errorf("%s: Encrypt error = %v, want ErrInvalidPublicKey", name, err)
		}
		if _, err := alice.Seal(nil, data); !errors.Is(err, ErrInvalidPublicKey) {
			t.Errorf("%s: Seal error = %v, want ErrInvalidPublicKey", name, err)
		}
		if _, err := alice.Open(make([]byte, SealOverhead), data); !errors.Is(err, ErrInvalidPublicKey) {
			t.Errorf("%s: Open error = %v, want ErrInvalidPublicKey", name, err)
		}
	}
}

func TestLoadIdentityRejectsScalarsOutOfRange(t *testing.T) {
	private := newTestIdentity(t).PrivateKey()
	ecdsaOffset := headerSize + mldsaSeedSize
	ecdhOffset := PrivateKeySize - p256ScalarSize
	order := p256Order.Bytes()

	set := func(offset int, value []byte) []byte {
		changed := bytes.Clone(private)
		copy(changed[offset:], value)
		return changed
	}
	invalid := map[string][]byte{
		"ECDSA scalar equal to the order":    set(ecdsaOffset, order),
		"ECDSA scalar larger than the order": set(ecdsaOffset, bytes.Repeat([]byte{0xFF}, 32)),
		"ECDH scalar equal to the order":     set(ecdhOffset, order),
		"ECDH scalar larger than the order":  set(ecdhOffset, bytes.Repeat([]byte{0xFF}, 32)),
		"ECDSA scalar equal to ECDH scalar":  set(ecdhOffset, private[ecdsaOffset:ecdsaOffset+p256ScalarSize]),
		"kind of a public key":               setByte(private, 1, kindPublicKey),
		"nil":                                nil,
	}
	for name, data := range invalid {
		if _, err := LoadIdentity(data); !errors.Is(err, ErrInvalidPrivateKey) {
			t.Errorf("%s: error = %v, want ErrInvalidPrivateKey", name, err)
		}
	}

	// All seeds are correct ML-DSA and ML-KEM seeds.
	for _, value := range []byte{0x00, 0xFF} {
		seeds := bytes.Clone(private)
		for i := headerSize; i < headerSize+mldsaSeedSize; i++ {
			seeds[i] = value
		}
		for i := ecdsaOffset + p256ScalarSize; i < ecdhOffset; i++ {
			seeds[i] = value
		}
		identity, err := LoadIdentity(seeds)
		if err != nil {
			t.Fatalf("seeds of %#x: %v", value, err)
		}
		if !bytes.Equal(identity.PrivateKey(), seeds) {
			t.Errorf("seeds of %#x: the private key is different", value)
		}
	}
}

func TestSignatureRejectsValuesOutOfRange(t *testing.T) {
	alice := newTestIdentity(t)
	data := []byte("data")
	signature, err := alice.Sign(data)
	if err != nil {
		t.Fatal(err)
	}
	rOffset := headerSize + mldsaSignatureSize
	sOffset := rOffset + p256ScalarSize
	order := p256Order.Bytes()
	zero := make([]byte, p256ScalarSize)

	set := func(offset int, value []byte) []byte {
		changed := bytes.Clone(signature)
		copy(changed[offset:], value)
		return changed
	}
	invalid := map[string][]byte{
		"r is zero":            set(rOffset, zero),
		"r is the order":       set(rOffset, order),
		"r is larger":          set(rOffset, bytes.Repeat([]byte{0xFF}, 32)),
		"s is zero":            set(sOffset, zero),
		"s is the order":       set(sOffset, order),
		"s is larger":          set(sOffset, bytes.Repeat([]byte{0xFF}, 32)),
		"ML-DSA part is zero":  set(headerSize, make([]byte, mldsaSignatureSize)),
		"ML-DSA part is ones":  set(headerSize, bytes.Repeat([]byte{0xFF}, mldsaSignatureSize)),
		"all zero":             make([]byte, SignatureSize),
		"header only":          signature[:headerSize],
		"kind of a ciphertext": setByte(signature, 1, kindCiphertext),
	}
	for name, changed := range invalid {
		if Verify(changed, data, alice.PublicKey()) {
			t.Errorf("%s: the signature is valid, want not valid", name)
		}
	}
}

func TestSignaturesAreRandomized(t *testing.T) {
	alice := newTestIdentity(t)
	data := []byte("data")
	first, err := alice.Sign(data)
	if err != nil {
		t.Fatal(err)
	}
	second, err := alice.Sign(data)
	if err != nil {
		t.Fatal(err)
	}
	split := headerSize + mldsaSignatureSize
	if bytes.Equal(first[:split], second[:split]) {
		t.Error("two ML-DSA signatures of the same data are equal")
	}
	if bytes.Equal(first[split:], second[split:]) {
		t.Error("two ECDSA signatures of the same data are equal")
	}
	if !Verify(first, data, alice.PublicKey()) || !Verify(second, data, alice.PublicKey()) {
		t.Error("a correct signature is not valid")
	}
}

// The functions must not change the bytes that the caller gives.
func TestInputsAreNotChanged(t *testing.T) {
	alice, bob := newTestIdentity(t), newTestIdentity(t)
	data := []byte("location 52.37, 4.89")
	alicePublic, bobPublic := alice.PublicKey(), bob.PublicKey()
	signature, _ := alice.Sign(data)
	ciphertext, _ := Encrypt(data, bobPublic)
	sealed, _ := alice.Seal(data, bobPublic)

	inputs := [][]byte{data, alicePublic, bobPublic, signature, ciphertext, sealed}
	copies := make([][]byte, len(inputs))
	for i, input := range inputs {
		copies[i] = bytes.Clone(input)
	}

	Verify(signature, data, alicePublic)
	if _, err := bob.Decrypt(ciphertext); err != nil {
		t.Fatal(err)
	}
	if _, err := bob.Open(sealed, alicePublic); err != nil {
		t.Fatal(err)
	}
	// Failures must not change the inputs.
	alice.Decrypt(ciphertext)
	alice.Open(sealed, bobPublic)

	for i, input := range inputs {
		if !bytes.Equal(input, copies[i]) {
			t.Errorf("input %d changed", i)
		}
	}
}

func TestKeysAreCopies(t *testing.T) {
	alice := newTestIdentity(t)
	public, private := alice.PublicKey(), alice.PrivateKey()
	clear(public)
	clear(private)
	if bytes.Equal(alice.PublicKey(), public) {
		t.Error("PublicKey returns memory of the identity")
	}
	if bytes.Equal(alice.PrivateKey(), private) {
		t.Error("PrivateKey returns memory of the identity")
	}
	signature, err := alice.Sign([]byte("data"))
	if err != nil {
		t.Fatal(err)
	}
	if !Verify(signature, []byte("data"), alice.PublicKey()) {
		t.Error("the identity does not work after the caller changed the key bytes")
	}
}

func TestIdentitiesAreDifferent(t *testing.T) {
	alice, bob := newTestIdentity(t), newTestIdentity(t)
	if bytes.Equal(alice.PublicKey(), bob.PublicKey()) {
		t.Error("two new identities have the same public key")
	}
	if bytes.Equal(alice.PrivateKey(), bob.PrivateKey()) {
		t.Error("two new identities have the same private key")
	}
	// The ECDSA key and the ECDH key of one identity must be different.
	public := alice.PublicKey()
	ecdsaOffset := headerSize + mldsaPublicKeySize
	ecdhOffset := PublicKeySize - p256PublicKeySize
	if bytes.Equal(public[ecdsaOffset:ecdsaOffset+p256PublicKeySize], public[ecdhOffset:]) {
		t.Error("the ECDSA key and the ECDH key are the same")
	}
}

// An Identity is safe for concurrent use. Do this test with -race.
func TestConcurrentUse(t *testing.T) {
	alice, bob := newTestIdentity(t), newTestIdentity(t)
	alicePublic, bobPublic := alice.PublicKey(), bob.PublicKey()

	var group sync.WaitGroup
	failures := make(chan string, 64)
	for worker := range 8 {
		group.Go(func() {
			data := bytes.Repeat([]byte{byte(worker)}, 64)
			for range 8 {
				signature, err := alice.Sign(data)
				if err != nil || !Verify(signature, data, alicePublic) {
					failures <- "sign"
				}
				sealed, err := alice.Seal(data, bobPublic)
				if err != nil {
					failures <- "seal"
					continue
				}
				opened, err := bob.Open(sealed, alicePublic)
				if err != nil || !bytes.Equal(opened, data) {
					failures <- "open"
				}
				ciphertext, err := Encrypt(data, bobPublic)
				if err != nil {
					failures <- "encrypt"
					continue
				}
				decrypted, err := bob.Decrypt(ciphertext)
				if err != nil || !bytes.Equal(decrypted, data) {
					failures <- "decrypt"
				}
				_ = alice.PublicKey()
				_ = alice.PrivateKey()
			}
		})
	}
	group.Wait()
	close(failures)
	for failure := range failures {
		t.Errorf("concurrent %s failed", failure)
	}
}

// Sealed data is a slot, then a body. The body encrypts the fingerprint of
// the sender, the signature, the list of commitments and the block, in
// this sequence.
func TestSealedLayout(t *testing.T) {
	alice, bob := newTestIdentity(t), newTestIdentity(t)
	data := []byte("data")
	sealed, err := alice.Seal(data, bob.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	if len(sealed) != SealOverhead+len(data) || SealOverhead != 6527 || SlotSize != 1715 || BodyOverhead != 4812 {
		t.Fatalf("sealed data has %d bytes, overhead %d, slot %d, body %d", len(sealed), SealOverhead, SlotSize, BodyOverhead)
	}
	slot, body := sealed[:SlotSize], sealed[SlotSize:]
	if slot[0] != version || slot[1] != kindSlot || body[0] != version || body[1] != kindBody {
		t.Errorf("headers = %#x %#x and %#x %#x", slot[0], slot[1], body[0], body[1])
	}
	salt, secret := openSlot(t, bob, slot)
	inner, err := decryptBody(secret, body)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(inner[:FingerprintSize], alice.publicHash[:]) {
		t.Error("the first bytes are not the fingerprint of the sender")
	}
	inner = inner[FingerprintSize:]
	if inner[0] != version || inner[1] != kindSignature {
		t.Errorf("signature header = %#x %#x", inner[0], inner[1])
	}
	signature, inner := inner[:SignatureSize], inner[SignatureSize:]
	if inner[0] != 1 || !bytes.Equal(inner[1:1+commitmentSize], commitment(salt, bob.publicHash[:])) {
		t.Error("the list does not have the one commitment to the recipient")
	}
	if !bytes.Equal(inner[1+commitmentSize:], []byte{0, 0, 0, 4, 'd', 'a', 't', 'a'}) {
		t.Error("the block is not the size of the data, then the data")
	}
	// The signature in sealed data must not be valid as a signature of Sign.
	if Verify(signature, data, alice.PublicKey()) {
		t.Error("the signature in sealed data is valid for Verify")
	}

	ciphertext, err := Encrypt(data, bob.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	if ciphertext[0] != version || ciphertext[1] != kindCiphertext {
		t.Errorf("ciphertext header = %#x %#x", ciphertext[0], ciphertext[1])
	}
}

// Open must reject sealed data if the sender signed for a different
// recipient, with a different sender key or for a different context.
func TestOpenExaminesTheSignedParts(t *testing.T) {
	alice, bob, carol := newTestIdentity(t), newTestIdentity(t), newTestIdentity(t)
	data := []byte("data")

	correct := newSealedParts(t, alice, data, 0, nil, bob)
	if _, err := bob.Open(correct.sealed(), alice.PublicKey()); err != nil {
		t.Fatalf("correct sealed data: %v", err)
	}

	// The sender made the commitment for Carol, and the slot for Bob.
	forCarol := newSealedParts(t, alice, data, 0, nil, carol)
	otherRecipient := append(forCarol.slot(0, bob), forCarol.body()...)
	// The signed message has the fingerprint of Carol as the sender.
	otherSender := newSealedParts(t, alice, data, 0, nil, bob)
	signature, err := alice.sign(purposeSealSign, sealParts(carol.publicHash[:], nil, otherSender.list, otherSender.block)...)
	if err != nil {
		t.Fatal(err)
	}
	otherSender.signature = signature
	// A recipient has the secret of the body. It changes the data and
	// keeps the signature.
	changed := newSealedParts(t, alice, data, 0, nil, bob, carol)
	changed.block = testBlock([]byte("DATA"), 4)
	// A recipient changes the padding and keeps the signature.
	padded := newSealedParts(t, alice, data, 0, nil, bob)
	padded.block = testBlock(data, 16)
	// A recipient adds a commitment for a different person.
	added := newSealedParts(t, alice, data, 0, nil, bob)
	added.list[0] = 2
	added.list = append(added.list, commitment(added.salts[0], carol.publicHash[:])...)

	invalid := map[string][]byte{
		"signed for a different recipient": otherRecipient,
		"signed with a different sender":   otherSender.sealed(),
		"data changed by a recipient":      append(changed.slot(1, carol), changed.body()...),
		"padding changed by a recipient":   padded.sealed(),
		"commitment added by a recipient":  append(added.slot(0, carol), added.body()...),
		"signed for a context":             newSealedParts(t, alice, data, 0, []byte("context"), bob).sealed(),
	}
	for name, sealed := range invalid {
		for _, recipient := range []*Identity{bob, carol} {
			_, err := recipient.Open(sealed, alice.PublicKey())
			if errors.Is(err, ErrInvalidCiphertext) {
				continue // The slot is for the other recipient.
			}
			if !errors.Is(err, ErrInvalidSignature) {
				t.Errorf("%s: error = %v, want ErrInvalidSignature", name, err)
			}
		}
	}
	// A slot that a recipient makes for a different person, with its own
	// salt and the correct body.
	forwarded := append(correct.slot(0, carol), correct.body()...)
	if _, err := carol.Open(forwarded, alice.PublicKey()); !errors.Is(err, ErrInvalidSignature) {
		t.Errorf("forwarded: error = %v, want ErrInvalidSignature", err)
	}
}
