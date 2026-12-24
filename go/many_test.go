package pqseal

import (
	"bytes"
	"errors"
	"fmt"
	"testing"
)

// SealMany makes one body and one slot for each recipient. Each recipient
// opens the body with its own slot.
func TestSealMany(t *testing.T) {
	alice := newTestIdentity(t)
	data := []byte("52.37, 4.89")
	for _, count := range []int{1, 2, 16} {
		recipients := make([]*Identity, count)
		keys := make([][]byte, count)
		for n := range recipients {
			recipients[n] = newTestIdentity(t)
			keys[n] = recipients[n].PublicKey()
		}
		body, slots, err := alice.SealMany(data, keys)
		if err != nil {
			t.Fatal(err)
		}
		if len(slots) != count || len(body) != BodyOverhead+(count-1)*BodyRecipientSize+len(data) {
			t.Fatalf("%d recipients: %d slots, body of %d bytes", count, len(slots), len(body))
		}
		senders := [][]byte{alice.PublicKey()}
		for n, recipient := range recipients {
			if len(slots[n]) != SlotSize {
				t.Fatalf("slot %d has %d bytes", n, len(slots[n]))
			}
			got, sender, err := recipient.OpenMany(body, slots[n], senders)
			if err != nil || !bytes.Equal(got, data) || !bytes.Equal(sender, alice.PublicKey()) {
				t.Errorf("%d recipients: OpenMany of slot %d: %v", count, n, err)
			}
			// The slot, then the body, is sealed data.
			joined := append(bytes.Clone(slots[n]), body...)
			if got, err := recipient.Open(joined, alice.PublicKey()); err != nil || !bytes.Equal(got, data) {
				t.Errorf("%d recipients: Open of slot %d and the body: %v", count, n, err)
			}
			// The slot of a different recipient does not open.
			other := slots[(n+1)%count]
			if _, _, err := recipient.OpenMany(body, other, senders); count > 1 && !errors.Is(err, ErrInvalidCiphertext) {
				t.Errorf("%d recipients: slot of a different recipient: error = %v", count, err)
			}
		}
	}
}

// The size of one message for 4 recipients, with 500 bytes of data.
func TestSealManySize(t *testing.T) {
	alice := newTestIdentity(t)
	keys := make([][]byte, 4)
	for n := range keys {
		keys[n] = newTestIdentity(t).PublicKey()
	}
	body, slots, err := alice.SealMany(make([]byte, 500), keys)
	if err != nil {
		t.Fatal(err)
	}
	if total := len(body) + 4*len(slots[0]); total != 12268 {
		t.Errorf("total = %d bytes, want 12268", total)
	}
}

func TestSealManyRejectsIncorrectLists(t *testing.T) {
	alice, bob := newTestIdentity(t), newTestIdentity(t)
	data := []byte("data")
	if _, _, err := alice.SealMany(data, nil); !errors.Is(err, ErrInvalidPublicKey) {
		t.Errorf("no recipients: error = %v, want ErrInvalidPublicKey", err)
	}
	if _, _, err := alice.SealMany(data, [][]byte{bob.PublicKey(), {1, 2, 3}}); !errors.Is(err, ErrInvalidPublicKey) {
		t.Errorf("incorrect public key: error = %v, want ErrInvalidPublicKey", err)
	}
	many := make([][]byte, MaxRecipients+1)
	for n := range many {
		many[n] = bob.PublicKey()
	}
	if _, _, err := alice.SealMany(data, many); !errors.Is(err, ErrDataTooLarge) {
		t.Errorf("%d recipients: error = %v, want ErrDataTooLarge", len(many), err)
	}
	// The maximum number, and the same recipient more than one time.
	body, slots, err := alice.SealMany(data, many[:MaxRecipients])
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range []int{0, MaxRecipients - 1} {
		if got, _, err := bob.OpenMany(body, slots[n], [][]byte{alice.PublicKey()}); err != nil || !bytes.Equal(got, data) {
			t.Errorf("slot %d of %d: %v", n, MaxRecipients, err)
		}
	}
}

// A recipient has the secret of the body. It must not be able to make a
// second item, with different data, that a different recipient accepts
// as data from the sender.
func TestRecipientCannotChangeTheData(t *testing.T) {
	alice, bob, carol := newTestIdentity(t), newTestIdentity(t), newTestIdentity(t)
	body, slots, err := alice.SealMany([]byte("pay 10"), [][]byte{bob.PublicKey(), carol.PublicKey()})
	if err != nil {
		t.Fatal(err)
	}
	// Bob opens his slot, decrypts the body and encrypts a changed body
	// with the same secret. Carol has a slot for this secret.
	_, secret := openSlot(t, bob, slots[0])
	inner, err := decryptBody(secret, body)
	if err != nil {
		t.Fatal(err)
	}
	changed := bytes.Clone(inner)
	copy(changed[len(changed)-2:], "99")
	forged, err := encryptBody(secret, changed)
	if err != nil {
		t.Fatal(err)
	}
	senders := [][]byte{alice.PublicKey()}
	if _, _, err := carol.OpenMany(forged, slots[1], senders); !errors.Is(err, ErrInvalidSignature) {
		t.Errorf("changed data: error = %v, want ErrInvalidSignature", err)
	}
	if got, _, err := carol.OpenMany(body, slots[1], senders); err != nil || string(got) != "pay 10" {
		t.Errorf("the correct body: %v", err)
	}
	// Bob as the sender: Carol accepts it only as data from Bob.
	fromBob, err := bob.Seal([]byte("pay 99"), carol.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := carol.Open(fromBob, alice.PublicKey()); !errors.Is(err, ErrInvalidSignature) {
		t.Errorf("data from Bob with Alice as the sender: error = %v, want ErrInvalidSignature", err)
	}
}

// A signature and sealed data for one context are not valid for a
// different context or for no context.
func TestContext(t *testing.T) {
	alice, bob := newTestIdentity(t), newTestIdentity(t)
	data := []byte("data")
	a, b := []byte("example.org/devices/1"), []byte("example.org/zones/1")
	contexts := map[string][]Option{
		"none": nil, "empty": {WithContext([]byte{})}, "a": {WithContext(a)}, "b": {WithContext(b)},
	}
	same := func(x, y string) bool {
		return x == y || (x == "none" && y == "empty") || (x == "empty" && y == "none")
	}
	for made, options := range contexts {
		signature, err := alice.Sign(data, options...)
		if err != nil {
			t.Fatal(err)
		}
		sealed, err := alice.Seal(data, bob.PublicKey(), options...)
		if err != nil {
			t.Fatal(err)
		}
		if len(signature) != SignatureSize || len(sealed) != SealOverhead+len(data) {
			t.Errorf("context %s: the context changed a size", made)
		}
		for used, options := range contexts {
			if got := Verify(signature, data, alice.PublicKey(), options...); got != same(made, used) {
				t.Errorf("signature for context %s, Verify with context %s: %v", made, used, got)
			}
			_, err := bob.Open(sealed, alice.PublicKey(), options...)
			if same(made, used) && err != nil {
				t.Errorf("sealed for context %s, Open with context %s: %v", made, used, err)
			}
			if !same(made, used) && !errors.Is(err, ErrInvalidSignature) {
				t.Errorf("sealed for context %s, Open with context %s: error = %v, want ErrInvalidSignature", made, used, err)
			}
		}
	}

	maximum, tooLong := make([]byte, MaxContextSize), make([]byte, MaxContextSize+1)
	signature, err := alice.Sign(data, WithContext(maximum))
	if err != nil || !Verify(signature, data, alice.PublicKey(), WithContext(maximum)) {
		t.Errorf("Sign with a context of the maximum size: %v", err)
	}
	if _, err := alice.Sign(data, WithContext(tooLong)); !errors.Is(err, ErrDataTooLarge) {
		t.Errorf("Sign with a long context: error = %v, want ErrDataTooLarge", err)
	}
	if Verify(signature, data, alice.PublicKey(), WithContext(tooLong)) {
		t.Error("Verify accepted a long context")
	}
	if _, err := alice.Seal(data, bob.PublicKey(), WithContext(tooLong)); !errors.Is(err, ErrDataTooLarge) {
		t.Errorf("Seal with a long context: error = %v, want ErrDataTooLarge", err)
	}
	sealed, err := alice.Seal(data, bob.PublicKey(), WithContext(maximum))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := bob.Open(sealed, alice.PublicKey(), WithContext(maximum)); err != nil {
		t.Errorf("Open with a context of the maximum size: %v", err)
	}
	if _, err := bob.Open(sealed, alice.PublicKey(), WithContext(tooLong)); !errors.Is(err, ErrInvalidSignature) {
		t.Errorf("Open with a long context: error = %v, want ErrInvalidSignature", err)
	}
	// A nil option has no effect.
	if _, err := alice.Sign(data, nil); err != nil {
		t.Errorf("Sign with a nil option: %v", err)
	}
}

// Data of different sizes in the same block gives sealed data of the same
// size. Open removes the padding.
func TestPadding(t *testing.T) {
	alice, bob := newTestIdentity(t), newTestIdentity(t)
	sizes := map[int]int{0: 256, 1: 256, 255: 256, 256: 256, 257: 512, 1000: 1024}
	for size, padded := range sizes {
		data := bytes.Repeat([]byte{0xA5}, size)
		sealed, err := alice.Seal(data, bob.PublicKey(), WithPadding(256))
		if err != nil {
			t.Fatal(err)
		}
		if len(sealed) != SealOverhead+padded {
			t.Errorf("%d bytes of data: sealed data has %d bytes, want %d", size, len(sealed), SealOverhead+padded)
		}
		got, err := bob.Open(sealed, alice.PublicKey())
		if err != nil || got == nil || !bytes.Equal(got, data) {
			t.Errorf("%d bytes of data: Open: %v", size, err)
		}
	}
	// No padding.
	for _, block := range []int{0, 1} {
		sealed, err := alice.Seal([]byte("data"), bob.PublicKey(), WithPadding(block))
		if err != nil || len(sealed) != SealOverhead+4 {
			t.Errorf("block of %d: %d bytes, %v", block, len(sealed), err)
		}
	}
	// Data that ends with zero bytes keeps them.
	data := []byte{1, 0, 0, 0}
	sealed, err := alice.Seal(data, bob.PublicKey(), WithPadding(64))
	if err != nil {
		t.Fatal(err)
	}
	if got, err := bob.Open(sealed, alice.PublicKey()); err != nil || !bytes.Equal(got, data) {
		t.Errorf("data that ends with zero bytes: %v, %v", got, err)
	}
	// With many recipients.
	body, slots, err := alice.SealMany(data, [][]byte{bob.PublicKey(), alice.PublicKey()}, WithPadding(64), WithContext([]byte("c")))
	if err != nil || len(body) != BodyOverhead+BodyRecipientSize+64 {
		t.Fatalf("SealMany with padding: body of %d bytes, %v", len(body), err)
	}
	if got, _, err := alice.OpenMany(body, slots[1], [][]byte{alice.PublicKey()}, WithContext([]byte("c"))); err != nil || !bytes.Equal(got, data) {
		t.Errorf("OpenMany with padding: %v", err)
	}
}

// The body must have a correct structure. The sender signs each of these
// bodies, thus only the structure is the cause of the error.
func TestOpenRejectsIncorrectBodies(t *testing.T) {
	alice, bob := newTestIdentity(t), newTestIdentity(t)
	data := []byte("data")
	make := func(change func(p *sealedParts)) []byte {
		p := newSealedParts(t, alice, data, 16, nil, bob)
		change(p)
		return p.sign().sealed()
	}
	if _, err := bob.Open(make(func(p *sealedParts) {}), alice.PublicKey()); err != nil {
		t.Fatalf("correct sealed data: %v", err)
	}
	invalid := map[string]func(p *sealedParts){
		"no recipients":                      func(p *sealedParts) { p.list = []byte{0} },
		"more recipients than commitments":   func(p *sealedParts) { p.list[0] = 2 },
		"fewer recipients than commitments":  func(p *sealedParts) { p.list = append(p.list, p.list[1:]...) },
		"size of the data larger than block": func(p *sealedParts) { p.block[3] = 17 },
		"size of the data is very large":     func(p *sealedParts) { p.block[0] = 0xFF },
		"padding is not zero":                func(p *sealedParts) { p.block[len(p.block)-1] = 1 },
		"block without the size of the data": func(p *sealedParts) { p.block = p.block[:3] },
		"no block":                           func(p *sealedParts) { p.block = nil },
	}
	for name, change := range invalid {
		if _, err := bob.Open(make(change), alice.PublicKey()); !errors.Is(err, ErrInvalidCiphertext) {
			t.Errorf("%s: error = %v, want ErrInvalidCiphertext", name, err)
		}
	}
}

func ExampleIdentity_SealMany() {
	sender, _ := NewIdentity()
	first, _ := NewIdentity()
	second, _ := NewIdentity()

	// One body, and one slot for each recipient.
	body, slots, _ := sender.SealMany([]byte("52.37, 4.89"),
		[][]byte{first.PublicKey(), second.PublicKey()},
		WithContext([]byte("example.org/position/1")), WithPadding(64))

	// The second recipient gets the body and its slot.
	data, _, err := second.OpenMany(body, slots[1], [][]byte{sender.PublicKey()},
		WithContext([]byte("example.org/position/1")))
	fmt.Println(string(data), err, len(slots[1]), len(body))
	// Output: 52.37, 4.89 <nil> 1715 4908
}
