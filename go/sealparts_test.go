package pqseal

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"testing"
)

// sealedParts holds the parts of sealed data before the encryption. A test
// changes one part to make sealed data that is not correct, and that only
// a person with the private keys or with the secret of the body can make.
type sealedParts struct {
	t          *testing.T
	sender     *Identity
	recipients []*Identity
	context    []byte

	secret      []byte
	salts       [][]byte
	fingerprint []byte
	signature   []byte
	// list is the number of recipients, then the commitments.
	list []byte
	// block is the size of the data, the data and the padding.
	block []byte
}

// newSealedParts makes the parts of correct sealed data. A padding of 0
// gives no padding.
func newSealedParts(t *testing.T, sender *Identity, data []byte, padding int, context []byte, recipients ...*Identity) *sealedParts {
	t.Helper()
	p := &sealedParts{t: t, sender: sender, recipients: recipients, context: context}
	p.secret = make([]byte, bodySecretSize)
	rand.Read(p.secret)
	p.list = []byte{byte(len(recipients))}
	for _, recipient := range recipients {
		salt := make([]byte, saltSize)
		rand.Read(salt)
		p.salts = append(p.salts, salt)
		p.list = append(p.list, commitment(salt, recipient.publicHash[:])...)
	}
	padded, ok := paddedSize(len(data), padding)
	if !ok {
		t.Fatal("the padding is not correct")
	}
	p.block = testBlock(data, padded)
	p.fingerprint = bytes.Clone(sender.publicHash[:])
	p.sign()
	return p
}

// testBlock returns the size of the data, the data, and zero bytes until
// the data and the zero bytes have the padded size.
func testBlock(data []byte, padded int) []byte {
	block := make([]byte, 4+max(padded, len(data)))
	binary.BigEndian.PutUint32(block, uint32(len(data)))
	copy(block[4:], data)
	return block
}

// sign makes the signature again, for the parts as they are now.
func (p *sealedParts) sign() *sealedParts {
	p.t.Helper()
	signature, err := p.sender.sign(purposeSealSign, sealParts(p.sender.publicHash[:], p.context, p.list, p.block)...)
	if err != nil {
		p.t.Fatal(err)
	}
	p.signature = signature
	return p
}

func (p *sealedParts) inner() []byte {
	return bytes.Join([][]byte{p.fingerprint, p.signature, p.list, p.block}, nil)
}

// body encrypts the parts. The result has a correct tag.
func (p *sealedParts) body() []byte {
	p.t.Helper()
	body, err := encryptBody(p.secret, p.inner())
	if err != nil {
		p.t.Fatal(err)
	}
	return body
}

// slot makes a slot for the recipient with the salt of the position n.
func (p *sealedParts) slot(n int, recipient *Identity) []byte {
	p.t.Helper()
	public, err := parsePublicKey(recipient.PublicKey())
	if err != nil {
		p.t.Fatal(err)
	}
	slot, err := public.encrypt(kindSlot, purposeSlot, append(bytes.Clone(p.salts[n]), p.secret...))
	if err != nil {
		p.t.Fatal(err)
	}
	return slot
}

// sealed returns the slot of the first recipient, then the body.
func (p *sealedParts) sealed() []byte {
	p.t.Helper()
	return append(p.slot(0, p.recipients[0]), p.body()...)
}

// openSlot returns the salt and the secret of a slot.
func openSlot(t *testing.T, recipient *Identity, slot []byte) (salt, secret []byte) {
	t.Helper()
	inner, err := recipient.decrypt(kindSlot, purposeSlot, slot)
	if err != nil {
		t.Fatal(err)
	}
	return inner[:saltSize], inner[saltSize:]
}
