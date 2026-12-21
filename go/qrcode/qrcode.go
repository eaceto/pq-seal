// Package qrcode changes a public key of PQ-Seal into the texts of four QR
// codes, and the texts of four QR codes into a public key.
//
// A public key has 4292 bytes. This is too large for one QR code. Thus one
// person shows four QR codes, and a different person reads them, in each
// sequence. This package makes and reads the texts only. It does not make
// or read the images.
//
// A text has only digits, capital letters and the characters of the
// alphanumeric mode of QR codes. Use that mode, and not the byte mode, to
// get small images. Each text has 1637 characters.
//
// The file spec/format.md, section 13, gives the format of the texts.
//
// The QR codes do not tell who owns the public key. The persons must make
// sure that the QR codes come from the correct person, for example because
// one person sees the screen of the other.
package qrcode

import (
	"encoding/hex"
	"strconv"
	"strings"

	pqseal "github.com/eaceto/pq-seal/go"
)

const (
	// Count is the number of QR codes for one public key.
	Count = 4

	prefix     = "PQSL1"
	checkSize  = 8
	partSize   = pqseal.PublicKeySize / Count
	alphabet45 = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ $%*+-./:"
)

// Texts returns the texts of the four QR codes for a public key.
//
// Texts returns [pqseal.ErrInvalidPublicKey] if the public key has an
// incorrect format.
func Texts(publicKey []byte) ([]string, error) {
	fingerprint, err := pqseal.Fingerprint(publicKey)
	if err != nil {
		return nil, err
	}
	check := strings.ToUpper(hex.EncodeToString(fingerprint[:checkSize]))
	texts := make([]string, Count)
	for n := range texts {
		part := publicKey[n*partSize : (n+1)*partSize]
		texts[n] = prefix + ":" + strconv.Itoa(n+1) + ":" + strconv.Itoa(Count) + ":" + check + ":" + encode45(part)
	}
	return texts, nil
}

// PublicKey returns the public key from the texts of its four QR codes.
// The texts can be in each sequence.
//
// PublicKey returns [pqseal.ErrInvalidPublicKey] if a text is absent or
// not correct, if the texts are not from the same public key, or if the
// result is not a correct public key.
func PublicKey(texts []string) ([]byte, error) {
	if len(texts) != Count {
		return nil, pqseal.ErrInvalidPublicKey
	}
	var parts [Count][]byte
	check := ""
	for _, text := range texts {
		fields := strings.SplitN(text, ":", 5)
		if len(fields) != 5 || fields[0] != prefix || fields[2] != strconv.Itoa(Count) {
			return nil, pqseal.ErrInvalidPublicKey
		}
		index := strings.Index("1234", fields[1])
		if len(fields[1]) != 1 || index < 0 || parts[index] != nil {
			return nil, pqseal.ErrInvalidPublicKey
		}
		if check == "" {
			check = fields[3]
		}
		if len(fields[3]) != 2*checkSize || fields[3] != check {
			return nil, pqseal.ErrInvalidPublicKey
		}
		part, ok := decode45(fields[4])
		if !ok || len(part) != partSize {
			return nil, pqseal.ErrInvalidPublicKey
		}
		parts[index] = part
	}
	publicKey := make([]byte, 0, pqseal.PublicKeySize)
	for _, part := range parts {
		publicKey = append(publicKey, part...)
	}
	fingerprint, err := pqseal.Fingerprint(publicKey)
	if err != nil {
		return nil, err
	}
	if strings.ToUpper(hex.EncodeToString(fingerprint[:checkSize])) != check {
		return nil, pqseal.ErrInvalidPublicKey
	}
	return publicKey, nil
}

// encode45 writes bytes in Base45 (RFC 9285).
func encode45(data []byte) string {
	var text strings.Builder
	text.Grow((len(data)/2)*3 + 2)
	for len(data) >= 2 {
		value := int(data[0])<<8 | int(data[1])
		text.WriteByte(alphabet45[value%45])
		text.WriteByte(alphabet45[value/45%45])
		text.WriteByte(alphabet45[value/2025])
		data = data[2:]
	}
	if len(data) == 1 {
		text.WriteByte(alphabet45[int(data[0])%45])
		text.WriteByte(alphabet45[int(data[0])/45])
	}
	return text.String()
}

// decode45 reads Base45 (RFC 9285). The result is false if the text is not
// correct.
func decode45(text string) ([]byte, bool) {
	if len(text)%3 == 1 {
		return nil, false
	}
	data := make([]byte, 0, len(text)/3*2+1)
	for len(text) > 0 {
		size := min(3, len(text))
		value, scale := 0, 1
		for n := 0; n < size; n++ {
			digit := strings.IndexByte(alphabet45, text[n])
			if digit < 0 {
				return nil, false
			}
			value += digit * scale
			scale *= 45
		}
		if size == 3 {
			if value > 0xFFFF {
				return nil, false
			}
			data = append(data, byte(value>>8), byte(value))
		} else {
			if value > 0xFF {
				return nil, false
			}
			data = append(data, byte(value))
		}
		text = text[size:]
	}
	return data, true
}
