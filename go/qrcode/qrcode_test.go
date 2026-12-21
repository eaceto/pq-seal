package qrcode

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"os"
	"strings"
	"testing"

	pqseal "github.com/eaceto/pq-seal/go"
)

var update = flag.Bool("update", false, "make the file of the test vectors again")

const (
	vectorsPath = "../../spec/vectors/qrcode.json"
	keysPath    = "../../spec/vectors/v1.json"
)

type vectorFile struct {
	Comment string          `json:"comment"`
	Valid   []vectorValid   `json:"valid"`
	Invalid []vectorInvalid `json:"invalid"`
}

type vectorValid struct {
	Name      string   `json:"name"`
	PublicKey []byte   `json:"public_key"`
	Texts     []string `json:"texts"`
}

type vectorInvalid struct {
	Name  string   `json:"name"`
	Texts []string `json:"texts"`
}

func newKey(t *testing.T) []byte {
	t.Helper()
	identity, err := pqseal.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	return identity.PublicKey()
}

func TestTextsAndPublicKey(t *testing.T) {
	publicKey := newKey(t)
	texts, err := Texts(publicKey)
	if err != nil {
		t.Fatal(err)
	}
	if len(texts) != Count {
		t.Fatalf("%d texts, want %d", len(texts), Count)
	}
	for n, text := range texts {
		if len(text) != 1637 {
			t.Errorf("text %d has %d characters, want 1637", n+1, len(text))
		}
		// Only characters of the alphanumeric mode of QR codes.
		if strings.Trim(text, alphabet45) != "" {
			t.Errorf("text %d has a character that is not alphanumeric", n+1)
		}
	}
	got, err := PublicKey(texts)
	if err != nil || !bytes.Equal(got, publicKey) {
		t.Fatalf("PublicKey: equal = %v, error = %v", bytes.Equal(got, publicKey), err)
	}
	// Each sequence is correct.
	if got, err := PublicKey([]string{texts[2], texts[0], texts[3], texts[1]}); err != nil || !bytes.Equal(got, publicKey) {
		t.Errorf("different sequence: error = %v", err)
	}
	if _, err := Texts(publicKey[1:]); !errors.Is(err, pqseal.ErrInvalidPublicKey) {
		t.Errorf("Texts of an incorrect public key: error = %v", err)
	}
}

// invalidTexts makes sets of texts that are not correct.
func invalidTexts(texts, other []string) []vectorInvalid {
	replace := func(n int, text string) []string {
		result := append([]string(nil), texts...)
		result[n] = text
		return result
	}
	last := texts[3]
	changed := last[:len(last)-1] + string(alphabet45[(strings.IndexByte(alphabet45, last[len(last)-1])+1)%45])
	return []vectorInvalid{
		{"no texts", []string{}},
		{"three texts", texts[:3]},
		{"five texts", append(append([]string(nil), texts...), texts[0])},
		{"one text two times", replace(1, texts[0])},
		{"one text of a different public key", replace(2, other[2])},
		{"the check of a different public key", replace(0, strings.Replace(texts[0], texts[0][10:26], other[0][10:26], 1))},
		{"one character changed", replace(3, changed)},
		{"one character removed", replace(3, last[:len(last)-1])},
		{"small letters", replace(0, strings.ToLower(texts[0]))},
		{"different prefix", replace(0, "PQSL2"+texts[0][5:])},
		{"index 5", replace(3, "PQSL1:5"+last[7:])},
		{"index 0", replace(0, "PQSL1:0"+texts[0][7:])},
		{"total 5", replace(0, texts[0][:8]+"5"+texts[0][9:])},
		{"a character that is not Base45", replace(0, texts[0][:len(texts[0])-1]+"a")},
		{"a group that is too large", replace(0, texts[0][:27]+":::"+texts[0][30:])},
		{"a space at the end", replace(0, texts[0]+" ")},
		{"empty text", replace(0, "")},
	}
}

func TestPublicKeyRejectsIncorrectTexts(t *testing.T) {
	texts, err := Texts(newKey(t))
	if err != nil {
		t.Fatal(err)
	}
	other, err := Texts(newKey(t))
	if err != nil {
		t.Fatal(err)
	}
	for _, vector := range invalidTexts(texts, other) {
		if got, err := PublicKey(vector.Texts); !errors.Is(err, pqseal.ErrInvalidPublicKey) || got != nil {
			t.Errorf("%s: error = %v", vector.Name, err)
		}
	}
}

func TestBase45(t *testing.T) {
	// The examples of RFC 9285.
	for text, want := range map[string]string{"AB": "BB8", "Hello!!": "%69 VD92EX0", "base-45": "UJCLQE7W581", "ietf!": "QED8WEX0"} {
		if got := encode45([]byte(text)); got != want {
			t.Errorf("encode45(%q) = %q, want %q", text, got, want)
		}
		if got, ok := decode45(want); !ok || string(got) != text {
			t.Errorf("decode45(%q) = %q, %v", want, got, ok)
		}
	}
	for _, text := range []string{"A", "ABCD", "GGW", ":::", "ab", "::"} {
		if _, ok := decode45(text); ok {
			t.Errorf("decode45(%q) is correct, want an error", text)
		}
	}
	if got, ok := decode45(""); !ok || len(got) != 0 {
		t.Error("decode45 of an empty text is not empty")
	}
}

// The file of the test vectors. The Swift library and the Kotlin library
// must pass the same vectors.
func TestVectors(t *testing.T) {
	if *update {
		writeVectors(t)
	}
	content, err := os.ReadFile(vectorsPath)
	if err != nil {
		t.Fatalf("cannot read the vectors (run with -update to make them): %v", err)
	}
	var file vectorFile
	if err := json.Unmarshal(content, &file); err != nil {
		t.Fatal(err)
	}
	if len(file.Valid) == 0 || len(file.Invalid) == 0 {
		t.Fatal("the file has no vectors")
	}
	for _, vector := range file.Valid {
		texts, err := Texts(vector.PublicKey)
		if err != nil || strings.Join(texts, "\n") != strings.Join(vector.Texts, "\n") {
			t.Errorf("%s: Texts gives different texts, error = %v", vector.Name, err)
		}
		if got, err := PublicKey(vector.Texts); err != nil || !bytes.Equal(got, vector.PublicKey) {
			t.Errorf("%s: PublicKey: error = %v", vector.Name, err)
		}
	}
	for _, vector := range file.Invalid {
		if _, err := PublicKey(vector.Texts); !errors.Is(err, pqseal.ErrInvalidPublicKey) {
			t.Errorf("%s: error = %v, want ErrInvalidPublicKey", vector.Name, err)
		}
	}
}

func writeVectors(t *testing.T) {
	content, err := os.ReadFile(keysPath)
	if err != nil {
		t.Fatal(err)
	}
	var keys struct {
		Identities map[string]struct {
			PublicKey []byte `json:"public_key"`
		} `json:"identities"`
	}
	if err := json.Unmarshal(content, &keys); err != nil {
		t.Fatal(err)
	}
	file := vectorFile{Comment: "Test vectors for the texts of the QR codes of a public key. " +
		"See spec/format.md, section 13. The public keys are the public keys of the identities of v1.json."}
	all := map[string][]string{}
	for _, name := range []string{"alice", "bob", "carol"} {
		publicKey := keys.Identities[name].PublicKey
		texts, err := Texts(publicKey)
		if err != nil {
			t.Fatal(err)
		}
		all[name] = texts
		file.Valid = append(file.Valid, vectorValid{name, publicKey, texts})
	}
	file.Invalid = invalidTexts(all["alice"], all["bob"])
	content, err = json.MarshalIndent(file, "", " ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(vectorsPath, append(content, '\n'), 0o644); err != nil {
		t.Fatal(err)
	}
}
