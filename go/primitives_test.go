package pqseal

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hkdf"
	"crypto/mldsa"
	"crypto/mlkem"
	"crypto/mlkem/mlkemtest"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/json"
	"math/big"
	"os"
	"testing"
)

// primitiveVectors is the content of spec/vectors/primitives.json: public
// test vectors for the algorithms. The script spec/tools/primitives.py makes
// the file from the vectors of NIST and of Project Wycheproof.
type primitiveVectors struct {
	MLKEMKeygen []struct {
		ID       string `json:"id"`
		Seed, EK []byte
	} `json:"mlkem1024_keygen"`
	MLKEMEncap []struct {
		ID          string `json:"id"`
		EK, M, C, K []byte
	} `json:"mlkem1024_encap"`
	MLKEMDecap []struct {
		ID             string `json:"id"`
		Seed, EK, C, K []byte
	} `json:"mlkem1024_decap"`
	MLDSAKeygen []struct {
		ID       string `json:"id"`
		Seed, PK []byte
	} `json:"mldsa87_keygen"`
	MLDSAVerify []struct {
		ID                              string `json:"id"`
		PK, Message, Context, Signature []byte
		Valid                           bool
	} `json:"mldsa87_verify"`
	ECDSAVerify []struct {
		ID        string `json:"id"`
		PublicKey []byte `json:"public_key"`
		Message   []byte
		Signature []byte
		Valid     bool
	} `json:"ecdsa_p256_sha256_verify"`
	ECDH []struct {
		ID         string `json:"id"`
		PublicKey  []byte `json:"public_key"`
		PrivateKey []byte `json:"private_key"`
		Secret     []byte
	} `json:"ecdh_p256"`
	AESGCM []struct {
		ID                                          string `json:"id"`
		Key, Nonce, AAD, Ciphertext, Tag, Plaintext []byte
		Valid                                       bool
	} `json:"aes256_gcm"`
	HKDF []struct {
		ID                   string `json:"id"`
		IKM, Salt, Info, OKM []byte
		Size                 int
	} `json:"hkdf_sha384"`
}

func loadPrimitiveVectors(t *testing.T) *primitiveVectors {
	t.Helper()
	content, err := os.ReadFile("../spec/vectors/primitives.json")
	if err != nil {
		t.Fatal(err)
	}
	vectors := new(primitiveVectors)
	if err := json.Unmarshal(content, vectors); err != nil {
		t.Fatal(err)
	}
	return vectors
}

func TestPrimitiveVectorsFile(t *testing.T) {
	v := loadPrimitiveVectors(t)
	counts := map[string][2]int{
		"mlkem1024_keygen": {len(v.MLKEMKeygen), 10}, "mlkem1024_encap": {len(v.MLKEMEncap), 10},
		"mlkem1024_decap": {len(v.MLKEMDecap), 16}, "mldsa87_keygen": {len(v.MLDSAKeygen), 5},
		"mldsa87_verify": {len(v.MLDSAVerify), 15}, "ecdsa_p256_sha256_verify": {len(v.ECDSAVerify), 15},
		"ecdh_p256": {len(v.ECDH), 25}, "aes256_gcm": {len(v.AESGCM), 75}, "hkdf_sha384": {len(v.HKDF), 77},
	}
	for name, count := range counts {
		if count[0] != count[1] {
			t.Errorf("%s: %d vectors, want %d", name, count[0], count[1])
		}
	}
}

func TestMLKEMVectors(t *testing.T) {
	v := loadPrimitiveVectors(t)
	for _, c := range v.MLKEMKeygen {
		key, err := mlkem.NewDecapsulationKey1024(c.Seed)
		if err != nil {
			t.Fatalf("%s: %v", c.ID, err)
		}
		if !bytes.Equal(key.EncapsulationKey().Bytes(), c.EK) {
			t.Errorf("%s: incorrect encapsulation key", c.ID)
		}
	}
	for _, c := range v.MLKEMEncap {
		key, err := mlkem.NewEncapsulationKey1024(c.EK)
		if err != nil {
			t.Fatalf("%s: %v", c.ID, err)
		}
		secret, ciphertext, err := mlkemtest.Encapsulate1024(key, c.M)
		if err != nil {
			t.Fatalf("%s: %v", c.ID, err)
		}
		if !bytes.Equal(secret, c.K) || !bytes.Equal(ciphertext, c.C) {
			t.Errorf("%s: incorrect encapsulation", c.ID)
		}
	}
	for _, c := range v.MLKEMDecap {
		key, err := mlkem.NewDecapsulationKey1024(c.Seed)
		if err != nil {
			t.Fatalf("%s: %v", c.ID, err)
		}
		if !bytes.Equal(key.EncapsulationKey().Bytes(), c.EK) {
			t.Errorf("%s: incorrect encapsulation key", c.ID)
		}
		secret, err := key.Decapsulate(c.C)
		if err != nil || !bytes.Equal(secret, c.K) {
			t.Errorf("%s: incorrect decapsulation: %v", c.ID, err)
		}
	}
}

func TestMLDSAVectors(t *testing.T) {
	v := loadPrimitiveVectors(t)
	for _, c := range v.MLDSAKeygen {
		key, err := mldsa.NewPrivateKey(mldsa.MLDSA87(), c.Seed)
		if err != nil {
			t.Fatalf("%s: %v", c.ID, err)
		}
		if !bytes.Equal(key.PublicKey().Bytes(), c.PK) {
			t.Errorf("%s: incorrect public key", c.ID)
		}
	}
	valid := 0
	for _, c := range v.MLDSAVerify {
		key, err := mldsa.NewPublicKey(mldsa.MLDSA87(), c.PK)
		if err != nil {
			t.Fatalf("%s: %v", c.ID, err)
		}
		err = mldsa.Verify(key, c.Message, c.Signature, &mldsa.Options{Context: string(c.Context)})
		if (err == nil) != c.Valid {
			t.Errorf("%s: valid = %v, want %v", c.ID, err == nil, c.Valid)
		}
		if c.Valid {
			valid++
		}
	}
	if valid == 0 || valid == len(v.MLDSAVerify) {
		t.Errorf("%d of %d vectors are valid", valid, len(v.MLDSAVerify))
	}
}

func TestECDSAVectors(t *testing.T) {
	v := loadPrimitiveVectors(t)
	valid := 0
	for _, c := range v.ECDSAVerify {
		key, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), c.PublicKey)
		if err != nil {
			t.Fatalf("%s: %v", c.ID, err)
		}
		hash := sha256.Sum256(c.Message)
		r := new(big.Int).SetBytes(c.Signature[:p256ScalarSize])
		s := new(big.Int).SetBytes(c.Signature[p256ScalarSize:])
		if got := ecdsa.Verify(key, hash[:], r, s); got != c.Valid {
			t.Errorf("%s: valid = %v, want %v", c.ID, got, c.Valid)
		}
		if c.Valid {
			valid++
		}
	}
	if valid == 0 || valid == len(v.ECDSAVerify) {
		t.Errorf("%d of %d vectors are valid", valid, len(v.ECDSAVerify))
	}
}

func TestECDHVectors(t *testing.T) {
	for _, c := range loadPrimitiveVectors(t).ECDH {
		private, err := ecdh.P256().NewPrivateKey(c.PrivateKey)
		if err != nil {
			t.Fatalf("%s: %v", c.ID, err)
		}
		public, err := ecdh.P256().NewPublicKey(c.PublicKey)
		if err != nil {
			t.Fatalf("%s: %v", c.ID, err)
		}
		secret, err := private.ECDH(public)
		if err != nil || !bytes.Equal(secret, c.Secret) {
			t.Errorf("%s: incorrect secret: %v", c.ID, err)
		}
	}
}

// The package makes its cipher with newCipher. The material is the key, then
// the nonce.
func TestAESGCMVectors(t *testing.T) {
	for _, c := range loadPrimitiveVectors(t).AESGCM {
		if len(c.Key) != aeadKeySize || len(c.Nonce) != aeadNonceSize || len(c.Tag) != aeadTagSize {
			t.Fatalf("%s: incorrect sizes", c.ID)
		}
		aead, err := newCipher(append(bytes.Clone(c.Key), c.Nonce...))
		if err != nil {
			t.Fatalf("%s: %v", c.ID, err)
		}
		sealed := append(bytes.Clone(c.Ciphertext), c.Tag...)
		plaintext, err := aead.Open(nil, c.Nonce, sealed, c.AAD)
		if (err == nil) != c.Valid {
			t.Errorf("%s: valid = %v, want %v", c.ID, err == nil, c.Valid)
			continue
		}
		if !c.Valid {
			continue
		}
		if !bytes.Equal(plaintext, c.Plaintext) {
			t.Errorf("%s: incorrect plaintext", c.ID)
		}
		if got := aead.Seal(nil, c.Nonce, c.Plaintext, c.AAD); !bytes.Equal(got, sealed) {
			t.Errorf("%s: incorrect ciphertext", c.ID)
		}
	}
}

func TestHKDFVectors(t *testing.T) {
	for _, c := range loadPrimitiveVectors(t).HKDF {
		key, err := hkdf.Key(sha512.New384, c.IKM, c.Salt, string(c.Info), c.Size)
		if err != nil || !bytes.Equal(key, c.OKM) {
			t.Errorf("%s: incorrect key: %v", c.ID, err)
		}
	}
}
