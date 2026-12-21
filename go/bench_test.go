package pqseal

import "testing"

var benchmarkData = make([]byte, 128)

func benchmarkIdentities(b *testing.B) (*Identity, *Identity) {
	b.Helper()
	alice, err := NewIdentity()
	if err != nil {
		b.Fatal(err)
	}
	bob, err := NewIdentity()
	if err != nil {
		b.Fatal(err)
	}
	return alice, bob
}

func BenchmarkNewIdentity(b *testing.B) {
	for b.Loop() {
		if _, err := NewIdentity(); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkLoadIdentity(b *testing.B) {
	alice, _ := benchmarkIdentities(b)
	private := alice.PrivateKey()
	for b.Loop() {
		if _, err := LoadIdentity(private); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkSign(b *testing.B) {
	alice, _ := benchmarkIdentities(b)
	for b.Loop() {
		if _, err := alice.Sign(benchmarkData); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkVerify(b *testing.B) {
	alice, _ := benchmarkIdentities(b)
	signature, _ := alice.Sign(benchmarkData)
	public := alice.PublicKey()
	for b.Loop() {
		if !Verify(signature, benchmarkData, public) {
			b.Fatal("not valid")
		}
	}
}

func BenchmarkEncrypt(b *testing.B) {
	_, bob := benchmarkIdentities(b)
	public := bob.PublicKey()
	for b.Loop() {
		if _, err := Encrypt(benchmarkData, public); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkDecrypt(b *testing.B) {
	_, bob := benchmarkIdentities(b)
	ciphertext, _ := Encrypt(benchmarkData, bob.PublicKey())
	for b.Loop() {
		if _, err := bob.Decrypt(ciphertext); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkSeal(b *testing.B) {
	alice, bob := benchmarkIdentities(b)
	public := bob.PublicKey()
	for b.Loop() {
		if _, err := alice.Seal(benchmarkData, public); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkOpen(b *testing.B) {
	alice, bob := benchmarkIdentities(b)
	sealed, _ := alice.Seal(benchmarkData, bob.PublicKey())
	public := alice.PublicKey()
	for b.Loop() {
		if _, err := bob.Open(sealed, public); err != nil {
			b.Fatal(err)
		}
	}
}
