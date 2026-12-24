package storage

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"

	pqseal "github.com/eaceto/pq-seal/go"
)

// The bytes of Export are a file of identities. A File reads them, and
// ImportMemory reads the content of a File.
func TestMemoryExportAndImport(t *testing.T) {
	const passphrase = "correct horse battery staple"
	memory := NewMemory()
	keys := map[string][]byte{}
	for _, id := range []string{"server", "device-1"} {
		identity, err := pqseal.NewIdentity()
		if err != nil {
			t.Fatal(err)
		}
		if err := memory.Save(id, identity); err != nil {
			t.Fatal(err)
		}
		keys[id] = identity.PrivateKey()
	}
	same := func(store Storage) {
		t.Helper()
		ids, err := store.IDs()
		if err != nil || len(ids) != len(keys) {
			t.Fatalf("identifiers = %v, %v", ids, err)
		}
		for id, key := range keys {
			identity, err := store.Load(id)
			if err != nil || !bytes.Equal(identity.PrivateKey(), key) {
				t.Errorf("identity %q is different: %v", id, err)
			}
		}
	}

	exported, err := memory.Export(passphrase)
	if err != nil {
		t.Fatal(err)
	}
	imported, err := ImportMemory(exported, passphrase)
	if err != nil {
		t.Fatal(err)
	}
	same(imported)

	// A File reads the exported bytes.
	path := filepath.Join(t.TempDir(), "identities.pqseal")
	if err := os.WriteFile(path, exported, 0o600); err != nil {
		t.Fatal(err)
	}
	file, err := OpenFile(path, passphrase)
	if err != nil {
		t.Fatal(err)
	}
	same(file)
	// ImportMemory reads the bytes that a File wrote.
	if err := file.Delete("device-1"); err != nil {
		t.Fatal(err)
	}
	delete(keys, "device-1")
	written, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	fromFile, err := ImportMemory(written, passphrase)
	if err != nil {
		t.Fatal(err)
	}
	same(fromFile)

	// Each export has a new salt and a new nonce.
	second, err := memory.Export(passphrase)
	if err != nil || bytes.Equal(second, exported) {
		t.Errorf("two exports have the same bytes: %v", err)
	}
	// An empty storage.
	empty, err := NewMemory().Export(passphrase)
	if err != nil || len(empty) != minFileSize {
		t.Errorf("export of an empty storage: %d bytes, %v", len(empty), err)
	}

	if _, err := memory.Export(""); !errors.Is(err, pqseal.ErrInvalidPassphrase) {
		t.Errorf("Export with no passphrase: error = %v", err)
	}
	if _, err := ImportMemory(exported, "a different passphrase"); !errors.Is(err, pqseal.ErrInvalidPassphrase) {
		t.Errorf("ImportMemory with a different passphrase: error = %v", err)
	}
	if _, err := ImportMemory(exported[:10], passphrase); !errors.Is(err, ErrInvalidFile) {
		t.Errorf("ImportMemory of short bytes: error = %v", err)
	}
	changed := bytes.Clone(exported)
	changed[len(changed)-1] ^= 1
	if _, err := ImportMemory(changed, passphrase); !errors.Is(err, pqseal.ErrInvalidPassphrase) {
		t.Errorf("ImportMemory of changed bytes: error = %v", err)
	}
}
