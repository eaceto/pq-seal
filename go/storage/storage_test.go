package storage

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"

	pqseal "github.com/eaceto/pq-seal/go"
)

var update = flag.Bool("update", false, "make the file of the test vectors again")

const (
	vectorsPath = "../../spec/vectors/storage.json"
	keysPath    = "../../spec/vectors/v1.json"
	passphrase  = "correct horse battery staple"
)

// The two types of this package are a Storage.
var (
	_ Storage = (*Memory)(nil)
	_ Storage = (*File)(nil)
)

func newIdentity(t testing.TB) *pqseal.Identity {
	t.Helper()
	identity, err := pqseal.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	return identity
}

func same(a, b *pqseal.Identity) bool {
	return a != nil && b != nil && bytes.Equal(a.PrivateKey(), b.PrivateKey())
}

func TestValidID(t *testing.T) {
	for _, id := range []string{"a", "server", "Server-1.backup_2", strings.Repeat("a", 64)} {
		if !ValidID(id) {
			t.Errorf("ValidID(%q) = false", id)
		}
	}
	for _, id := range []string{"", strings.Repeat("a", 65), "a b", "a/b", "ñ", "a\x00", "a:b", "a\n"} {
		if ValidID(id) {
			t.Errorf("ValidID(%q) = true", id)
		}
	}
}

// examineStorage does the tests that each Storage must pass.
func examineStorage(t *testing.T, store Storage) {
	t.Helper()
	alice, bob := newIdentity(t), newIdentity(t)

	if ids, err := store.IDs(); err != nil || len(ids) != 0 {
		t.Fatalf("IDs of an empty storage = %v, %v", ids, err)
	}
	if _, err := store.Load("alice"); !errors.Is(err, ErrIdentityNotFound) {
		t.Errorf("Load of an absent identity: error = %v", err)
	}
	if err := store.Delete("alice"); err != nil {
		t.Errorf("Delete of an absent identity: error = %v", err)
	}
	if err := store.Save("bob", bob); err != nil {
		t.Fatal(err)
	}
	if err := store.Save("alice", alice); err != nil {
		t.Fatal(err)
	}
	if got, err := store.Load("alice"); err != nil || !same(got, alice) {
		t.Errorf("Load gives a different identity, error = %v", err)
	}
	if got, err := store.Load("bob"); err != nil || !same(got, bob) {
		t.Errorf("Load gives a different identity, error = %v", err)
	}
	if ids, err := store.IDs(); err != nil || !slices.Equal(ids, []string{"alice", "bob"}) {
		t.Errorf("IDs = %v, %v", ids, err)
	}

	// Save does not replace an identity.
	if err := store.Save("alice", bob); !errors.Is(err, ErrIdentityExists) {
		t.Errorf("Save with an identifier in use: error = %v", err)
	}
	if got, _ := store.Load("alice"); !same(got, alice) {
		t.Error("Save replaced an identity")
	}

	if err := store.Save("alice", nil); !errors.Is(err, ErrInvalidIdentity) {
		t.Errorf("Save of nil: error = %v", err)
	}
	if err := store.Save("carol", nil); !errors.Is(err, ErrInvalidIdentity) {
		t.Errorf("Save of nil: error = %v", err)
	}
	for _, id := range []string{"", "a b", strings.Repeat("a", 65)} {
		if err := store.Save(id, alice); !errors.Is(err, ErrInvalidID) {
			t.Errorf("Save(%q): error = %v", id, err)
		}
		if _, err := store.Load(id); !errors.Is(err, ErrInvalidID) {
			t.Errorf("Load(%q): error = %v", id, err)
		}
		if err := store.Delete(id); !errors.Is(err, ErrInvalidID) {
			t.Errorf("Delete(%q): error = %v", id, err)
		}
	}

	if err := store.Delete("alice"); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Load("alice"); !errors.Is(err, ErrIdentityNotFound) {
		t.Errorf("Load after Delete: error = %v", err)
	}
	if ids, _ := store.IDs(); !slices.Equal(ids, []string{"bob"}) {
		t.Errorf("IDs after Delete = %v", ids)
	}
	// After the deletion, the identifier is free.
	if err := store.Save("alice", bob); err != nil {
		t.Errorf("Save after Delete: error = %v", err)
	}
}

func TestMemory(t *testing.T) {
	examineStorage(t, NewMemory())
}

func TestMemoryConcurrentUse(t *testing.T) {
	store := NewMemory()
	identity := newIdentity(t)
	var group sync.WaitGroup
	for n := range 8 {
		group.Add(1)
		go func() {
			defer group.Done()
			id := fmt.Sprintf("id-%d", n)
			for range 50 {
				store.Save(id, identity)
				store.Load(id)
				store.IDs()
				store.Delete(id)
			}
		}()
	}
	group.Wait()
}

func TestFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "identities.pqseal")
	store, err := CreateFile(path, passphrase)
	if err != nil {
		t.Fatal(err)
	}
	examineStorage(t, store)
}

func TestFileKeepsTheIdentities(t *testing.T) {
	folder := t.TempDir()
	path := filepath.Join(folder, "identities.pqseal")
	store, err := CreateFile(path, passphrase)
	if err != nil {
		t.Fatal(err)
	}
	// A new file is correct and empty.
	if again, err := OpenFile(path, passphrase); err != nil {
		t.Fatalf("OpenFile of a new file: %v", err)
	} else if ids, _ := again.IDs(); len(ids) != 0 {
		t.Errorf("a new file has the identities %v", ids)
	}
	alice, bob := newIdentity(t), newIdentity(t)
	if err := store.Save("alice", alice); err != nil {
		t.Fatal(err)
	}
	if err := store.Save("bob", bob); err != nil {
		t.Fatal(err)
	}
	if err := store.Delete("bob"); err != nil {
		t.Fatal(err)
	}

	again, err := OpenFile(path, passphrase)
	if err != nil {
		t.Fatal(err)
	}
	if ids, _ := again.IDs(); !slices.Equal(ids, []string{"alice"}) {
		t.Errorf("IDs = %v", ids)
	}
	if got, err := again.Load("alice"); err != nil || !same(got, alice) {
		t.Errorf("the file gives a different identity, error = %v", err)
	}

	// The identity from the file works.
	loaded, _ := again.Load("alice")
	sealed, err := bob.Seal([]byte("data"), alice.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	if data, err := loaded.Open(sealed, bob.PublicKey()); err != nil || string(data) != "data" {
		t.Errorf("Open with the identity from the file: %q, %v", data, err)
	}

	// The file contains no private key and no identifier in clear form.
	content, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(content, alice.PrivateKey()[2:34]) || bytes.Contains(content, []byte("alice")) {
		t.Error("the file contains data in clear form")
	}
	if want := minFileSize + 1 + len("alice") + pqseal.PrivateKeySize; len(content) != want {
		t.Errorf("the file has %d bytes, want %d", len(content), want)
	}

	// No temporary file stays in the folder.
	entries, err := os.ReadDir(folder)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Name() != "identities.pqseal" {
		t.Errorf("the folder has %d files", len(entries))
	}
	if runtime.GOOS != "windows" {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0o600 {
			t.Errorf("the mode of the file is %o, want 600", info.Mode().Perm())
		}
	}
}

func TestFileCreateAndOpenErrors(t *testing.T) {
	folder := t.TempDir()
	path := filepath.Join(folder, "identities.pqseal")

	if _, err := OpenFile(path, passphrase); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("OpenFile of an absent file: error = %v", err)
	}
	if _, err := os.Stat(path); !errors.Is(err, fs.ErrNotExist) {
		t.Error("OpenFile made a file")
	}
	if _, err := CreateFile(path, ""); !errors.Is(err, pqseal.ErrInvalidPassphrase) {
		t.Errorf("CreateFile with an empty passphrase: error = %v", err)
	}
	if _, err := os.Stat(path); !errors.Is(err, fs.ErrNotExist) {
		t.Error("CreateFile with an empty passphrase made a file")
	}
	if _, err := CreateFile(filepath.Join(folder, "absent", "file"), passphrase); err == nil {
		t.Error("CreateFile in an absent folder gives no error")
	}

	store, err := CreateFile(path, passphrase)
	if err != nil {
		t.Fatal(err)
	}
	alice := newIdentity(t)
	if err := store.Save("alice", alice); err != nil {
		t.Fatal(err)
	}
	// CreateFile does not replace a file.
	before, _ := os.ReadFile(path)
	if _, err := CreateFile(path, passphrase); !errors.Is(err, fs.ErrExist) {
		t.Errorf("CreateFile of a file that exists: error = %v", err)
	}
	if after, _ := os.ReadFile(path); !bytes.Equal(before, after) {
		t.Error("CreateFile changed a file that exists")
	}

	if _, err := OpenFile(path, "a different passphrase"); !errors.Is(err, pqseal.ErrInvalidPassphrase) {
		t.Errorf("OpenFile with an incorrect passphrase: error = %v", err)
	}
	if _, err := OpenFile(path, ""); !errors.Is(err, pqseal.ErrInvalidPassphrase) {
		t.Errorf("OpenFile with an empty passphrase: error = %v", err)
	}

	other := filepath.Join(folder, "other")
	os.WriteFile(other, []byte("this is not a file of identities, but it has sufficient bytes"), 0o600)
	if _, err := OpenFile(other, passphrase); !errors.Is(err, ErrInvalidFile) {
		t.Errorf("OpenFile of a different file: error = %v", err)
	}
	os.WriteFile(other, make([]byte, maxFileSize+1), 0o600)
	if _, err := OpenFile(other, passphrase); !errors.Is(err, ErrInvalidFile) {
		t.Errorf("OpenFile of a file that is too large: error = %v", err)
	}
	os.WriteFile(other, nil, 0o600)
	if _, err := OpenFile(other, passphrase); !errors.Is(err, ErrInvalidFile) {
		t.Errorf("OpenFile of an empty file: error = %v", err)
	}
}

func TestFileEachWriteHasANewSaltAndNonce(t *testing.T) {
	path := filepath.Join(t.TempDir(), "identities.pqseal")
	store, err := CreateFile(path, passphrase)
	if err != nil {
		t.Fatal(err)
	}
	first, _ := os.ReadFile(path)
	if err := store.Save("alice", newIdentity(t)); err != nil {
		t.Fatal(err)
	}
	if err := store.Delete("alice"); err != nil {
		t.Fatal(err)
	}
	second, _ := os.ReadFile(path)
	if len(first) != len(second) {
		t.Fatalf("sizes %d and %d", len(first), len(second))
	}
	salt := func(data []byte) []byte { return data[7:parametersSize] }
	nonce := func(data []byte) []byte { return data[parametersSize : parametersSize+nonceSize] }
	if bytes.Equal(salt(first), salt(second)) || bytes.Equal(nonce(first), nonce(second)) {
		t.Error("two writes have the same salt or the same nonce")
	}
}

// If the write fails, the storage and the file do not change.
func TestFileFailedWriteChangesNothing(t *testing.T) {
	if runtime.GOOS == "windows" || os.Getuid() == 0 {
		t.Skip("the test needs a folder that the program cannot write")
	}
	folder := t.TempDir()
	path := filepath.Join(folder, "identities.pqseal")
	store, err := CreateFile(path, passphrase)
	if err != nil {
		t.Fatal(err)
	}
	alice := newIdentity(t)
	if err := store.Save("alice", alice); err != nil {
		t.Fatal(err)
	}
	before, _ := os.ReadFile(path)
	if err := os.Chmod(folder, 0o500); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(folder, 0o700)

	if err := store.Save("bob", newIdentity(t)); err == nil {
		t.Error("Save gives no error")
	}
	if err := store.Delete("alice"); err == nil {
		t.Error("Delete gives no error")
	}
	if ids, _ := store.IDs(); !slices.Equal(ids, []string{"alice"}) {
		t.Errorf("IDs after the failures = %v", ids)
	}
	if after, _ := os.ReadFile(path); !bytes.Equal(before, after) {
		t.Error("the file changed")
	}
}

func TestFileConcurrentUse(t *testing.T) {
	path := filepath.Join(t.TempDir(), "identities.pqseal")
	store, err := CreateFile(path, passphrase)
	if err != nil {
		t.Fatal(err)
	}
	identity := newIdentity(t)
	var group sync.WaitGroup
	for n := range 4 {
		group.Add(1)
		go func() {
			defer group.Done()
			id := fmt.Sprintf("id-%d", n)
			if err := store.Save(id, identity); err != nil {
				t.Error(err)
			}
			store.Load(id)
			store.IDs()
		}()
	}
	group.Wait()
	again, err := OpenFile(path, passphrase)
	if err != nil {
		t.Fatal(err)
	}
	if ids, _ := again.IDs(); len(ids) != 4 {
		t.Errorf("the file has %d identities, want 4", len(ids))
	}
}

func TestFileMaximumNumberOfIdentities(t *testing.T) {
	identity := newIdentity(t)
	identities := map[string]*pqseal.Identity{}
	for n := range MaxIdentities {
		identities[fmt.Sprintf("%064d", n)] = identity
	}
	path := filepath.Join(t.TempDir(), "identities.pqseal")
	store, err := CreateFile(path, passphrase)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.write(identities); err != nil {
		t.Fatal(err)
	}
	if info, _ := os.Stat(path); info.Size() != maxFileSize {
		t.Errorf("the file has %d bytes, want %d", info.Size(), maxFileSize)
	}
	if err := store.Save("one-more", identity); !errors.Is(err, ErrTooManyIdentities) {
		t.Errorf("Save in a full file: error = %v", err)
	}
	again, err := OpenFile(path, passphrase)
	if err != nil {
		t.Fatalf("OpenFile of a full file: %v", err)
	}
	if ids, _ := again.IDs(); len(ids) != MaxIdentities {
		t.Errorf("the file has %d identities", len(ids))
	}
}

// The content after the decryption has only one correct sequence of bytes.
func TestDecodeContent(t *testing.T) {
	alice, bob := newIdentity(t), newIdentity(t)
	content := encodeContent(map[string]*pqseal.Identity{"alice": alice, "bob": bob})
	if got, err := decodeContent(content); err != nil || len(got) != 2 || !same(got["alice"], alice) || !same(got["bob"], bob) {
		t.Fatalf("decodeContent: %d identities, error = %v", len(got), err)
	}
	for _, vector := range invalidContents(alice, bob) {
		if got, err := decodeContent(vector.content); !errors.Is(err, ErrInvalidFile) || got != nil {
			t.Errorf("%s: error = %v", vector.name, err)
		}
	}
}

type invalidContent struct {
	name    string
	content []byte
}

// entry makes the bytes of one identity in the content.
func entry(id string, private []byte) []byte {
	return append(append([]byte{byte(len(id))}, id...), private...)
}

func contentOf(count int, entries ...[]byte) []byte {
	content := binary.BigEndian.AppendUint16(nil, uint16(count))
	for _, e := range entries {
		content = append(content, e...)
	}
	return content
}

// invalidContents makes contents that are not correct.
func invalidContents(alice, bob *pqseal.Identity) []invalidContent {
	a, b := alice.PrivateKey(), bob.PrivateKey()
	damaged := bytes.Clone(a)
	damaged[1] = 0x01
	return []invalidContent{
		{"empty content", nil},
		{"one byte", []byte{0}},
		{"count 1 without an identity", contentOf(1)},
		{"count 2 with one identity", contentOf(2, entry("alice", a))},
		{"count 1 with two identities", contentOf(1, entry("alice", a), entry("bob", b))},
		{"count 0 with one byte after it", append(contentOf(0), 0)},
		{"one byte after the last identity", append(contentOf(1, entry("alice", a)), 0)},
		{"identifiers not in sequence", contentOf(2, entry("bob", b), entry("alice", a))},
		{"one identifier two times", contentOf(2, entry("alice", a), entry("alice", b))},
		{"empty identifier", contentOf(1, entry("", a))},
		{"identifier with 65 characters", contentOf(1, entry(strings.Repeat("a", 65), a))},
		{"identifier with a space", contentOf(1, entry("a b", a))},
		{"identifier with a character that is not ASCII", contentOf(1, entry("ñ", a))},
		{"private key that is too short", contentOf(1, entry("alice", a[:len(a)-1]))},
		{"private key with an incorrect kind", contentOf(1, entry("alice", damaged))},
		{"count 1025", contentOf(MaxIdentities + 1)},
	}
}

func TestDecodeRejectsIncorrectFiles(t *testing.T) {
	if raceDetector {
		t.Skip("too slow with the race detector, and the test has one goroutine")
	}
	alice := newIdentity(t)
	content := encodeContent(map[string]*pqseal.Identity{"alice": alice})
	salt, nonce := make([]byte, saltSize), make([]byte, nonceSize)
	file, err := encrypt(content, passphrase, iterations, salt, nonce)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := decode(file, passphrase); err != nil || !same(got["alice"], alice) {
		t.Fatalf("decode: error = %v", err)
	}
	for _, vector := range invalidFiles(t, file, content) {
		_, err := decode(vector.File, vector.Passphrase)
		if !errors.Is(err, errorOf(t, vector.Error)) {
			t.Errorf("%s: error = %v, want %s", vector.Name, err, vector.Error)
		}
	}
}

// The file of the test vectors. Only the Go package has this format.
type vectorFile struct {
	Comment string          `json:"comment"`
	Valid   []vectorValid   `json:"valid"`
	Invalid []vectorInvalid `json:"invalid"`
}

type vectorIdentity struct {
	ID         string `json:"id"`
	PrivateKey []byte `json:"private_key"`
}

type vectorValid struct {
	Name       string           `json:"name"`
	Passphrase string           `json:"passphrase"`
	Identities []vectorIdentity `json:"identities"`
	File       []byte           `json:"file"`
}

type vectorInvalid struct {
	Name       string `json:"name"`
	Passphrase string `json:"passphrase"`
	// Error is "file" for ErrInvalidFile and "passphrase" for
	// ErrInvalidPassphrase.
	Error string `json:"error"`
	File  []byte `json:"file"`
}

func errorOf(t *testing.T, name string) error {
	t.Helper()
	switch name {
	case "file":
		return ErrInvalidFile
	case "passphrase":
		return pqseal.ErrInvalidPassphrase
	}
	t.Fatalf("unknown error %q", name)
	return nil
}

// invalidFiles makes files that are not correct, from a correct file and
// its content.
func invalidFiles(t *testing.T, file, content []byte) []vectorInvalid {
	t.Helper()
	change := func(offset int, value byte) []byte {
		result := bytes.Clone(file)
		result[offset] = value
		return result
	}
	salt, nonce := file[7:parametersSize], file[parametersSize:parametersSize+nonceSize]
	withIterations := func(n uint32) []byte {
		result, err := encrypt(content, passphrase, n, salt, nonce)
		if err != nil {
			t.Fatal(err)
		}
		return result
	}
	withContent := func(content []byte) []byte {
		result, err := encrypt(content, passphrase, iterations, salt, nonce)
		if err != nil {
			t.Fatal(err)
		}
		return result
	}
	// header changes the number of iterations in the header only.
	header := func(n uint32) []byte {
		result := bytes.Clone(file)
		binary.BigEndian.PutUint32(result[3:7], n)
		return result
	}
	last := len(file) - 1
	vectors := []vectorInvalid{
		{"no bytes", passphrase, "file", []byte{}},
		{"only the header", passphrase, "file", file[:2]},
		{"one byte less than the minimum size", passphrase, "file", file[:minFileSize-1]},
		{"version 2", passphrase, "file", change(0, 0x02)},
		{"kind of a wrapped private key", passphrase, "file", change(1, 0x06)},
		{"unknown key derivation function", passphrase, "file", change(2, 0x02)},
		{"599 999 iterations", passphrase, "file", withIterations(iterations - 1)},
		{"0 iterations", passphrase, "file", header(0)},
		{"10 000 001 iterations", passphrase, "file", header(maxIterations + 1)},
		{"empty passphrase", "", "passphrase", file},
		{"different passphrase", "a different passphrase", "passphrase", file},
		{"salt changed", passphrase, "passphrase", change(7, file[7]^1)},
		{"nonce changed", passphrase, "passphrase", change(parametersSize, file[parametersSize]^1)},
		{"content changed", passphrase, "passphrase", change(parametersSize+nonceSize, file[parametersSize+nonceSize]^1)},
		{"tag changed", passphrase, "passphrase", change(last, file[last]^1)},
		{"last byte removed", passphrase, "passphrase", file[:last]},
		{"one byte added", passphrase, "passphrase", append(bytes.Clone(file), 0)},
		{"more iterations in the header than in the key derivation", passphrase, "passphrase", header(iterations + 1)},
	}
	private := content[countSize+1+int(content[countSize]) : countSize+1+int(content[countSize])+pqseal.PrivateKeySize]
	identity, err := pqseal.LoadIdentity(private)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range invalidContents(identity, identity) {
		// A file cannot have less than the size of the count.
		if len(c.content) < countSize {
			continue
		}
		vectors = append(vectors, vectorInvalid{"correct encryption, content: " + c.name, passphrase, "file", withContent(c.content)})
	}
	return vectors
}

func TestVectors(t *testing.T) {
	if raceDetector {
		t.Skip("too slow with the race detector, and the test has one goroutine")
	}
	if *update {
		writeVectors(t)
	}
	data, err := os.ReadFile(vectorsPath)
	if err != nil {
		t.Fatalf("cannot read the vectors (run with -update to make them): %v", err)
	}
	var file vectorFile
	if err := json.Unmarshal(data, &file); err != nil {
		t.Fatal(err)
	}
	if len(file.Valid) == 0 || len(file.Invalid) == 0 {
		t.Fatal("the file has no vectors")
	}
	for _, vector := range file.Valid {
		identities, err := decode(vector.File, vector.Passphrase)
		if err != nil {
			t.Errorf("%s: error = %v", vector.Name, err)
			continue
		}
		if len(identities) != len(vector.Identities) {
			t.Errorf("%s: %d identities, want %d", vector.Name, len(identities), len(vector.Identities))
		}
		for _, want := range vector.Identities {
			if got := identities[want.ID]; got == nil || !bytes.Equal(got.PrivateKey(), want.PrivateKey) {
				t.Errorf("%s: the identity %q is absent or different", vector.Name, want.ID)
			}
		}
		// The same parameters give the same bytes.
		salt := vector.File[7:parametersSize]
		nonce := vector.File[parametersSize : parametersSize+nonceSize]
		again, err := encrypt(encodeContent(identities), vector.Passphrase, iterations, salt, nonce)
		if err != nil || !bytes.Equal(again, vector.File) {
			t.Errorf("%s: the package makes different bytes, error = %v", vector.Name, err)
		}
		// The vector also works as a file.
		path := filepath.Join(t.TempDir(), "vector")
		if err := os.WriteFile(path, vector.File, 0o600); err != nil {
			t.Fatal(err)
		}
		store, err := OpenFile(path, vector.Passphrase)
		if err != nil {
			t.Errorf("%s: OpenFile: %v", vector.Name, err)
			continue
		}
		if ids, _ := store.IDs(); len(ids) != len(vector.Identities) {
			t.Errorf("%s: OpenFile gives %d identities", vector.Name, len(ids))
		}
	}
	for _, vector := range file.Invalid {
		if got, err := decode(vector.File, vector.Passphrase); !errors.Is(err, errorOf(t, vector.Error)) || got != nil {
			t.Errorf("%s: error = %v, want %s", vector.Name, err, vector.Error)
		}
	}
}

func writeVectors(t *testing.T) {
	data, err := os.ReadFile(keysPath)
	if err != nil {
		t.Fatal(err)
	}
	var keys struct {
		Identities map[string]struct {
			PrivateKey []byte `json:"private_key"`
		} `json:"identities"`
	}
	if err := json.Unmarshal(data, &keys); err != nil {
		t.Fatal(err)
	}
	load := func(name string) *pqseal.Identity {
		identity, err := pqseal.LoadIdentity(keys.Identities[name].PrivateKey)
		if err != nil {
			t.Fatal(err)
		}
		return identity
	}
	file := vectorFile{Comment: "Test vectors for the file of identities of the Go package. " +
		"See spec/format.md, section 6.6. The private keys are the private keys of the identities of v1.json. " +
		"They are for tests only. The field error is \"file\" for an incorrect format " +
		"and \"passphrase\" for an incorrect passphrase or damaged data."}
	// The salt and the nonce of a vector are not random: they come from
	// the number of the vector.
	fixed := func(size int, start byte) []byte {
		result := make([]byte, size)
		for n := range result {
			result[n] = start + byte(n)
		}
		return result
	}
	valid := []struct {
		name       string
		passphrase string
		ids        map[string]string
	}{
		{"no identities", passphrase, nil},
		{"one identity", passphrase, map[string]string{"server": "alice"}},
		{"three identities", passphrase, map[string]string{"alice": "alice", "bob": "bob", "carol": "carol"}},
		{"identifiers with all types of characters, passphrase that is not ASCII", "contraseña", map[string]string{
			"A": "bob", "Server-1.backup_2": "alice", strings.Repeat("z", MaxIDSize): "carol"}},
	}
	var first, firstContent []byte
	for n, v := range valid {
		identities := map[string]*pqseal.Identity{}
		vector := vectorValid{Name: v.name, Passphrase: v.passphrase, Identities: []vectorIdentity{}}
		for id, name := range v.ids {
			identities[id] = load(name)
		}
		for _, id := range sortedIDs(identities) {
			vector.Identities = append(vector.Identities, vectorIdentity{id, identities[id].PrivateKey()})
		}
		content := encodeContent(identities)
		vector.File, err = encrypt(content, v.passphrase, iterations, fixed(saltSize, byte(16*n)), fixed(nonceSize, byte(16*n+128)))
		if err != nil {
			t.Fatal(err)
		}
		if v.name == "one identity" {
			first, firstContent = vector.File, content
		}
		file.Valid = append(file.Valid, vector)
	}
	file.Invalid = invalidFiles(t, first, firstContent)
	data, err = json.MarshalIndent(file, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(vectorsPath, append(data, '\n'), 0o644); err != nil {
		t.Fatal(err)
	}
}

// FuzzDecodeContent gives data to the function that reads the content of
// a file after the decryption.
func FuzzDecodeContent(f *testing.F) {
	alice, bob := newIdentity(f), newIdentity(f)
	f.Add(encodeContent(nil))
	f.Add(encodeContent(map[string]*pqseal.Identity{"alice": alice}))
	f.Add(encodeContent(map[string]*pqseal.Identity{"alice": alice, "bob": bob}))
	for _, c := range invalidContents(alice, bob) {
		f.Add(c.content)
	}
	f.Fuzz(func(t *testing.T, content []byte) {
		identities, err := decodeContent(content)
		if err != nil {
			if !errors.Is(err, ErrInvalidFile) || identities != nil {
				t.Fatalf("error = %v", err)
			}
			return
		}
		// Correct content has only one sequence of bytes.
		if again := encodeContent(identities); !bytes.Equal(again, content) {
			t.Fatal("a correct content has a second sequence of bytes")
		}
	})
}

// FuzzDecode gives data to the function that reads a file. Each input
// with a correct header needs one key derivation, thus this test is slow.
func FuzzDecode(f *testing.F) {
	alice := newIdentity(f)
	file, err := encrypt(encodeContent(map[string]*pqseal.Identity{"alice": alice}), passphrase, iterations,
		make([]byte, saltSize), make([]byte, nonceSize))
	if err != nil {
		f.Fatal(err)
	}
	f.Add(file, passphrase)
	f.Add(file[:minFileSize], passphrase)
	f.Add(file, "")
	f.Add([]byte{formatVersion, kindFile, kdfPBKDF2SHA512}, passphrase)
	f.Fuzz(func(t *testing.T, data []byte, passphrase string) {
		identities, err := decode(data, passphrase)
		if err != nil {
			if identities != nil || (!errors.Is(err, ErrInvalidFile) && !errors.Is(err, pqseal.ErrInvalidPassphrase)) {
				t.Fatalf("error = %v", err)
			}
			return
		}
		if len(identities) > MaxIdentities {
			t.Fatal("too many identities")
		}
	})
}
