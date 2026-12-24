package storage

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha512"
	"encoding/binary"
	"io"
	"maps"
	"os"
	"path/filepath"
	"sync"

	pqseal "github.com/eaceto/pq-seal/go"
)

const (
	// MaxIdentities is the maximum number of identities in one file.
	MaxIdentities = 1024

	formatVersion = 0x01
	kindFile      = 0x09
	// kdfPBKDF2SHA512 is the identifier of PBKDF2 with HMAC-SHA-512.
	kdfPBKDF2SHA512 = 0x01

	saltSize  = 16
	nonceSize = 12
	tagSize   = 16
	keySize   = 32
	// parametersSize is the size of the header, the identifier of the key
	// derivation function, the number of iterations and the salt.
	parametersSize = 2 + 1 + 4 + saltSize

	// iterations is the number of iterations for a new file. The package
	// accepts this number or more, to a maximum of maxIterations.
	iterations    = 600_000
	maxIterations = 10_000_000

	countSize   = 2
	minFileSize = parametersSize + nonceSize + countSize + tagSize
	maxFileSize = minFileSize + MaxIdentities*(1+MaxIDSize+pqseal.PrivateKeySize)
)

// A File is a [Storage] that keeps all the identities in one file. The
// file is encrypted with a key from a passphrase.
//
// The package makes the key with PBKDF2 (HMAC-SHA-512, 600 000
// iterations) and encrypts the full content with AES-256-GCM. Thus a
// person without the passphrase cannot read the private keys or the
// identifiers, and cannot change, add or remove one identity. The size of
// the file shows approximately how many identities it has.
//
// Obey these rules:
//
//   - The protection is only as good as the passphrase. Use a random
//     secret of 128 bits or more, and keep it in a different place than
//     the file.
//   - Only one program can use a file at a time. If two programs write
//     the same file, one of the changes is lost.
//   - Keep a copy of the file. If the file or the passphrase is lost,
//     the private keys are lost.
//
// The file does not protect the keys from a person who controls the
// running program. A person who can write the file can put an old copy of
// the file back.
//
// Each change writes the full file again, with a new key. A change needs
// approximately 0.3 seconds. The package writes a temporary file and then
// gives it the name of the file. Thus a failure during a change keeps the
// old file.
//
// A File is safe for concurrent use.
type File struct {
	mu         sync.Mutex
	path       string
	passphrase string
	identities map[string]*pqseal.Identity
}

// CreateFile makes a new file without identities, and returns its storage.
//
// CreateFile does not replace a file: it returns an error for which
// errors.Is(err, fs.ErrExist) is true if the file exists. It returns
// [pqseal.ErrInvalidPassphrase] if the passphrase is empty. Only the owner
// of the file can read it.
func CreateFile(path, passphrase string) (*File, error) {
	if passphrase == "" {
		return nil, pqseal.ErrInvalidPassphrase
	}
	f := &File{path: path, passphrase: passphrase, identities: map[string]*pqseal.Identity{}}
	data, err := f.encode(f.identities)
	if err != nil {
		return nil, err
	}
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return nil, err
	}
	if err := writeAndClose(file, data); err != nil {
		os.Remove(path)
		return nil, err
	}
	syncFolder(path)
	return f, nil
}

// OpenFile reads a file that [CreateFile] made, and returns its storage.
//
// OpenFile does not make a file: it returns an error for which
// errors.Is(err, fs.ErrNotExist) is true if the file does not exist. Thus
// an incorrect path does not give an empty storage. OpenFile returns
// [pqseal.ErrInvalidPassphrase] if the passphrase is not correct or if the
// file is damaged. It returns [ErrInvalidFile] if the file is not a file
// of identities.
func OpenFile(path, passphrase string) (*File, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	data, err := io.ReadAll(io.LimitReader(file, maxFileSize+1))
	file.Close()
	if err != nil {
		return nil, err
	}
	identities, err := decode(data, passphrase)
	if err != nil {
		return nil, err
	}
	return &File{path: path, passphrase: passphrase, identities: identities}, nil
}

// Save keeps the identity with the identifier. See [Storage].
//
// Save returns [ErrTooManyIdentities] if the file has [MaxIdentities]
// identities. If Save returns an error, the file did not change.
func (f *File) Save(id string, identity *pqseal.Identity) error {
	if err := examine(id, identity); err != nil {
		return err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if _, ok := f.identities[id]; ok {
		return ErrIdentityExists
	}
	if len(f.identities) >= MaxIdentities {
		return ErrTooManyIdentities
	}
	changed := maps.Clone(f.identities)
	changed[id] = identity
	return f.write(changed)
}

// Load returns the identity with the identifier. See [Storage].
//
// Load does not read the file again: [OpenFile] reads it one time.
func (f *File) Load(id string) (*pqseal.Identity, error) {
	if !ValidID(id) {
		return nil, ErrInvalidID
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	identity, ok := f.identities[id]
	if !ok {
		return nil, ErrIdentityNotFound
	}
	return identity, nil
}

// Delete deletes the identity with the identifier. See [Storage].
//
// If Delete returns an error, the file did not change.
func (f *File) Delete(id string) error {
	if !ValidID(id) {
		return ErrInvalidID
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if _, ok := f.identities[id]; !ok {
		return nil
	}
	changed := maps.Clone(f.identities)
	delete(changed, id)
	return f.write(changed)
}

// IDs returns the identifiers of all the identities. See [Storage].
func (f *File) IDs() ([]string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return sortedIDs(f.identities), nil
}

// write puts the identities in the file. The storage gets the identities
// only if the file has them.
func (f *File) write(identities map[string]*pqseal.Identity) error {
	data, err := f.encode(identities)
	if err != nil {
		return err
	}
	folder, name := filepath.Split(f.path)
	if folder == "" {
		folder = "."
	}
	// The temporary file is in the same folder. Thus the change of the
	// name is one step for the file system. Only the owner can read a
	// file from CreateTemp.
	temporary, err := os.CreateTemp(folder, "."+name+".*")
	if err != nil {
		return err
	}
	if err := writeAndClose(temporary, data); err != nil {
		os.Remove(temporary.Name())
		return err
	}
	if err := os.Rename(temporary.Name(), f.path); err != nil {
		os.Remove(temporary.Name())
		return err
	}
	syncFolder(f.path)
	f.identities = identities
	return nil
}

// Export returns all the identities of the storage as the bytes of a file
// of identities, encrypted with a key from the passphrase. The format is
// the format of a [File]: [OpenFile] reads these bytes from a file, and
// [ImportMemory] reads them from memory.
//
// Use Export where the program has no file system, for example in a
// browser, and keep the bytes in the place that the application selects.
// The rules for the passphrase of a [File] apply.
//
// Export returns [pqseal.ErrInvalidPassphrase] if the passphrase is
// empty. It returns [ErrTooManyIdentities] if the storage has more than
// [MaxIdentities] identities. Export needs approximately 0.3 seconds.
func (m *Memory) Export(passphrase string) ([]byte, error) {
	if passphrase == "" {
		return nil, pqseal.ErrInvalidPassphrase
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	if len(m.identities) > MaxIdentities {
		return nil, ErrTooManyIdentities
	}
	return (&File{passphrase: passphrase}).encode(m.identities)
}

// ImportMemory makes a storage in memory from the bytes of a file of
// identities: the result of [Memory.Export], or the content of a file
// that [CreateFile] made.
//
// ImportMemory returns [pqseal.ErrInvalidPassphrase] if the passphrase is
// not correct or if the bytes are damaged. It returns [ErrInvalidFile] if
// the bytes are not a file of identities.
func ImportMemory(data []byte, passphrase string) (*Memory, error) {
	identities, err := decode(data, passphrase)
	if err != nil {
		return nil, err
	}
	return &Memory{identities: identities}, nil
}

// encode makes the bytes of the file, with a new salt and a new nonce.
func (f *File) encode(identities map[string]*pqseal.Identity) ([]byte, error) {
	random := make([]byte, saltSize+nonceSize)
	rand.Read(random)
	content := encodeContent(identities)
	defer clear(content)
	return encrypt(content, f.passphrase, iterations, random[:saltSize], random[saltSize:])
}

func writeAndClose(file *os.File, data []byte) error {
	_, err := file.Write(data)
	if err == nil {
		err = file.Sync()
	}
	if closeErr := file.Close(); err == nil {
		err = closeErr
	}
	return err
}

// syncFolder makes the new name of a file permanent. Some systems cannot
// do this for a folder. Then the function does nothing.
func syncFolder(path string) {
	folder, err := os.Open(filepath.Dir(path))
	if err != nil {
		return
	}
	folder.Sync()
	folder.Close()
}

// encodeContent makes the content of the file before the encryption: the
// number of identities, then each identity in the sequence of the
// identifiers.
func encodeContent(identities map[string]*pqseal.Identity) []byte {
	ids := sortedIDs(identities)
	content := make([]byte, countSize, countSize+len(ids)*(1+MaxIDSize+pqseal.PrivateKeySize))
	binary.BigEndian.PutUint16(content, uint16(len(ids)))
	for _, id := range ids {
		private := identities[id].PrivateKey()
		content = append(content, byte(len(id)))
		content = append(content, id...)
		content = append(content, private...)
		clear(private)
	}
	return content
}

// decodeContent reads the content of the file after the decryption. Each
// content has only one correct sequence of bytes.
func decodeContent(content []byte) (map[string]*pqseal.Identity, error) {
	if len(content) < countSize {
		return nil, ErrInvalidFile
	}
	count := int(binary.BigEndian.Uint16(content))
	if count > MaxIdentities {
		return nil, ErrInvalidFile
	}
	content = content[countSize:]
	identities := make(map[string]*pqseal.Identity, count)
	previous := ""
	for range count {
		if len(content) < 1 {
			return nil, ErrInvalidFile
		}
		size := int(content[0])
		if len(content) < 1+size+pqseal.PrivateKeySize {
			return nil, ErrInvalidFile
		}
		id := string(content[1 : 1+size])
		// The identifiers must be in sequence. Thus an identifier cannot
		// be in the file two times.
		if !ValidID(id) || id <= previous {
			return nil, ErrInvalidFile
		}
		identity, err := pqseal.LoadIdentity(content[1+size : 1+size+pqseal.PrivateKeySize])
		if err != nil {
			return nil, ErrInvalidFile
		}
		identities[id] = identity
		previous = id
		content = content[1+size+pqseal.PrivateKeySize:]
	}
	if len(content) != 0 {
		return nil, ErrInvalidFile
	}
	return identities, nil
}

// encrypt makes the bytes of the file from the content.
func encrypt(content []byte, passphrase string, count uint32, salt, nonce []byte) ([]byte, error) {
	data := make([]byte, parametersSize, parametersSize+nonceSize+len(content)+tagSize)
	data[0], data[1], data[2] = formatVersion, kindFile, kdfPBKDF2SHA512
	binary.BigEndian.PutUint32(data[3:7], count)
	copy(data[7:], salt)
	aead, err := fileCipher(passphrase, data)
	if err != nil {
		return nil, err
	}
	data = append(data, nonce...)
	return aead.Seal(data, nonce, content, data[:parametersSize]), nil
}

// decode reads the bytes of the file and returns the identities.
func decode(data []byte, passphrase string) (map[string]*pqseal.Identity, error) {
	if len(data) < minFileSize || len(data) > maxFileSize ||
		data[0] != formatVersion || data[1] != kindFile || data[2] != kdfPBKDF2SHA512 {
		return nil, ErrInvalidFile
	}
	// A small number makes the passphrase easy to find. A large number
	// uses too much time.
	if n := binary.BigEndian.Uint32(data[3:7]); n < iterations || n > maxIterations {
		return nil, ErrInvalidFile
	}
	if passphrase == "" {
		return nil, pqseal.ErrInvalidPassphrase
	}
	aead, err := fileCipher(passphrase, data[:parametersSize])
	if err != nil {
		return nil, err
	}
	nonce := data[parametersSize : parametersSize+nonceSize]
	content, err := aead.Open(nil, nonce, data[parametersSize+nonceSize:], data[:parametersSize])
	if err != nil {
		return nil, pqseal.ErrInvalidPassphrase
	}
	defer clear(content)
	return decodeContent(content)
}

// fileCipher makes the AES-256-GCM cipher for a file. The parameters
// contain the number of iterations and the salt. They are also the
// additional data of the encryption.
func fileCipher(passphrase string, parameters []byte) (cipher.AEAD, error) {
	n := int(binary.BigEndian.Uint32(parameters[3:7]))
	key, err := pbkdf2.Key(sha512.New, passphrase, parameters[7:parametersSize], n, keySize)
	if err != nil {
		return nil, err
	}
	defer clear(key)
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}
