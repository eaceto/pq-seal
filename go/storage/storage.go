// Package storage keeps identities of PQ-Seal for a server.
//
// The package pqseal keeps an identity in memory only. A [Storage] keeps
// identities by identifier, as the libraries for devices do. This package
// gives two types of storage:
//
//   - [Memory] keeps the identities in memory. They are gone when the
//     program stops. Use it for tests.
//   - [File] keeps all the identities in one file, encrypted with a key
//     from a passphrase.
//
// You can write a different type of storage, for example for a database
// or for the secret store of a deployment. Implement the four functions
// of [Storage]. Use [pqseal.Identity.PrivateKey] to get the bytes of an
// identity and [pqseal.LoadIdentity] to make the identity again. Use
// [ValidID] to examine an identifier.
//
// A storage tells where the bytes of the private keys rest. It is not
// secure hardware: during use, the private keys are in the memory of the
// program.
//
// Make an identity one time, and keep it:
//
//	identity, err := store.Load("server")
//	if errors.Is(err, storage.ErrIdentityNotFound) {
//		identity, err = pqseal.NewIdentity()
//		if err == nil {
//			err = store.Save("server", identity)
//		}
//	}
//
// The file spec/format.md, section 6.6, gives the format of the file.
package storage

import (
	"errors"
	"slices"
	"sync"

	pqseal "github.com/eaceto/pq-seal/go"
)

// Errors that the package returns.
var (
	// ErrInvalidID tells that the identifier is empty, too long, or
	// contains a character that is not permitted.
	ErrInvalidID = errors.New("storage: invalid identifier")
	// ErrIdentityExists tells that an identity has the identifier.
	ErrIdentityExists = errors.New("storage: identity exists")
	// ErrIdentityNotFound tells that no identity has the identifier.
	ErrIdentityNotFound = errors.New("storage: identity not found")
	// ErrInvalidIdentity tells that the identity for Save is nil.
	ErrInvalidIdentity = errors.New("storage: invalid identity")
	// ErrInvalidFile tells that the file is not a file of identities, or
	// that its content has an incorrect format.
	ErrInvalidFile = errors.New("storage: invalid file")
	// ErrTooManyIdentities tells that the file has [MaxIdentities]
	// identities and cannot get one more.
	ErrTooManyIdentities = errors.New("storage: too many identities")
)

// A Storage keeps identities by identifier.
//
// An identifier has 1 to 64 characters. The permitted characters are ASCII
// letters, digits, ".", "_" and "-". These are the rules of the libraries
// for devices.
//
// The types of this package are safe for concurrent use. A different type
// must tell if it is.
type Storage interface {
	// Save keeps the identity with the identifier.
	//
	// Save does not replace an identity. It returns ErrIdentityExists if
	// an identity has the identifier: a replacement by accident changes
	// the public key of the owner. To replace an identity, delete it
	// first. Save returns ErrInvalidID if the identifier is not permitted.
	Save(id string, identity *pqseal.Identity) error

	// Load returns the identity with the identifier.
	//
	// Load returns ErrIdentityNotFound if no identity has the identifier.
	// It returns ErrInvalidID if the identifier is not permitted.
	Load(id string) (*pqseal.Identity, error)

	// Delete deletes the identity with the identifier. You cannot get
	// the private keys back.
	//
	// Delete does nothing if no identity has the identifier. It returns
	// ErrInvalidID if the identifier is not permitted.
	Delete(id string) error

	// IDs returns the identifiers of all the identities, in alphabetical
	// sequence.
	IDs() ([]string, error)
}

// MaxIDSize is the maximum number of characters in an identifier.
const MaxIDSize = 64

// ValidID tells if the identifier is permitted.
func ValidID(id string) bool {
	if len(id) < 1 || len(id) > MaxIDSize {
		return false
	}
	for n := 0; n < len(id); n++ {
		c := id[n]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9', c == '.', c == '_', c == '-':
		default:
			return false
		}
	}
	return true
}

// A Memory is a [Storage] that keeps the identities in memory. The
// identities are gone when the program stops.
//
// A Memory is safe for concurrent use.
type Memory struct {
	mu         sync.RWMutex
	identities map[string]*pqseal.Identity
}

// NewMemory makes an empty storage in memory.
func NewMemory() *Memory {
	return &Memory{identities: map[string]*pqseal.Identity{}}
}

// Save keeps the identity with the identifier. See [Storage].
func (m *Memory) Save(id string, identity *pqseal.Identity) error {
	if err := examine(id, identity); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.identities[id]; ok {
		return ErrIdentityExists
	}
	m.identities[id] = identity
	return nil
}

// Load returns the identity with the identifier. See [Storage].
func (m *Memory) Load(id string) (*pqseal.Identity, error) {
	if !ValidID(id) {
		return nil, ErrInvalidID
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	identity, ok := m.identities[id]
	if !ok {
		return nil, ErrIdentityNotFound
	}
	return identity, nil
}

// Delete deletes the identity with the identifier. See [Storage].
func (m *Memory) Delete(id string) error {
	if !ValidID(id) {
		return ErrInvalidID
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.identities, id)
	return nil
}

// IDs returns the identifiers of all the identities. See [Storage].
func (m *Memory) IDs() ([]string, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return sortedIDs(m.identities), nil
}

func examine(id string, identity *pqseal.Identity) error {
	if !ValidID(id) {
		return ErrInvalidID
	}
	if identity == nil {
		return ErrInvalidIdentity
	}
	return nil
}

func sortedIDs(identities map[string]*pqseal.Identity) []string {
	ids := make([]string, 0, len(identities))
	for id := range identities {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	return ids
}
