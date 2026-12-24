//go:build js && wasm

// The program pqseal.wasm gives the functions of the Go package pqseal to
// JavaScript. The file pqseal.js starts it and has the API for an
// application. An application does not call this program directly.
//
// The program keeps each identity in its memory and gives JavaScript a
// number for it. Each function returns an object with the field "value",
// or with the field "error" that has the name of an error.
package main

import (
	"errors"
	"syscall/js"

	pqseal "github.com/eaceto/pq-seal/go"
	"github.com/eaceto/pq-seal/go/qrcode"
	"github.com/eaceto/pq-seal/go/storage"
)

var (
	identities = map[int]*pqseal.Identity{}
	storages   = map[int]*storage.Memory{}
	nextHandle = 1
	uint8Array = js.Global().Get("Uint8Array")
)

var (
	errReleased        = errors.New("the identity is released")
	errStorageReleased = errors.New("the storage is released")
)

// errorName returns the name that pqseal.js gives to the application.
func errorName(err error) string {
	switch {
	case errors.Is(err, pqseal.ErrInvalidPublicKey):
		return "invalidPublicKey"
	case errors.Is(err, pqseal.ErrInvalidPrivateKey):
		return "invalidPrivateKey"
	case errors.Is(err, pqseal.ErrInvalidCiphertext):
		return "invalidCiphertext"
	case errors.Is(err, pqseal.ErrInvalidSignature):
		return "invalidSignature"
	case errors.Is(err, pqseal.ErrDataTooLarge):
		return "dataTooLarge"
	case errors.Is(err, pqseal.ErrInvalidPassphrase):
		return "invalidPassphrase"
	case errors.Is(err, errReleased):
		return "identityReleased"
	case errors.Is(err, errStorageReleased):
		return "storageReleased"
	case errors.Is(err, storage.ErrInvalidID):
		return "invalidId"
	case errors.Is(err, storage.ErrIdentityExists):
		return "identityExists"
	case errors.Is(err, storage.ErrIdentityNotFound):
		return "identityNotFound"
	case errors.Is(err, storage.ErrInvalidFile):
		return "invalidFile"
	case errors.Is(err, storage.ErrTooManyIdentities):
		return "tooManyIdentities"
	}
	return "internalError"
}

func result(value any, err error) any {
	if err != nil {
		return map[string]any{"error": errorName(err)}
	}
	return map[string]any{"value": value}
}

// toGo copies the bytes of a Uint8Array.
func toGo(value js.Value) []byte {
	data := make([]byte, value.Get("length").Int())
	js.CopyBytesToGo(data, value)
	return data
}

// toJS copies the bytes to a new Uint8Array.
func toJS(data []byte) js.Value {
	array := uint8Array.New(len(data))
	js.CopyBytesToJS(array, data)
	return array
}

func bytesResult(data []byte, err error) any {
	if err != nil {
		return result(nil, err)
	}
	return result(toJS(data), nil)
}

// list copies an array of Uint8Array values.
func list(value js.Value) [][]byte {
	items := make([][]byte, value.Length())
	for n := range items {
		items[n] = toGo(value.Index(n))
	}
	return items
}

func identity(value js.Value) (*pqseal.Identity, error) {
	found, ok := identities[value.Int()]
	if !ok {
		return nil, errReleased
	}
	return found, nil
}

func keep(found *pqseal.Identity, err error) any {
	if err != nil {
		return result(nil, err)
	}
	handle := nextHandle
	nextHandle++
	identities[handle] = found
	return result(handle, nil)
}

// options returns the options for a context and a padding. The padding
// can be absent.
func options(context js.Value, padding ...js.Value) []pqseal.Option {
	list := []pqseal.Option{pqseal.WithContext(toGo(context))}
	if len(padding) == 1 {
		list = append(list, pqseal.WithPadding(padding[0].Int()))
	}
	return list
}

// withIdentity makes a function whose first argument is the number of an
// identity.
func withIdentity(operation func(found *pqseal.Identity, args []js.Value) any) func([]js.Value) any {
	return func(args []js.Value) any {
		found, err := identity(args[0])
		if err != nil {
			return result(nil, err)
		}
		return operation(found, args[1:])
	}
}

func keepStorage(found *storage.Memory, err error) any {
	if err != nil {
		return result(nil, err)
	}
	handle := nextHandle
	nextHandle++
	storages[handle] = found
	return result(handle, nil)
}

// withStorage makes a function whose first argument is the number of a
// storage.
func withStorage(operation func(found *storage.Memory, args []js.Value) any) func([]js.Value) any {
	return func(args []js.Value) any {
		found, ok := storages[args[0].Int()]
		if !ok {
			return result(nil, errStorageReleased)
		}
		return operation(found, args[1:])
	}
}

var functions = map[string]func(args []js.Value) any{
	"newStorage": func(args []js.Value) any { return keepStorage(storage.NewMemory(), nil) },
	"importStorage": func(args []js.Value) any {
		return keepStorage(storage.ImportMemory(toGo(args[0]), args[1].String()))
	},
	"releaseStorage": func(args []js.Value) any {
		delete(storages, args[0].Int())
		return result(nil, nil)
	},
	"storageSave": withStorage(func(found *storage.Memory, args []js.Value) any {
		saved, err := identity(args[1])
		if err != nil {
			return result(nil, err)
		}
		return result(nil, found.Save(args[0].String(), saved))
	}),
	"storageLoad": withStorage(func(found *storage.Memory, args []js.Value) any {
		return keep(found.Load(args[0].String()))
	}),
	"storageDelete": withStorage(func(found *storage.Memory, args []js.Value) any {
		return result(nil, found.Delete(args[0].String()))
	}),
	"storageIds": withStorage(func(found *storage.Memory, args []js.Value) any {
		ids, err := found.IDs()
		if err != nil {
			return result(nil, err)
		}
		array := make([]any, len(ids))
		for n, id := range ids {
			array[n] = id
		}
		return result(array, nil)
	}),
	"storageExport": withStorage(func(found *storage.Memory, args []js.Value) any {
		return bytesResult(found.Export(args[0].String()))
	}),
	"newIdentity": func(args []js.Value) any { return keep(pqseal.NewIdentity()) },
	"loadIdentity": func(args []js.Value) any {
		private := toGo(args[0])
		defer clear(private)
		return keep(pqseal.LoadIdentity(private))
	},
	"loadWrappedIdentity": func(args []js.Value) any {
		return keep(pqseal.LoadWrappedIdentity(toGo(args[0]), args[1].String()))
	},
	"release": func(args []js.Value) any {
		delete(identities, args[0].Int())
		return result(nil, nil)
	},
	"publicKey": withIdentity(func(found *pqseal.Identity, args []js.Value) any {
		return bytesResult(found.PublicKey(), nil)
	}),
	"privateKey": withIdentity(func(found *pqseal.Identity, args []js.Value) any {
		private := found.PrivateKey()
		defer clear(private)
		return bytesResult(private, nil)
	}),
	"wrappedPrivateKey": withIdentity(func(found *pqseal.Identity, args []js.Value) any {
		return bytesResult(found.WrappedPrivateKey(args[0].String()))
	}),
	"sign": withIdentity(func(found *pqseal.Identity, args []js.Value) any {
		return bytesResult(found.Sign(toGo(args[0]), options(args[1])...))
	}),
	"verify": func(args []js.Value) any {
		return result(pqseal.Verify(toGo(args[0]), toGo(args[1]), toGo(args[2]), options(args[3])...), nil)
	},
	"encrypt": func(args []js.Value) any {
		return bytesResult(pqseal.Encrypt(toGo(args[0]), toGo(args[1])))
	},
	"decrypt": withIdentity(func(found *pqseal.Identity, args []js.Value) any {
		return bytesResult(found.Decrypt(toGo(args[0])))
	}),
	"seal": withIdentity(func(found *pqseal.Identity, args []js.Value) any {
		return bytesResult(found.Seal(toGo(args[0]), toGo(args[1]), options(args[2], args[3])...))
	}),
	"sealMany": withIdentity(func(found *pqseal.Identity, args []js.Value) any {
		body, slots, err := found.SealMany(toGo(args[0]), list(args[1]), options(args[2], args[3])...)
		if err != nil {
			return result(nil, err)
		}
		array := make([]any, len(slots))
		for n, slot := range slots {
			array[n] = toJS(slot)
		}
		return result(map[string]any{"body": toJS(body), "slots": array}, nil)
	}),
	"openFrom": withIdentity(func(found *pqseal.Identity, args []js.Value) any {
		return opened(found.OpenFrom(toGo(args[0]), list(args[1]), options(args[2])...))
	}),
	"openMany": withIdentity(func(found *pqseal.Identity, args []js.Value) any {
		return opened(found.OpenMany(toGo(args[0]), toGo(args[1]), list(args[2]), options(args[3])...))
	}),
	"fingerprint": func(args []js.Value) any {
		return bytesResult(pqseal.Fingerprint(toGo(args[0])))
	},
	"isValidPublicKey": func(args []js.Value) any {
		return result(pqseal.ValidPublicKey(toGo(args[0])), nil)
	},
	"qrCodeTexts": func(args []js.Value) any {
		texts, err := qrcode.Texts(toGo(args[0]))
		if err != nil {
			return result(nil, err)
		}
		array := make([]any, len(texts))
		for n, text := range texts {
			array[n] = text
		}
		return result(array, nil)
	},
	"qrCodePublicKey": func(args []js.Value) any {
		texts := make([]string, args[0].Length())
		for n := range texts {
			texts[n] = args[0].Index(n).String()
		}
		return bytesResult(qrcode.PublicKey(texts))
	},
}

func opened(data, sender []byte, err error) any {
	if err != nil {
		return result(nil, err)
	}
	return result(map[string]any{"data": toJS(data), "senderPublicKey": toJS(sender)}, nil)
}

func main() {
	api := map[string]any{
		"sizes": map[string]any{
			"publicKey":         pqseal.PublicKeySize,
			"privateKey":        pqseal.PrivateKeySize,
			"wrappedPrivateKey": pqseal.WrappedPrivateKeySize,
			"signature":         pqseal.SignatureSize,
			"fingerprint":       pqseal.FingerprintSize,
			"encryptOverhead":   pqseal.EncryptOverhead,
			"sealOverhead":      pqseal.SealOverhead,
			"slot":              pqseal.SlotSize,
			"bodyOverhead":      pqseal.BodyOverhead,
			"bodyRecipient":     pqseal.BodyRecipientSize,
			"maxData":           pqseal.MaxDataSize,
			"maxRecipients":     pqseal.MaxRecipients,
			"maxContext":        pqseal.MaxContextSize,
		},
	}
	for name, function := range functions {
		api[name] = js.FuncOf(func(this js.Value, args []js.Value) (value any) {
			// An argument with an incorrect type must not stop the program.
			defer func() {
				if recover() != nil {
					value = map[string]any{"error": "internalError"}
				}
			}()
			return function(args)
		})
	}
	// The file pqseal.js sets this function before it starts the program.
	js.Global().Call("__pqsealStart", api)
	select {}
}
