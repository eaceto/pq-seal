package pqseal

// An Option changes one operation. [WithContext] and [WithPadding] make
// the options.
type Option func(*options)

type options struct {
	context []byte
	padding int
}

// WithContext gives a context to [Identity.Sign], [Verify],
// [Identity.Seal], [Identity.SealMany] and the functions that open sealed
// data.
//
// A context tells the purpose of the data, for example
// "example.org/devices/1". The signature includes the context, and the
// result does not contain it. The verification is correct only with the
// same context. Thus a signature for one purpose is not valid for a
// different purpose.
//
// A context has [MaxContextSize] bytes or less. An empty context is the
// same as no context.
func WithContext(context []byte) Option {
	return func(o *options) { o.context = context }
}

// WithPadding tells [Identity.Seal] and [Identity.SealMany] to add zero
// bytes to the data before the encryption, until the size is a multiple
// of block. Data of 0 bytes to block bytes gets the size of one block.
// The functions that open sealed data remove the padding.
//
// The padding hides the size of the data in a block. The signature
// includes the padding. A block of 0 or 1 gives no padding. The other
// functions ignore this option.
func WithPadding(block int) Option {
	return func(o *options) { o.padding = block }
}

// apply returns the options of one call. The second result is false if
// the context is too large.
func apply(list []Option) (options, bool) {
	var o options
	for _, option := range list {
		if option != nil {
			option(&o)
		}
	}
	return o, len(o.context) <= MaxContextSize
}

// paddedSize returns the size of the data after the padding. The second
// result is false if the block is not correct or if the result is larger
// than [MaxDataSize].
func paddedSize(size, block int) (int, bool) {
	if block < 0 || block > MaxDataSize || size > MaxDataSize {
		return 0, false
	}
	if block <= 1 {
		return size, true
	}
	blocks := (size + block - 1) / block
	if blocks == 0 {
		blocks = 1
	}
	padded := blocks * block
	return padded, padded <= MaxDataSize
}
