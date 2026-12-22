//go:build race

package storage

// With the race detector, one key derivation needs approximately one
// second. The tests that do many key derivations in one goroutine do not
// run then.
const raceDetector = true
