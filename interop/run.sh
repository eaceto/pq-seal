#!/bin/sh
# Does the tests between the Swift library and the Go package.
#
# The Swift library uses private keys in the Secure Enclave of this
# computer. The Go package uses the private keys of the test vectors.
#
# Usage: interop/run.sh
#
# To use the Secure Enclave of an iOS device and not of this computer, set
# the variable PQSEAL_IOS_DEVICE to the identifier of the device. The command
# `xcrun devicectl list devices` gives the identifiers.
set -eu

root=$(cd "$(dirname "$0")/.." && pwd)
directory=$(mktemp -d)
trap 'rm -rf "$directory"' EXIT

# Does one test of the Swift suite InteropTests and makes sure that it passed.
swift_test() {
    (cd "$root" && PQSEAL_SOURCE=1 PQSEAL_INTEROP_DIR="$directory" PQSEAL_INTEROP_PHASE="$1" \
        swift test --filter InteropTests > "$directory/swift.txt" 2>&1) || true
    grep -q "^✔ Test $1() passed" "$directory/swift.txt" || {
        grep -E "^(✔|✘) |error" "$directory/swift.txt" || true
        echo "The Swift test $1 did not pass."
        return 1
    }
}

# With an iOS device, the Swift tests run on that device.
if [ -n "${PQSEAL_IOS_DEVICE:-}" ]; then
    . "$root/interop/ios.sh"
fi

echo "1. The Swift library makes data with Secure Enclave keys."
swift_test export
test -f "$directory/device.json" || { echo "The Swift library did not make device.json."; exit 1; }

echo "2. The Go package examines the data and makes data for the Swift library."
(cd "$root/interop" && go run . "$root/spec/vectors/v1.json" "$directory")

echo "3. The Swift library examines the data from Go with Secure Enclave keys."
swift_test import

echo "The Swift library and the Go package work together."
