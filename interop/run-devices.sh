#!/bin/sh
# Does the tests between the Swift library and the Kotlin library.
#
# The Swift library uses private keys in the Secure Enclave of this computer.
# The Kotlin library uses private keys in the Android Keystore of a device or
# an emulator. No library has the private keys of the other one.
#
# Usage: interop/run-devices.sh [adb serial number]
#
# To use the Secure Enclave of an iOS device and not of this computer, set
# the variable PQSEAL_IOS_DEVICE to the identifier of the device. The command
# `xcrun devicectl list devices` gives the identifiers.
#
# The script needs adb in the PATH, or the Android SDK in ANDROID_HOME.
set -eu

root=$(cd "$(dirname "$0")/.." && pwd)
directory=$(mktemp -d)

adb=${ANDROID_HOME:+$ANDROID_HOME/platform-tools/}adb
if [ $# -ge 1 ]; then
    ANDROID_SERIAL=$1
    export ANDROID_SERIAL
fi
package=dev.eaceto.libs.pqseal.test
runner=$package/androidx.test.runner.AndroidJUnitRunner
installed=false

# Deletes the temporary files. Removes the test app if this script put it on
# the device.
clean() {
    rm -rf "$directory"
    if $installed; then
        "$adb" uninstall "$package" > /dev/null 2>&1 || true
    fi
}
trap clean EXIT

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

# Does one test of the Kotlin class InteropTest and makes sure that it passed.
# The status code 0 tells that the test passed. A test that the system
# skipped has a different status code, but it also gives the line
# "OK (1 test)".
kotlin_test() {
    "$adb" shell am instrument -w -r -e class "dev.eaceto.libs.pqseal.InteropTest#$1" -e pqsealInteropPhase "$1" "$runner" \
        | tr -d '\r' > "$directory/kotlin.txt"
    if ! grep -q "^INSTRUMENTATION_STATUS_CODE: 0$" "$directory/kotlin.txt" ||
        ! grep -q "^OK (1 test)" "$directory/kotlin.txt"; then
        cat "$directory/kotlin.txt"
        echo "The Kotlin test $1 did not pass."
        return 1
    fi
}

# Copies a file of the Kotlin library from the device to this computer.
from_device() {
    "$adb" exec-out run-as "$package" cat "files/interop/$1" > "$directory/$2"
    test -s "$directory/$2" || { echo "The Kotlin library did not make $1."; return 1; }
}

# Copies a file of the Swift library from this computer to the device.
to_device() {
    test -s "$directory/$1" || { echo "The Swift library did not make $1."; return 1; }
    "$adb" shell run-as "$package" sh -c "'cat > files/interop/$2'" < "$directory/$1"
}

# With an iOS device, the Swift tests run on that device.
if [ -n "${PQSEAL_IOS_DEVICE:-}" ]; then
    . "$root/interop/ios.sh"
fi

echo "1. Each library makes an identity, its public key and a signature."
swift_test export
(cd "$root/kotlin" && ./gradlew -q :pqseal:installDebugAndroidTest)
installed=true
kotlin_test export
from_device device.json peer-device.json
to_device device.json peer-device.json

echo "2. Each library examines the signature of the other library and makes data for it."
swift_test peerExport
kotlin_test peerExport
from_device for-peer.json from-peer.json
to_device for-peer.json from-peer.json

echo "3. Each library decrypts and opens the data from the other library."
swift_test peerImport
kotlin_test peerImport

echo "The Swift library and the Kotlin library work together."
