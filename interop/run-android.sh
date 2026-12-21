#!/bin/sh
# Does the tests between the Kotlin library and the Go package.
#
# The Kotlin library uses private keys in the Android Keystore of a device or
# an emulator. The Go package uses the private keys of the test vectors.
#
# Usage: interop/run-android.sh [adb serial number]
#
# The script needs adb in the PATH, or the Android SDK in ANDROID_HOME.
set -eu

root=$(cd "$(dirname "$0")/.." && pwd)
directory=$(mktemp -d)
trap 'rm -rf "$directory"' EXIT

adb=${ANDROID_HOME:+$ANDROID_HOME/platform-tools/}adb
if [ $# -ge 1 ]; then
    ANDROID_SERIAL=$1
    export ANDROID_SERIAL
fi
package=dev.eaceto.libs.pqseal.test
runner=$package/androidx.test.runner.AndroidJUnitRunner

# Does one test of the class InteropTest and makes sure that it passed. The
# status code 0 tells that the test passed. A test that the system skipped
# has a different status code, but it also gives the line "OK (1 test)".
instrument() {
    "$adb" shell am instrument -w -r -e class "dev.eaceto.libs.pqseal.InteropTest#$1" -e pqsealInteropPhase "$1" "$runner" \
        | tr -d '\r' > "$directory/result.txt"
    if ! grep -q "^INSTRUMENTATION_STATUS_CODE: 0$" "$directory/result.txt" ||
        ! grep -q "^OK (1 test)" "$directory/result.txt"; then
        cat "$directory/result.txt"
        echo "The Kotlin test $1 did not pass."
        return 1
    fi
}

echo "1. The Kotlin library makes data with Android Keystore keys."
(cd "$root/kotlin" && ./gradlew -q :pqseal:installDebugAndroidTest)
instrument export
"$adb" exec-out run-as "$package" cat files/interop/device.json > "$directory/device.json"
test -s "$directory/device.json" || { echo "The Kotlin library did not make device.json."; exit 1; }

echo "2. The Go package examines the data and makes data for the Kotlin library."
(cd "$root/interop" && go run . "$root/spec/vectors/v1.json" "$directory")
"$adb" shell run-as "$package" sh -c "'cat > files/interop/go.json'" < "$directory/go.json"

echo "3. The Kotlin library examines the data from Go with Android Keystore keys."
instrument import
"$adb" uninstall "$package" > /dev/null

echo "The Kotlin library and the Go package work together."
