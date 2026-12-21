#!/bin/sh
# Makes the binary framework of the Swift library for iOS, the iOS simulator
# and macOS, and a zip file of it.
#
# Usage: scripts/build-xcframework.sh <version> [code signing identity]
#
# With an identity, the framework gets a code signature with a timestamp.
# The identity is a name or a hash that `security find-identity -v -p
# codesigning` gives. Without an identity, the framework has no signature.
#
# The script writes build/release/PQSeal.xcframework.zip and
# build/release/PQSeal.xcframework.zip.checksum. It needs Xcode and tuist.
set -eu

version=${1:?Give the version, for example 1.0.0}
identity=${2:-}
root=$(cd "$(dirname "$0")/.." && pwd)
output=$root/build/release
work=$root/build/xcframework

rm -rf "$work" "$output/PQSeal.xcframework" "$output/PQSeal.xcframework.zip" "$output/PQSeal.xcframework.zip.checksum"
mkdir -p "$work" "$output"

cd "$root/swift/Framework"
tuist generate --no-open > "$work/tuist.txt" 2>&1 || { cat "$work/tuist.txt"; exit 1; }

set --
for platform in "iOS" "iOS Simulator" "macOS"; do
    archive=$work/$(echo "$platform" | tr -d ' ').xcarchive
    echo "Archive for $platform."
    xcodebuild archive -workspace PQSealFramework.xcworkspace -scheme PQSeal \
        -destination "generic/platform=$platform" -archivePath "$archive" \
        -derivedDataPath "$work/derived" PQSEAL_VERSION="$version" \
        > "$work/archive.txt" 2>&1 || { grep -E "error:" "$work/archive.txt" || tail -30 "$work/archive.txt"; exit 1; }
    set -- "$@" -archive "$archive" -framework PQSeal.framework
done

xcodebuild -create-xcframework "$@" -output "$output/PQSeal.xcframework" > "$work/create.txt" 2>&1 ||
    { cat "$work/create.txt"; exit 1; }

if [ -n "$identity" ]; then
    codesign --timestamp --verbose=4 --sign "$identity" "$output/PQSeal.xcframework"
    codesign --verify --strict --verbose=2 "$output/PQSeal.xcframework"
fi

cd "$output"
ditto -c -k --keepParent PQSeal.xcframework PQSeal.xcframework.zip
swift package --package-path "$root" compute-checksum PQSeal.xcframework.zip > PQSeal.xcframework.zip.checksum
echo "Made $output/PQSeal.xcframework.zip with the checksum $(cat PQSeal.xcframework.zip.checksum)."
