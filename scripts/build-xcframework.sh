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
#
# The module and its primary type have the same name, PQSeal. Thus the text
# `PQSeal.PQSealError` in a module interface is not clear: a compiler reads
# it as a member of the type, and an app does not compile. The script removes
# the name of the module from the names in the interfaces. Then it compiles a
# small source file against each part of the framework, as an app does.
set -eu

version=${1:?Give the version, for example 1.0.0}
identity=${2:-}
root=$(cd "$(dirname "$0")/.." && pwd)
output=$root/build/release
work=$root/build/xcframework

rm -rf "$work" "$output/PQSeal.xcframework" "$output/PQSeal.xcframework.zip" "$output/PQSeal.xcframework.zip.checksum"
mkdir -p "$work" "$output"

# A new compiler writes `PQSeal::PQSealError` and `Swift::String` in the
# interfaces. An older compiler cannot read that syntax. If the compiler has
# the option, tell it to write the older syntax. The compiler cannot make
# sure that this interface is correct, because the interface is correct only
# after the change below. The check at the end of this script does that.
flags=
if xcrun swift-frontend -frontend -help-hidden 2> /dev/null |
    grep -q -- "-disable-module-selectors-in-module-interface"; then
    flags="-Xfrontend -disable-module-selectors-in-module-interface -no-verify-emitted-module-interface"
fi

cd "$root/swift/Framework"
tuist generate --no-open > "$work/tuist.txt" 2>&1 || { cat "$work/tuist.txt"; exit 1; }

set --
for platform in "iOS" "iOS Simulator" "macOS"; do
    archive=$work/$(echo "$platform" | tr -d ' ').xcarchive
    echo "Archive for $platform."
    xcodebuild archive -workspace PQSealFramework.xcworkspace -scheme PQSeal \
        -destination "generic/platform=$platform" -archivePath "$archive" \
        -derivedDataPath "$work/derived" PQSEAL_VERSION="$version" \
        OTHER_SWIFT_FLAGS="\$(inherited) $flags" \
        > "$work/archive.txt" 2>&1 || { grep -E "error:" "$work/archive.txt" || tail -30 "$work/archive.txt"; exit 1; }
    set -- "$@" -archive "$archive" -framework PQSeal.framework
done

xcodebuild -create-xcframework "$@" -output "$output/PQSeal.xcframework" > "$work/create.txt" 2>&1 ||
    { cat "$work/create.txt"; exit 1; }

# Remove the name of the module from the names in the interfaces. The change
# comes before the code signature, because the signature includes these files.
find "$output/PQSeal.xcframework" -name "*.swiftinterface" | while read -r interface; do
    sed -i.bak -E 's/(^|[^A-Za-z0-9_.:])PQSeal(\.|::)/\1/g' "$interface"
    rm "$interface.bak"
    if grep -Eq '(^|[^A-Za-z0-9_.:])PQSeal(\.|::)' "$interface"; then
        echo "The interface $interface has the name of the module."
        exit 1
    fi
done

# Compile a source file against each part of the framework. The compiler
# reads the interface for that, as it does for an app.
cat > "$work/check.swift" <<'EOF'
import Foundation
import PQSeal

func check(_ key: Data) -> Bool {
    let error: PQSealError? = nil
    return PQSeal.isValidPublicKey(key) && error == nil
}
EOF
check() {
    echo "Check of the interface for $1."
    xcrun --sdk "$2" swiftc -typecheck -target "$1" -F "$output/PQSeal.xcframework/$3" \
        -module-cache-path "$work/modules" "$work/check.swift" > "$work/check.txt" 2>&1 ||
        { grep -E "error:" "$work/check.txt" || tail -30 "$work/check.txt"; exit 1; }
}
check arm64-apple-ios26.0 iphoneos ios-arm64
check arm64-apple-ios26.0-simulator iphonesimulator ios-arm64_x86_64-simulator
check x86_64-apple-ios26.0-simulator iphonesimulator ios-arm64_x86_64-simulator
check arm64-apple-macos26.0 macosx macos-arm64_x86_64
check x86_64-apple-macos26.0 macosx macos-arm64_x86_64

if [ -n "$identity" ]; then
    codesign --timestamp --verbose=4 --sign "$identity" "$output/PQSeal.xcframework"
    codesign --verify --strict --verbose=2 "$output/PQSeal.xcframework"
fi

cd "$output"
ditto -c -k --keepParent PQSeal.xcframework PQSeal.xcframework.zip
swift package --package-path "$root" compute-checksum PQSeal.xcframework.zip > PQSeal.xcframework.zip.checksum
echo "Made $output/PQSeal.xcframework.zip with the checksum $(cat PQSeal.xcframework.zip.checksum)."
