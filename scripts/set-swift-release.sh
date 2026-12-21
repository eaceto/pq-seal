#!/bin/sh
# Writes the address and the checksum of a binary framework to Package.swift.
# After that, the Swift package gives that framework and does not compile
# the sources. With no arguments, the script makes the two values empty.
#
# Usage: scripts/set-swift-release.sh [<url> <checksum>]
set -eu

url=${1:-}
checksum=${2:-}
manifest=$(cd "$(dirname "$0")/.." && pwd)/Package.swift

sed -i.bak -E \
    -e "s|^let releaseURL = \".*\"\$|let releaseURL = \"$url\"|" \
    -e "s|^let releaseChecksum = \".*\"\$|let releaseChecksum = \"$checksum\"|" "$manifest"
rm -f "$manifest.bak"
grep -q "^let releaseURL = \"$url\"\$" "$manifest"
grep -q "^let releaseChecksum = \"$checksum\"\$" "$manifest"
