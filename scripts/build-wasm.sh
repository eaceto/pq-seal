#!/bin/sh
# Makes the WebAssembly library for a browser and for Node.js.
#
# Usage: scripts/build-wasm.sh [version]
#
# The script writes these files to build/wasm:
#   pqseal.wasm    The Go package as a WebAssembly program.
#   wasm_exec.js   The file of the Go release that starts such a program.
#                  It must come from the same Go release as the program.
#   pqseal.js      The module for an application.
#   pqseal.d.ts    The types for TypeScript.
#   package.json   The description of the package.
#
# With a version, the script also writes build/release/pqseal-wasm-<version>.tgz.
# The script needs Go. It needs Node.js only for the version.
set -eu

version=${1:-}
root=$(cd "$(dirname "$0")/.." && pwd)
output=$root/build/wasm

rm -rf "$output"
mkdir -p "$output"

(cd "$root/wasm" && GOOS=js GOARCH=wasm go build -trimpath -ldflags="-s -w" -o "$output/pqseal.wasm" .)
cp "$(go env GOROOT)/lib/wasm/wasm_exec.js" "$output/wasm_exec.js"
cp "$root/wasm/pqseal.js" "$root/wasm/pqseal.d.ts" "$root/wasm/package.json" "$root/wasm/README.md" "$root/LICENSE" "$output/"
echo "Made $output/pqseal.wasm with $(wc -c < "$output/pqseal.wasm" | tr -d ' ') bytes."

if [ -n "$version" ]; then
    mkdir -p "$root/build/release"
    (cd "$output" && npm version --no-git-tag-version --allow-same-version "$version" > /dev/null &&
        npm pack --silent --pack-destination "$root/build/release" > /dev/null)
    echo "Made $(ls "$root/build/release"/*pq-seal*"$version".tgz)."
fi
