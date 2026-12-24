#!/bin/sh
# Makes the web site with the documentation of the four libraries.
#
# Usage: scripts/build-docs.sh [output folder] [base path]
#
# The default output folder is build/site. The base path is the path of the
# site on its server, without the first and the last `/`. The default is
# `pq-seal`, for https://eaceto.github.io/pq-seal/. The documentation of
# the Swift library needs this path in its files.
#
# The site has:
#   index.html  A page with links to the documentation and the guides.
#   how-it-works.html  The purpose, the algorithms and the use, step by step.
#   swift/      The Swift library, from DocC.
#   kotlin/     The Android library, from Dokka.
#   go/         The Go package, from `go doc`.
#   wasm.html   The WebAssembly library.
#
# The script needs Xcode, a JDK, the Android SDK and Go.
set -eu

root=$(cd "$(dirname "$0")/.." && pwd)
output=${1:-$root/build/site}
base=${2:-pq-seal}
work=$root/build/docs

rm -rf "$output" "$work"
mkdir -p "$output" "$work/symbols"
output=$(cd "$output" && pwd)

echo "Swift library."
(cd "$root" && PQSEAL_SOURCE=1 swift build --target PQSeal \
    -Xswiftc -emit-symbol-graph -Xswiftc -emit-symbol-graph-dir -Xswiftc "$work/symbols" \
    > "$work/swift.txt" 2>&1) || { tail -30 "$work/swift.txt"; exit 1; }
# Only the symbols of the library, not of the modules that it uses.
find "$work/symbols" -name '*.symbols.json' ! -name 'PQSeal.symbols.json' -delete
xcrun docc convert --additional-symbol-graph-dir "$work/symbols" \
    --fallback-display-name PQSeal --fallback-bundle-identifier dev.eaceto.libs.pqseal \
    --transform-for-static-hosting --hosting-base-path "$base/swift" \
    --output-path "$output/swift" > "$work/docc.txt" 2>&1 || { tail -30 "$work/docc.txt"; exit 1; }
test -d "$output/swift/documentation/pqseal"

echo "Android library."
(cd "$root/kotlin" && ./gradlew -q :pqseal:dokkaGeneratePublicationHtml > "$work/dokka.txt" 2>&1) ||
    { tail -30 "$work/dokka.txt"; exit 1; }
cp -R "$root/kotlin/pqseal/build/dokka/html" "$output/kotlin"
test -s "$output/kotlin/index.html"

echo "Go package."
mkdir -p "$output/go"
{
    cat <<'HTML'
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>PQ-Seal: Go package</title>
<link rel="stylesheet" href="../site.css">
</head>
<body class="reference">
<main>
<p><a href="../">PQ-Seal documentation</a></p>
<h2>Go package <code>pqseal</code></h2>
<p>This page is the output of the command <code>go doc -all</code>. The same
documentation is on
<a href="https://pkg.go.dev/github.com/eaceto/pq-seal/go">pkg.go.dev</a> after a release.</p>
<pre>
HTML
    (cd "$root/go" && go doc -all . && printf '\n\n' && go doc -all ./qrcode && printf '\n\n' && go doc -all ./storage) | sed -e 's/&/\&amp;/g' -e 's/</\&lt;/g' -e 's/>/\&gt;/g'
    printf '</pre>\n</main>\n</body>\n</html>\n'
} > "$output/go/index.html"

commit=$(git -C "$root" rev-parse --short HEAD 2> /dev/null || echo "local")
sed "s/__COMMIT__/$commit/" "$root/docs/index.html" > "$output/index.html"
cp "$root/docs/how-it-works.html" "$output/how-it-works.html"
cp "$root/docs/wasm.html" "$output/wasm.html"
cp "$root/docs/site.css" "$output/site.css"
# GitHub Pages must not change the files.
touch "$output/.nojekyll"

echo "Made the site in $output."
