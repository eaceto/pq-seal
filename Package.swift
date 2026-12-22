// swift-tools-version: 6.2
import PackageDescription

// The only manifest of the Swift library. An app can use the URL of the
// repository or this folder as a package dependency.
//
// The release workflow writes the next two values. If they are empty, the
// package compiles the library from the sources. If they are not empty,
// the package gives the binary framework of that release, which has a code
// signature.
let releaseURL = "https://github.com/eaceto/pq-seal/releases/download/v0.0.1/PQSeal.xcframework.zip"
let releaseChecksum = "e27fed9eada6c6fec6e93c2edeb140c71b1f4b1894e3d81e9ad05bcf87021f8b"

// To compile from the sources when the two values are not empty, set the
// environment variable PQSEAL_SOURCE to 1. The tests need the sources:
// `PQSEAL_SOURCE=1 swift test`.
let fromSource = releaseURL.isEmpty || Context.environment["PQSEAL_SOURCE"] != nil

let targets: [Target] = fromSource
    ? [
        .target(name: "PQSeal", path: "swift/Sources/PQSeal"),
        .testTarget(name: "PQSealTests", dependencies: ["PQSeal"], path: "swift/Tests/PQSealTests"),
    ]
    : [
        .binaryTarget(name: "PQSeal", url: releaseURL, checksum: releaseChecksum)
    ]

let package = Package(
    name: "PQSeal",
    platforms: [.iOS(.v26), .macOS(.v26)],
    products: [
        .library(name: "PQSeal", targets: ["PQSeal"])
    ],
    targets: targets
)
