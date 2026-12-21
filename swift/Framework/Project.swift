import ProjectDescription

// The project that makes the binary framework of the library.
//
// The script `scripts/build-xcframework.sh` at the top of the repository
// uses this project. The sources are the same files that the Swift package
// uses.
let project = Project(
    name: "PQSealFramework",
    targets: [
        .target(
            name: "PQSeal",
            destinations: [.iPhone, .iPad, .mac],
            product: .framework,
            bundleId: "dev.eaceto.libs.pqseal",
            deploymentTargets: .multiplatform(iOS: "26.0", macOS: "26.0"),
            infoPlist: .default,
            sources: ["../Sources/PQSeal/**"],
            settings: .settings(base: [
                "SWIFT_VERSION": "6.0",
                "BUILD_LIBRARY_FOR_DISTRIBUTION": "YES",
                "SKIP_INSTALL": "NO",
                "CODE_SIGNING_ALLOWED": "NO",
                "MARKETING_VERSION": "$(PQSEAL_VERSION:default=0.0.0)",
            ])
        )
    ]
)
