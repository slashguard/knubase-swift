// swift-tools-version: 5.9
import PackageDescription

let package = Package(
    name: "KnuBaseSync",
    // SwiftPM's `platforms:` declaration only accepts Apple OS minimum-deployment enums;
    // Linux (tested in CI on `swift:6.0`) is supported natively by SwiftPM without a `platforms:` entry.
    platforms: [
        .iOS(.v15),
        .macOS(.v12),
    ],
    products: [
        .library(
            name: "KnuBaseSync",
            targets: ["KnuBaseSync"]
        ),
    ],
    targets: [
        .target(
            name: "KnuBaseSync",
            path: "Sources/KnuBaseSync"
        ),
        .testTarget(
            name: "KnuBaseSyncTests",
            dependencies: ["KnuBaseSync"],
            path: "Tests/KnuBaseSyncTests"
        ),
    ]
)
