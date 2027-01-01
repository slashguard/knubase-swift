// swift-tools-version: 5.9
import PackageDescription

let package = Package(
    name: "KnuBaseSync",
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
