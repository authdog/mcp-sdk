// swift-tools-version:5.9
import PackageDescription

let package = Package(
    name: "AuthdogMCP",
    platforms: [
        .iOS(.v13),
        .macOS(.v10_15),
        .watchOS(.v6),
        .tvOS(.v13)
    ],
    products: [
        .library(
            name: "AuthdogMCP",
            targets: ["AuthdogMCP"]
        ),
    ],
    dependencies: [],
    targets: [
        .target(
            name: "AuthdogMCP"
        ),
        .testTarget(
            name: "AuthdogMCPTests",
            dependencies: ["AuthdogMCP"]
        ),
    ]
)
