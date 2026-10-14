// swift-tools-version:5.9
import PackageDescription

let package = Package(
    name: "AuthdogMCP",
    platforms: [
        // Raised to the official MCP Swift SDK's minimums so that `swift build`
        // of the whole package works on Apple platforms (SwiftPM checks each
        // target's platforms against its dependencies).
        .iOS(.v16),
        .macOS(.v13),
        .watchOS(.v9),
        .tvOS(.v16)
    ],
    products: [
        .library(
            name: "AuthdogMCP",
            targets: ["AuthdogMCP"]
        ),
        // Framework-neutral Authorization-header helper; depends on AuthdogMCP only.
        .library(
            name: "AuthdogMCPServerAdapter",
            targets: ["AuthdogMCPServerAdapter"]
        ),
        // Bridge to the official MCP Swift SDK's HTTP server transport types.
        .library(
            name: "AuthdogMCPOfficialSDK",
            targets: ["AuthdogMCPOfficialSDK"]
        ),
    ],
    dependencies: [
        // Local JWT verification: RSA PKCS#1 v1.5 (RS256, via _CryptoExtras),
        // ECDSA P-256 and Ed25519 (via Crypto). No JOSE package: the SDK parses
        // the compact JWS itself so that algorithm policy stays in our hands.
        .package(url: "https://github.com/apple/swift-crypto.git", "3.0.0"..<"5.0.0"),
        // Official MCP Swift SDK: only the AuthdogMCPOfficialSDK target uses it.
        .package(url: "https://github.com/modelcontextprotocol/swift-sdk.git", exact: "0.12.1"),
    ],
    targets: [
        .target(
            name: "AuthdogMCP",
            dependencies: [
                .product(name: "Crypto", package: "swift-crypto"),
                .product(name: "_CryptoExtras", package: "swift-crypto"),
            ]
        ),
        .target(
            name: "AuthdogMCPServerAdapter",
            dependencies: ["AuthdogMCP"]
        ),
        .target(
            name: "AuthdogMCPOfficialSDK",
            dependencies: [
                "AuthdogMCPServerAdapter",
                .product(name: "MCP", package: "swift-sdk"),
            ]
        ),
        .testTarget(
            name: "AuthdogMCPTests",
            dependencies: ["AuthdogMCP"]
        ),
        .testTarget(
            name: "AuthdogMCPServerAdapterTests",
            dependencies: [
                "AuthdogMCP",
                "AuthdogMCPServerAdapter",
                "AuthdogMCPOfficialSDK",
                .product(name: "MCP", package: "swift-sdk"),
            ]
        ),
    ]
)
