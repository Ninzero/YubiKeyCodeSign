// swift-tools-version: 6.2
import PackageDescription

let package = Package(
    name: "YubiKeyCodeSign",
    platforms: [.macOS(.v13)],
    products: [
        .executable(name: "YubiKeyCodeSign", targets: ["Menu"]),
        .executable(name: "git-ssh-sign", targets: ["Helper"]),
        .executable(name: "yksign-agent", targets: ["Service"])
    ],
    dependencies: [
        .package(url: "https://github.com/Yubico/yubikit-swift.git", exact: "1.5.0")
    ],
    targets: [
        .target(name: "SigningShared"),
        .target(name: "GitRouter", dependencies: ["SigningShared"]),
        .executableTarget(name: "Helper", dependencies: ["GitRouter", "SigningShared"]),
        .executableTarget(name: "Menu", dependencies: ["SigningShared"]),
        .executableTarget(name: "Service", dependencies: [
            "SigningShared", .product(name: "YubiKit", package: "yubikit-swift")
        ]),
        .executableTarget(name: "RouterFixture", dependencies: ["GitRouter"], path: "Tests/RouterFixture"),
        .testTarget(name: "SigningTests", dependencies: ["Service", "RouterFixture", "Menu"], path: "Tests/SwiftTests")
    ]
)
