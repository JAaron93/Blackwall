// swift-tools-version: 5.9
import PackageDescription

let package = Package(
    name: "BlackwallApp",
    platforms: [.macOS(.v13)],
    targets: [
        .executableTarget(name: "BlackwallApp")
    ]
)
