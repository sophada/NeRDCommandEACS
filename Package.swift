// swift-tools-version:5.9
import PackageDescription

let package = Package(
    name: "NeRDCommandEACS",
    platforms: [.macOS(.v12)],
    products: [
        .executable(name: "nrd-eacs", targets: ["NeRDCommandEACS"])
    ],
    targets: [
        .executableTarget(
            name: "NeRDCommandEACS",
            path: "Sources/NeRDCommandEACS",
            linkerSettings: [
                .unsafeFlags([
                    "-Xlinker", "-sectcreate",
                    "-Xlinker", "__TEXT",
                    "-Xlinker", "__info_plist",
                    "-Xlinker", "Info.plist"
                ])
            ]
        )
    ]
)
