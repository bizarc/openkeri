// swift-tools-version: 6.0
import Foundation
import PackageDescription

// The native library comes in one of two ways. On Apple systems it is OpenKERIC.xcframework, which
// build-xcframework.sh makes. Where OPENKERI_LIBRARY_DIR names a directory that holds a build of
// openkeri-c, that is linked instead: on Linux, and for a build for this machine alone.
let native: Target
if let directory = ProcessInfo.processInfo.environment["OPENKERI_LIBRARY_DIR"] {
    native = .target(
        name: "COpenKERI",
        linkerSettings: [
            .unsafeFlags(["-L\(directory)", "-Xlinker", "-rpath", "-Xlinker", directory]),
            .linkedLibrary("openkeri_c"),
        ])
} else {
    native = .binaryTarget(name: "COpenKERI", path: "OpenKERIC.xcframework")
}

let package = Package(
    name: "OpenKERI",
    platforms: [.iOS(.v13), .macOS(.v11)],
    products: [.library(name: "OpenKERI", targets: ["OpenKERI"])],
    targets: [
        native,
        .target(name: "OpenKERI", dependencies: ["COpenKERI"]),
        .testTarget(name: "OpenKERITests", dependencies: ["OpenKERI"]),
    ]
)
