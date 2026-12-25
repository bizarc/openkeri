#!/usr/bin/env bash
# Writes the package as another project adds it by URL: the sources, and a manifest that names the
# framework of a release by its address and checksum. It goes to a repository of its own, since the
# Swift package manager reads a manifest at the root, and a tag as the package's version.
#
#   packages/swift/release.sh <OpenKERIC.xcframework.zip> <its address> <directory>
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
zip="$1" address="$2" to="$3"
checksum="$(shasum -a 256 "$zip" | cut -d' ' -f1)"
mkdir -p "$to"
rm -rf "$to/Sources"
mkdir -p "$to/Sources"
cp -R "$here/Sources/OpenKERI" "$to/Sources/"
cp "$here/README.md" "$here/../../LICENSE" "$to/"
cat > "$to/Package.swift" <<END
// swift-tools-version: 6.0
// Written by packages/swift/release.sh of https://github.com/bizarc/openkeri, where changes go.
import PackageDescription

let package = Package(
    name: "OpenKERI",
    platforms: [.iOS(.v13), .macOS(.v11)],
    products: [.library(name: "OpenKERI", targets: ["OpenKERI"])],
    targets: [
        .binaryTarget(
            name: "COpenKERI",
            url: "$address",
            checksum: "$checksum"),
        .target(name: "OpenKERI", dependencies: ["COpenKERI"]),
    ]
)
END
