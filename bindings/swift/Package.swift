// swift-tools-version:5.9
import PackageDescription

// FerroTLS Swift binding (system-library module over include/ferrotls.h). STATUS: written, UNTESTED (no Swift toolchain here).
// Build with the library on the linker path:  swift run -Xlinker -L../../target/release ferrotls-test
let package = Package(
    name: "FerroTLS",
    products: [.library(name: "FerroTLS", targets: ["FerroTLS"])],
    targets: [
        .systemLibrary(name: "CFerroTLS", path: "Sources/CFerroTLS"),
        .target(name: "FerroTLS", dependencies: ["CFerroTLS"]),
        .executableTarget(name: "ferrotls-test", dependencies: ["FerroTLS"]),
    ]
)
