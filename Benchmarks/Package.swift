// swift-tools-version: 6.4

import PackageDescription

// A package of its own, so that nothing that uses PostQuantumSolace ever downloads the benchmark tool.
// Benchmarks/README.md says how to run it.
let package = Package(
    name: "Benchmarks",
    platforms: [.macOS("26.0")],
    dependencies: [
        .package(name: "post-quantum-solace", path: ".."),
        .package(url: "https://github.com/ordo-one/benchmark.git", from: "1.47.0"),
        .package(url: "https://github.com/needletails/double-ratchet-kit.git", from: "5.0.0"),
        .package(url: "https://github.com/needletails/needletail-logger.git", from: "3.3.1"),
    ],
    targets: [
        .executableTarget(
            name: "SessionBenchmarks",
            dependencies: [
                .product(name: "PostQuantumSolace", package: "post-quantum-solace"),
                .product(name: "PQSModels", package: "post-quantum-solace"),
                .product(name: "DoubleRatchetKit", package: "double-ratchet-kit"),
                .product(name: "NeedleTailLogger", package: "needletail-logger"),
                .product(name: "Benchmark", package: "benchmark"),
            ],
            path: "Benchmarks/SessionBenchmarks",
            plugins: [.plugin(name: "BenchmarkPlugin", package: "benchmark")]
        ),
    ]
)
