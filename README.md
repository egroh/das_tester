<div align="center">
  <img src="assets/logo.png" alt="DAS Tester Logo" width="200">
</div>

A high-performance benchmarking tool for Data Availability Sampling (DAS) schemes, supporting KZG (Rust & Icicle), FRI, and STIR.

## Features

- 📊 **Benchmarking** – Measure generation and verification times for different DAS schemes.
- 📈 **Metrics** – Collect detailed metrics including proof sizes and transmission times.
- 🔄 **1D & 2D Support** – Benchmark schemes in both 1D (Proto-Danksharding) and 2D (Full Danksharding) configurations.
- 🛡️ **Transparent & Trusted** – Compare trusted setup (KZG) vs transparent (FRI/STIR) schemes.
- 💾 **CSV Output** – Export results to CSV for easy analysis.
- 🧩 **Modular Design** – Easily add new schemes by implementing the `DASScheme` trait.
- ⚡ **High Performance** – Optimized Rust implementations with optional GPU acceleration.

## Supported Schemes

- 🟢 **KZG (Proto-Danksharding / EIP-4844)**
    - Rust implementation ([`rust-kzg-blst`](https://github.com/grandinetech/rust-kzg))
- 🔵 **KZG (PeerDAS / EIP-7594)**
    - Ethereum implementation ([`rust-eth-kzg`](https://github.com/crate-crypto/rust-eth-kzg))
- 🟣 **KZG (Full Danksharding)**
    - GPU-accelerated 2D implementation ([`fast-danksharding`](https://github.com/ingonyama-zk/fast-danksharding))
- 🟠 **FRI**
    - Standard FRI DAS ([`stir`](https://github.com/WizardOfMenlo/stir/))
    - Row-based FRI DAS ([`stir`](https://github.com/WizardOfMenlo/stir/))
- 🟤 **STIR**
    - STIR DAS ([`stir`](https://github.com/WizardOfMenlo/stir/))

## Prerequisites

- **Rust**: Latest stable or nightly (recommended).
- **CUDA** (Optional): For GPU acceleration with Icicle.

## Installation

```bash
# Clone the repository
git clone https://github.com/egroh/das_tester.git
cd das_tester

# Build in release mode
cargo build --release
```

## Usage

To run the benchmarks:

```bash
cargo run --release
```

The results will be saved in the `results/` directory (relative to the execution path).

## Testing

Run the test suite:

```bash
cargo test
```
