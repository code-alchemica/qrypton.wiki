# Getting Started

**Language:** **English** | [Bahasa Indonesia](https://github.com/code-alchemica/qrypton/wiki/Panduan-Bahasa-Indonesia)

---

## 1. Using Qrypton in Rust

Add `qrypton` to your `Cargo.toml` pinned to the official release tag:

```toml
[dependencies]
qrypton = { git = "https://github.com/code-alchemica/qrypton.git", tag = "v0.1.0" }
```

### Optional Cargo Features

| Feature | Description |
| :--- | :--- |
| *(default)* | Pure Rust `#![forbid(unsafe_code)]`: X25519 + ML-KEM-1024, Ed25519 + ML-DSA-87, CMT-4 XChaCha20-Poly1305, STREAM, PQ Double Ratchet, SP 800-90B CSPRNG, `ZeroizeOnDrop`. |
| `slh-dsa` | Enables FIPS 205 `SLH-DSA-SHAKE-256f` & `SLH-DSA-SHAKE-256s` stateless hash-based Root of Trust signatures (`qrypton::sig::root`). |
| `region` | Enables `LockedSecret<N>` backed by `mlock(2)` / `VirtualLock` page-pinned RAM. |
| `rlimit` | Enables `disable_core_dumps()` (`RLIMIT_CORE = 0`) via `harden_process()`. |
| `hw-rng` | Mixes x86_64 `RDSEED` hardware entropy alongside OS kernel entropy inside SHAKE256 (never trusted alone). |
| `hardening` | Convenience bundle enabling `region` + `rlimit` + `hw-rng`. |

Example with all production features enabled:

```toml
[dependencies]
qrypton = { git = "https://github.com/code-alchemica/qrypton.git", tag = "v0.1.0", features = ["slh-dsa", "hardening"] }
```

---

## 2. Using Prebuilt Native Binaries (`libqrypton_ffi`) for Non-Rust Languages

For **macOS Apple Silicon (`aarch64-apple-darwin`)**, download the official `v0.1.0` release artifact and **always verify its SHA-256 digest** before loading *(on Linux or Windows, build `libqrypton_ffi` from source in Section 3)*:

```bash
curl -fsSLO https://github.com/code-alchemica/qrypton/releases/download/v0.1.0/qrypton-0.1.0-aarch64-apple-darwin.tar.gz
curl -fsSLO https://github.com/code-alchemica/qrypton/releases/download/v0.1.0/SHA256SUMS.txt

# Verify checksum
grep qrypton-0.1.0-aarch64-apple-darwin.tar.gz SHA256SUMS.txt | shasum -a 256 -c -

# Extract shared/static libraries and C/C++ headers
tar -xzf qrypton-0.1.0-aarch64-apple-darwin.tar.gz
```

Contents of the extracted bundle:
- `lib/libqrypton_ffi.dylib` — Shared library for Python, Ruby, C#, Swift, Node.js, Java, Go, C/C++
- `lib/libqrypton_ffi.a` — Static archive for statically linked C/C++/Go/Swift binaries
- `include/qrypton.h` — C11 ABI header
- `include/qrypton.hpp` — Header-only C++20 RAII wrapper

---

## 3. Building From Source (Linux / macOS / Windows)

Prerequisites: **Rust 1.85+** (`rustup`).

```bash
git clone https://github.com/code-alchemica/qrypton.git
cd qrypton

# Run core Rust tests (default & all features)
cargo test
cargo test --all-features

# Build release C ABI shared & static library (`target/release/libqrypton_ffi.*`)
cargo build --release --locked -p qrypton-ffi

# Optional: verify all 10 language bindings + live cross-language interop
./scripts/verify_all_bindings.sh
```

---

## Next Steps

- **[How to Use in Rust](https://github.com/code-alchemica/qrypton/wiki/Rust-Usage-Guide)** — Envelopes, STREAM, PQ Double Ratchet, AEAD, SLH-DSA, and `LockedSecret`
- **[How to Use in Other Languages](https://github.com/code-alchemica/qrypton/wiki/How-to-Use-in-Other-Languages)** — Python 3, Node.js/TypeScript, Go, Java, C#/.NET, Swift 6, Ruby, C++20, and C11
- **[How to Use for Passwords](https://github.com/code-alchemica/qrypton/wiki/Password-Security-Guide)** — Argon2id/scrypt PBE vaults & peppered database password auth
- **[Wire Format & Security Model](https://github.com/code-alchemica/qrypton/wiki/Wire-Format-and-Security-Model)** — `"QRYP"` binary wire format, error codes, and key rotation
