# Qrypton Wiki — How-To Documentation

**Language:** **English** | [[Bahasa Indonesia|Panduan-Bahasa-Indonesia]]

Welcome to the official documentation wiki for **[Qrypton](https://github.com/code-alchemica/qrypton)** — a zero-trust, memory-safe **Hybrid Post-Quantum Cryptography** library combining classical Curve25519 cryptography with final **NIST PQC standards (FIPS 203 ML-KEM-1024, FIPS 204 ML-DSA-87, FIPS 205 SLH-DSA)**, **CMT-4 Key-Committing XChaCha20-Poly1305**, **STREAM chunked encryption**, and a **Post-Quantum Double Ratchet**.

---

## Documentation Map

| Guide | What You'll Learn |
| :--- | :--- |
| **[[Getting Started|Getting-Started]]** | Adding Qrypton to Rust, downloading SHA-256-verified `libqrypton_ffi` release binaries, Cargo feature flags, and building from source. |
| **[[Rust Usage Guide|Rust-Usage-Guide]]** | Complete runnable examples for Envelopes (`seal` / `seal_authenticated`), Hybrid KEM, Hybrid Signatures, SLH-DSA Root of Trust, CMT-4 AEAD, STREAM files, PQ Double Ratchet, and `LockedSecret` / `harden_process()`. |
| **[[Multi-Language Bindings|Multi-Language-Bindings]]** | How to use Qrypton in **C11, C++20, Python 3, Go, Node.js/TypeScript, Java, Swift 6, C#/.NET, and Ruby** — including cross-language interoperability. |
| **[[Password Security Guide|Password-Security-Guide]]** | Password-Based Encryption (Argon2id/scrypt + CMT-4 AEAD), encrypted Qrypton key backups, and database password auth with HSM pepper-at-rest & offline rotation across languages. |
| **[[Wire Format & Security Model|Wire-Format-and-Security-Model]]** | Exact `"QRYP"` binary framing layout, Cipher Suite IDs (`0x0001`..`0x0004`), C ABI `QryptonStatus` codes, threat mitigations, and production key rotation. |
| **[[Panduan Bahasa Indonesia|Panduan-Bahasa-Indonesia]]** | Panduan lengkap instalasi, penggunaan Rust & multi-bahasa, serta hardening produksi dalam Bahasa Indonesia. |

---

## Choosing the Right Qrypton API

| Use Case | Recommended API | Suite ID |
| :--- | :--- | :---: |
| **Encrypt a message/secret to a recipient's public key** (anonymous sender) | `seal` / `open` | `0x0001` |
| **Sign + encrypt with sender authenticity & recipient binding** (recommended default for RPCs/vaults) | `seal_authenticated` / `open_authenticated` | `0x0002` |
| **Encrypt large files / backups / streams** (anti-truncation, anti-reorder, constant RAM) | `seal_stream` / `open_stream` | `0x0003` |
| **Interactive bidirectional sessions with PFS + Post-Compromise Security** | `QryptonSession` (`initiate` / `respond` / `encrypt_message` / `ratchet_send`) | `0x0004` |
| **Sign firmware, release binaries, or offline Root CAs** (pure hash-based) | `qrypton::sig::root::SlhDsa256f*` / `SlhDsa256s*` | FIPS 205 |
| **Encrypt with a user password or store DB password hashes** | Argon2id / scrypt + `QryptonAeadKey` ([Password Security Guide](Password-Security-Guide)) | CMT-4 AEAD |

---

## Live Benchmarks & Red-Team Demos

Explore real release benchmarks, scatter-dot charts, 10-language FFI measurements, and 12 live attack simulations in **[`fabrianivan/qrypton-demo`](https://github.com/fabrianivan/qrypton-demo)**.
