# Panduan Penggunaan Qrypton (Bahasa Indonesia)

**Bahasa:** [[English|Home]] | **Bahasa Indonesia**

Selamat datang di panduan lengkap **[Qrypton](https://github.com/code-alchemica/qrypton)** — library kriptografi **Hybrid Post-Quantum Zero-Trust** berbasis Rust (`#![forbid(unsafe_code)]`) yang menggabungkan algoritma klasik teruji dengan standar final **NIST PQC (FIPS 203 ML-KEM-1024, FIPS 204 ML-DSA-87, FIPS 205 SLH-DSA)** serta mendukung **10 bahasa pemrograman**.

---

## 1. Memilih API Qrypton yang Tepat

| Kebutuhan | API yang Direkomendasikan | Suite ID |
| :--- | :--- | :---: |
| **Enkripsi + tanda tangan terotentikasi** (rekomendasi utama untuk API/vault/RPC) | `seal_authenticated` / `open_authenticated` | `0x0002` |
| **Enkripsi anonim ke kunci publik penerima** | `seal` / `open` | `0x0001` |
| **Enkripsi file / backup besar secara streaming** (RAM konstan, anti-truncation) | `seal_stream` / `open_stream` | `0x0003` |
| **Sesi komunikasi dua arah dengan PFS & Post-Compromise Security** | `QryptonSession` (`initiate` / `respond` / `encrypt_message` / `ratchet_send`) | `0x0004` |
| **Tanda tangan firmware / Root CA jangka panjang** (murni berbasis hash) | `qrypton::sig::root::SlhDsa256f*` / `SlhDsa256s*` | FIPS 205 |

---

## 2. Instalasi

### A. Rust (`Cargo.toml`)

```toml
[dependencies]
qrypton = { git = "https://github.com/code-alchemica/qrypton.git", tag = "v0.1.0", features = ["slh-dsa", "hardening"] }
```

### B. Bahasa Non-Rust (Unduh Biner Resmi `v0.1.0` + Verifikasi SHA-256)

```bash
curl -fsSLO https://github.com/code-alchemica/qrypton/releases/download/v0.1.0/qrypton-0.1.0-aarch64-apple-darwin.tar.gz
curl -fsSLO https://github.com/code-alchemica/qrypton/releases/download/v0.1.0/SHA256SUMS.txt
grep qrypton-0.1.0-aarch64-apple-darwin.tar.gz SHA256SUMS.txt | shasum -a 256 -c -
tar -xzf qrypton-0.1.0-aarch64-apple-darwin.tar.gz
```

Atau bangun dari source pada Linux/macOS/Windows:
```bash
git clone https://github.com/code-alchemica/qrypton.git
cd qrypton
cargo build --release --locked -p qrypton-ffi
```

---

## 3. Contoh Cepat Rust

### Amplop Terotentikasi (Verify-then-Decrypt — Suite `0x0002`)

```rust
use qrypton::{QryptonRng, Result, harden_process, kem, open_authenticated, seal_authenticated, sig};

fn main() -> Result<()> {
    harden_process()?; // RLIMIT_CORE = 0 (nonaktifkan core dump)
    let mut rng = QryptonRng::new()?; // CSPRNG kernel + SP 800-90B health test

    let (bob_sk, bob_pk) = kem::generate_keypair(&mut rng)?;
    let (alice_sk, alice_vk) = sig::generate_keypair(&mut rng)?;

    let aad = b"service=vault;env=prod";
    let envelope = seal_authenticated(&alice_sk, &bob_pk, b"data rahasia produksi", aad, &mut rng)?;
    let plaintext = open_authenticated(&alice_vk, &bob_sk, &envelope, aad)?;

    assert_eq!(plaintext.as_slice(), b"data rahasia produksi");
    Ok(()) // Seluruh kunci rahasia & plaintext otomatis di-zeroize saat keluar scope
}
```

### Enkripsi File Streaming (`seal_stream` / `open_stream`)

```rust
use qrypton::aead::DEFAULT_CHUNK_SIZE;
use qrypton::{QryptonRng, Result, kem, open_stream, seal_stream};
use std::fs::File;

fn backup_file(rng: &mut QryptonRng) -> Result<()> {
    let (sk, pk) = kem::generate_keypair(rng)?;
    let aad = b"backup-harian.tar.zst";

    seal_stream(&pk, aad, DEFAULT_CHUNK_SIZE, rng, &mut File::open("data.tar.zst")?, &mut File::create("data.qrypton")?)?;
    open_stream(&sk, aad, &mut File::open("data.qrypton")?, &mut File::create("data.restored.tar.zst")?)?;
    Ok(())
}
```

### Sesi PQ Double Ratchet (`QryptonSession`)

```rust
use qrypton::{HandshakeInit, HandshakeResponse, QryptonRng, QryptonSession, Result, kem};

fn chat_pfs_pcs(rng: &mut QryptonRng) -> Result<()> {
    let (bob_sk, bob_pk) = kem::generate_keypair(rng)?;
    let (pending, init) = QryptonSession::initiate(&bob_pk, b"chat-v1", rng)?;
    let (mut bob, resp) = QryptonSession::respond(&bob_sk, &HandshakeInit::from_bytes(&init.to_bytes())?, b"chat-v1", rng)?;
    let mut alice = pending.finish(&HandshakeResponse::from_bytes(&resp.to_bytes())?)?;

    // Symmetric ratchet per pesan (PFS)
    let m0 = alice.encrypt_message(b"halo bob", b"aad")?;
    assert_eq!(bob.decrypt_message(&m0, b"aad")?.as_slice(), b"halo bob");

    // PQ KEM ratchet penuh (rotasi X25519 + ML-KEM-1024 untuk PCS)
    let m1 = bob.ratchet_send(b"rotasi kunci epoch 1", b"aad", rng)?;
    assert_eq!(alice.decrypt_message(&m1, b"aad")?.as_slice(), b"rotasi kunci epoch 1");
    Ok(())
}
```

---

## 4. Contoh Cepat Bahasa Lain (Python, Go, Node.js)

### Python 3 (`ctypes`, 0 dependensi)

```python
import qrypton

qrypton.harden_process()
with qrypton.Rng() as rng, qrypton.KemSecretKey.generate(rng) as bob, qrypton.SigningKey.generate(rng) as alice:
    env = qrypton.seal_authenticated(alice, bob.public_key, b"halo dari Python", b"aad", rng)
    pt = qrypton.open_authenticated(alice.verifying_key, bob, env, b"aad")
    assert pt == b"halo dari Python"
```

### Go (`cgo`)

```go
rng, _ := qrypton.NewRng(); defer rng.Close()
bob, _ := qrypton.GenerateKemKeypair(rng); defer bob.Close()
alice, _ := qrypton.GenerateSigningKeypair(rng); defer alice.Close()

env, _ := qrypton.SealAuthenticated(alice, bob.PublicKey(), []byte("halo dari Go"), []byte("aad"), rng)
pt, _ := qrypton.OpenAuthenticated(alice.VerifyingKey(), bob, env, []byte("aad"))
defer qrypton.SecureZero(pt)
```

### Node.js / TypeScript (Native N-API)

```ts
using rng = new Rng();
using bob = KemSecretKey.generate(rng);
using alice = SigningKey.generate(rng);

const env = sealAuthenticated(alice, bob.publicKey, Buffer.from("halo dari Node"), Buffer.from("aad"), rng);
const pt = openAuthenticated(alice.verifyingKey, bob, env, Buffer.from("aad"));
secureZero(pt);
```

Untuk panduan lengkap **C11, C++20, Java, Swift 6, C#/.NET, dan Ruby**, buka halaman **[[Multi-Language Bindings|Multi-Language-Bindings]]** serta repositori benchmark & demo **[`fabrianivan/qrypton-demo`](https://github.com/fabrianivan/qrypton-demo)**.
