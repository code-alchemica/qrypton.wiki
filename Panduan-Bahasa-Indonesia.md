# Panduan Penggunaan Qrypton (Bahasa Indonesia)

**Bahasa:** [English](https://github.com/code-alchemica/qrypton/wiki/Home) | **Bahasa Indonesia**

Selamat datang di panduan lengkap **[Qrypton](https://github.com/code-alchemica/qrypton)** — library kriptografi **Hybrid Post-Quantum Zero-Trust** berbasis Rust (`#![forbid(unsafe_code)]`) yang menggabungkan algoritma klasik teruji dengan standar final **NIST PQC (FIPS 203 ML-KEM-1024, FIPS 204 ML-DSA-87, FIPS 205 SLH-DSA)** serta mendukung **10 bahasa pemrograman**.

---

## 1. Memilih API Qrypton yang Tepat

| Kebutuhan | API yang Direkomendasikan | Suite ID |
| :--- | :--- | :---: |
| **Enkripsi + tanda tangan terotentikasi** (rekomendasi utama untuk API/vault/RPC) | `seal_authenticated` / `open_authenticated` | `0x0002` |
| **Enkripsi anonim ke kunci publik penerima** | `seal` / `open` | `0x0001` |
| **Enkripsi file / backup besar secara streaming** (RAM konstan, anti-truncation) | `seal_stream` / `seal_file` (anonim) & `seal_stream_authenticated` / `seal_file_authenticated` (terotentikasi) | `0x0003` / `0x0005` |
| **Sesi komunikasi dua arah dengan PFS & Post-Compromise Security** | `QryptonSession` (`initiate` / `initiate_authenticated` / `respond*` / `encrypt_message` / `ratchet_send`) | `0x0004` |
| **Tanda tangan firmware / Root CA jangka panjang** (murni berbasis hash — tersedia di semua 10 bahasa) | `SlhDsa256f*` / `SlhDsa256s*` | FIPS 205 |
| **Derivasi kunci zeroizing & enkripsi file simetris RAM konstan** | `hkdf_sha3_512` & `AeadKey` (`encrypt`/`decrypt`/`encrypt_file`/`decrypt_file`) | RFC 5869 / CMT-4 |
| **Enkripsi berbasis password (PBE) & simpan hash password DB dengan pepper** | Argon2id / scrypt + `QryptonAeadKey` ([Password Security Guide](https://github.com/code-alchemica/qrypton/wiki/Password-Security-Guide)) | CMT-4 AEAD |

---

## 2. Instalasi

### A. Rust (`Cargo.toml`)

```toml
[dependencies]
qrypton = { git = "https://github.com/code-alchemica/qrypton.git", tag = "v0.1.0", features = ["slh-dsa", "hardening"] }
```

### B. Bahasa Non-Rust (Unduh Biner Resmi `v0.1.0` + Verifikasi SHA-256)

Untuk **macOS Apple Silicon (`aarch64-apple-darwin`)**:
```bash
curl -fsSLO https://github.com/code-alchemica/qrypton/releases/download/v0.1.0/qrypton-0.1.0-aarch64-apple-darwin.tar.gz
curl -fsSLO https://github.com/code-alchemica/qrypton/releases/download/v0.1.0/SHA256SUMS.txt
grep qrypton-0.1.0-aarch64-apple-darwin.tar.gz SHA256SUMS.txt | shasum -a 256 -c -
tar -xzf qrypton-0.1.0-aarch64-apple-darwin.tar.gz
```

Atau bangun dari source pada **Linux / macOS / Windows** (Rust 1.85+):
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
import qrypton "github.com/code-alchemica/qrypton/bindings/go"

rng, _ := qrypton.NewRng(); defer rng.Close()
bob, _ := qrypton.GenerateKemKeypair(rng); defer bob.Close()
alice, _ := qrypton.GenerateSigningKeypair(rng); defer alice.Close()

env, _ := qrypton.SealAuthenticated(alice, bob.PublicKey(), []byte("halo dari Go"), []byte("aad"), rng)
pt, _ := qrypton.OpenAuthenticated(alice.VerifyingKey(), bob, env, []byte("aad"))
defer qrypton.SecureZero(pt)
```

### Node.js / TypeScript (Native N-API — Node 18+)

```js
import { Rng, KemSecretKey, SigningKey, sealAuthenticated, openAuthenticated, secureZero } from "./bindings/node/index.mjs";

const rng = new Rng();
const bob = KemSecretKey.generate(rng);
const alice = SigningKey.generate(rng);
try {
  const env = sealAuthenticated(alice, bob.publicKey, Buffer.from("halo dari Node"), Buffer.from("aad"), rng);
  const pt = openAuthenticated(alice.verifyingKey, bob, env, Buffer.from("aad"));
  secureZero(pt);
} finally {
  alice.close(); bob.close(); rng.close();
}
```

Untuk panduan lengkap **Python 3, Node.js/TypeScript, Go, Java, C#/.NET, Swift 6, Ruby, C++20, dan C11**, buka halaman **[How to Use in Other Languages](https://github.com/code-alchemica/qrypton/wiki/How-to-Use-in-Other-Languages)** serta repositori benchmark & demo **[`fabrianivan/qrypton-demo`](https://github.com/fabrianivan/qrypton-demo)**.

---

## 5. Keamanan Password (Argon2id + Qrypton CMT-4 AEAD)

Password manusia memiliki entropi rendah — **jangan pernah** meng-hash password secara langsung dengan SHA-3 atau HKDF untuk membuat kunci Qrypton. Selalu gabungkan KDF *memory-hard* (**Argon2id** 64 MiB / `t=3` / `p=1`, atau **`scrypt`** stdlib pada Python/Node.js) dengan **Qrypton CMT-4 AEAD**.

### A. Pola 1 — Password-Based Encryption (Backup Seed / Vault Terenkripsi)
1. Buat `salt` acak 32 byte dari `QryptonRng`.
2. Susun header `QPBE || m_kib || t_cost || p_lanes || salt` dan ikatkan bersama konteks aplikasi ke dalam **AAD** (mencegah serangan *KDF parameter downgrade* & *cross-context replay*).
3. Turunkan kunci 32 byte menggunakan **Argon2id**, bungkus dengan `QryptonAeadKey::from_bytes`, lalu enkripsi data (misalnya backup seed 96 byte `QryptonSecretKey`).
4. Saat dekripsi, wajib cek batas minimum parameter KDF (`m_kib >= 16384`, `t_cost >= 2`) sebelum menjalankan Argon2id, dan langsung *zeroize* password & kunci sementara.

### B. Pola 2 — Penyimpanan Password Database dengan Pepper Server Qrypton
1. Hash password user dengan **Argon2id** (salt unik 16 byte per user) menghasilkan string PHC.
2. Enkripsi string PHC tersebut memakai `pepper_key: QryptonAeadKey` (yang disimpan di HSM/KMS, **bukan** di database) dengan `AAD = "qrypton-pwd-hash-v1|user=<user_id>"`.
3. **Keunggulan keamanan:**
   - Kebocoran dump database tidak dapat di-crack secara offline dengan GPU tanpa `pepper_key`.
   - Menukar hash antar akun (`user_A` → `user_B`) otomatis ditolak (`AuthenticationFailed`) karena `user_id` terikat di AAD.
   - **Rotasi pepper offline tanpa tahu password user:** cukup dekripsi dengan `pepper_v1` dan enkripsi ulang dengan `pepper_v2` di background job!

### Contoh Cepat Python 3 (`hashlib.scrypt` + `qrypton.AeadKey`)

```python
import hashlib, hmac, qrypton

def simpan_password(pepper: qrypton.AeadKey, user_id: str, password: bytes, rng: qrypton.Rng) -> bytes:
    salt = rng.random_bytes(16)
    dk = hashlib.scrypt(password, salt=salt, n=2**15, r=8, p=1, maxmem=64 * 1024 * 1024, dklen=32)
    record = f"scrypt$32768$8$1${salt.hex()}${dk.hex()}".encode("ascii")
    return pepper.encrypt(record, f"qrypton-pwd-v1|user={user_id}".encode(), rng)

def verifikasi_password(pepper: qrypton.AeadKey, user_id: str, kandidat: bytes, blob: bytes) -> bool:
    record = pepper.decrypt(blob, f"qrypton-pwd-v1|user={user_id}".encode()).decode("ascii")
    _, n, r, p, salt_hex, dk_hex = record.split("$")
    calc = hashlib.scrypt(kandidat, salt=bytes.fromhex(salt_hex), n=int(n), r=int(r), p=int(p), maxmem=128 * 1024 * 1024, dklen=32)
    return hmac.compare_digest(calc, bytes.fromhex(dk_hex))
```

Untuk contoh lengkap **Rust, Python 3, Node.js/TypeScript, Go, C#/.NET, Java, C++20, C11, serta arsitektur Split-Privilege Suite `0x0002`**, buka halaman **[Password Security Guide](https://github.com/code-alchemica/qrypton/wiki/Password-Security-Guide)** atau jalankan [`examples/06_password_vault_and_auth.rs`](https://github.com/fabrianivan/qrypton-demo/blob/main/examples/06_password_vault_and_auth.rs) di [`fabrianivan/qrypton-demo`](https://github.com/fabrianivan/qrypton-demo).

---

## 6. Halaman Dokumentasi Lainnya & Lisensi

- **[Getting Started](https://github.com/code-alchemica/qrypton/wiki/Getting-Started)** · **[How to Use in Rust](https://github.com/code-alchemica/qrypton/wiki/Rust-Usage-Guide)** · **[How to Use in Other Languages](https://github.com/code-alchemica/qrypton/wiki/How-to-Use-in-Other-Languages)** · **[How to Use for Passwords](https://github.com/code-alchemica/qrypton/wiki/Password-Security-Guide)** · **[Wire Format & Security Model](https://github.com/code-alchemica/qrypton/wiki/Wire-Format-and-Security-Model)**
- **Dual-license (`Apache-2.0 OR MIT`)** — bebas pilih salah satu: **[Apache-2.0](https://github.com/code-alchemica/qrypton/blob/main/LICENSE-APACHE)** (dengan hibah paten eksplisit untuk komersial/enterprise) atau **[MIT](https://github.com/code-alchemica/qrypton/blob/main/LICENSE-MIT)** (lisensi permisif ringkas) untuk proyek *open-source* maupun komersial.
