# Rust Usage Guide

**Language:** **English** | [Bahasa Indonesia](https://github.com/code-alchemica/qrypton/wiki/Panduan-Bahasa-Indonesia)

Every function in Qrypton returns `qrypton::Result<T>` (`Result<T, QryptonError>`) with **zero panics** on untrusted network input. Always initialize process hardening once at startup and keep a single `QryptonRng` per thread.

---

## 1. Process Hardening & CSPRNG Initialization

```rust
use qrypton::{QryptonRng, Result, harden_process};

fn init() -> Result<QryptonRng> {
    let report = harden_process()?; // Disables core dumps when compiled with `rlimit`/`hardening`
    println!("core dumps disabled: {}", report.core_dumps_disabled);

    // Runs NIST SP 800-90B start-up RCT & APT health tests over 1,024 kernel bytes.
    let rng = QryptonRng::new()?;
    Ok(rng)
}
```

---

## 2. Authenticated Signcrypted Envelope (Recommended Default — Suite `0x0002`)

Combines **X25519 + ML-KEM-1024** key encapsulation, **CMT-4 Key-Committing XChaCha20-Poly1305**, and **Ed25519 + ML-DSA-87** Encrypt-then-Sign with full header, sender, and recipient binding (`Verify-then-Decrypt`):

```rust
use qrypton::{QryptonRng, Result, kem, open_authenticated, seal_authenticated, sig};

fn vault_example(rng: &mut QryptonRng) -> Result<()> {
    let (recipient_sk, recipient_pk) = kem::generate_keypair(rng)?;
    let (sender_sk, sender_vk) = sig::generate_keypair(rng)?;

    let aad = b"service=payments;env=prod;version=1";
    let secret = b"wire-transfer-secret-payload";

    let wire: Vec<u8> = seal_authenticated(&sender_sk, &recipient_pk, secret, aad, rng)?;

    // Verifies both Ed25519 AND ML-DSA-87 BEFORE touching `recipient_sk`
    let plaintext = open_authenticated(&sender_vk, &recipient_sk, &wire, aad)?;
    assert_eq!(plaintext.as_slice(), secret);
    Ok(()) // `plaintext`, `recipient_sk`, and `sender_sk` are deterministically wiped on Drop
}
```

For anonymous senders (confidentiality without sender identity), use `qrypton::seal` and `qrypton::open` (Suite `0x0001`).

---

## 3. Large-File / Stream Encryption (STREAM — Suite `0x0003`)

Encrypts arbitrarily large files with **constant memory**, automatic **per-chunk forward-secure re-keying**, and defense against **truncation, reordering, replay, and trailing bytes**:

```rust
use qrypton::aead::DEFAULT_CHUNK_SIZE;
use qrypton::{QryptonRng, Result, kem, open_stream, seal_stream};
use std::fs::File;

fn encrypt_and_decrypt_file(rng: &mut QryptonRng) -> Result<()> {
    let (sk, pk) = kem::generate_keypair(rng)?;
    let aad = b"backup-2026-12-04.tar.zst";

    let mut input = File::open("backup.tar.zst")?;
    let mut encrypted = File::create("backup.tar.zst.qrypton")?;
    seal_stream(&pk, aad, DEFAULT_CHUNK_SIZE, rng, &mut input, &mut encrypted)?;

    let mut encrypted_in = File::open("backup.tar.zst.qrypton")?;
    let mut restored = File::create("backup.restored.tar.zst")?;
    open_stream(&sk, aad, &mut encrypted_in, &mut restored)?;
    Ok(())
}
```

---

## 4. Post-Quantum Double Ratchet Session (`QryptonSession` — PFS + PCS)

Provides **Ephemeral-Ephemeral** hybrid handshakes, per-message forward secrecy (`encrypt_message`), and on-demand **X25519 + ML-KEM-1024** post-compromise healing (`ratchet_send`):

```rust
use qrypton::{HandshakeInit, HandshakeResponse, QryptonRng, QryptonSession, Result, kem};

fn ratchet_session(rng: &mut QryptonRng) -> Result<()> {
    let (bob_sk, bob_pk) = kem::generate_keypair(rng)?;
    let ctx = b"mesh-session-v1";

    // 1. Handshake
    let (pending_alice, init) = QryptonSession::initiate(&bob_pk, ctx, rng)?;
    let (mut bob, resp) = QryptonSession::respond(
        &bob_sk,
        &HandshakeInit::from_bytes(&init.to_bytes())?,
        ctx,
        rng,
    )?;
    let mut alice = pending_alice.finish(&HandshakeResponse::from_bytes(&resp.to_bytes())?)?;
    assert_eq!(alice.session_id(), bob.session_id());

    // 2. Per-message symmetric ratchet (PFS — replays immediately fail)
    let frame0 = alice.encrypt_message(b"hello bob", b"ch0")?;
    assert_eq!(bob.decrypt_message(&frame0, b"ch0")?.as_slice(), b"hello bob");

    // 3. Full PQ KEM Ratchet Step (PCS — rotates X25519 + ML-KEM-1024 keys)
    let frame1 = bob.ratchet_send(b"rotated to epoch 1", b"ch0", rng)?;
    assert_eq!(alice.decrypt_message(&frame1, b"ch0")?.as_slice(), b"rotated to epoch 1");
    assert_eq!(alice.epoch(), 1);
    Ok(())
}
```

---

## 5. Direct Key-Committing AEAD (Compile-Time Single-Use Nonce)

`QryptonNonce` intentionally implements neither `Clone` nor `Copy` and is **moved** into `aead::encrypt`, making nonce reuse a compile-time error:

```rust
use qrypton::aead;
use qrypton::{QryptonAeadKey, QryptonNonce, QryptonRng, Result};

fn aead_example(rng: &mut QryptonRng) -> Result<()> {
    let key = QryptonAeadKey::generate(rng)?;
    let nonce = QryptonNonce::generate(rng)?;
    let ct = aead::encrypt(&key, nonce, b"secret record", b"row-id=42")?;
    // `nonce` was consumed above — attempting to reuse it will not compile!

    let pt = aead::decrypt(&key, &ct, b"row-id=42")?;
    assert_eq!(pt.as_slice(), b"secret record");
    Ok(())
}
```

---

## 6. Long-Term Root of Trust (`FIPS 205 SLH-DSA`, `--features slh-dsa`)

Use stateless hash-based signatures (zero lattice or elliptic-curve assumptions) for firmware images and offline Root CA certificates:

```rust
#[cfg(feature = "slh-dsa")]
fn root_signing(rng: &mut qrypton::QryptonRng) -> qrypton::Result<()> {
    use qrypton::sig::root::{SlhDsa256fSigningKey, SlhDsa256sSigningKey};

    // Fast signing (49,856 B sig) — CI/CD firmware pipelines
    let fw_sk = SlhDsa256fSigningKey::generate(rng)?;
    let fw_sig = fw_sk.sign(b"firmware-v1.0.0", b"firmware", rng)?;
    fw_sk.verifying_key().verify(b"firmware-v1.0.0", b"firmware", &fw_sig)?;

    // Compact signatures (29,792 B sig) — offline Root CA / KSK
    let ca_sk = SlhDsa256sSigningKey::generate(rng)?;
    let ca_sig = ca_sk.sign(b"intermediate-pub-key", b"root-ca", rng)?;
    ca_sk.verifying_key().verify(b"intermediate-pub-key", b"root-ca", &ca_sig)?;
    Ok(())
}
```

---

## 7. Key Persistence (KMS/HSM Seed Export) & Page-Locked Memory

```rust
use qrypton::{QryptonRng, QryptonSecretKey, Result, kem};

fn seed_roundtrip(rng: &mut QryptonRng) -> Result<()> {
    let (sk, pk) = kem::generate_keypair(rng)?;
    let seed = sk.export_seed()?; // Zeroizing<[u8; 96]> — encrypt with KMS/HSM before storing!
    let restored = QryptonSecretKey::from_seed(&seed)?;
    assert_eq!(pk, *restored.public_key());
    Ok(())
}
```

When compiled with `--features region`, wrap sensitive raw secrets in `qrypton::LockedSecret<32>` to pin memory pages in physical RAM (`mlock` / `VirtualLock`) and deterministically wipe them *before* unlocking on `Drop`.

---

## 8. Password-Based Encryption & Database Password Auth

Never feed raw passwords directly into SHA-3 or HKDF. Combine **Argon2id (64 MiB, `t=3`, `p=1`)** with `QryptonAeadKey` for encrypted key backups (PBE) and HSM-peppered database password storage with `user_id` bound in AAD.

See the complete guide (Rust + multi-language examples & offline pepper rotation) in **[Password Security Guide](https://github.com/code-alchemica/qrypton/wiki/Password-Security-Guide)**, or run [`examples/06_password_vault_and_auth.rs`](https://github.com/fabrianivan/qrypton-demo/blob/main/examples/06_password_vault_and_auth.rs) in [`fabrianivan/qrypton-demo`](https://github.com/fabrianivan/qrypton-demo).
