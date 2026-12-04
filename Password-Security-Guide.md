# Password Security Guide (PBE Vaults & Peppered Database Auth)

**Language:** **English** | [Bahasa Indonesia](https://github.com/code-alchemica/qrypton/wiki/Panduan-Bahasa-Indonesia#5-keamanan-password-argon2id--qrypton-cmt-4-aead)

Human passwords have low entropy and must **never** be passed directly into a fast hash or KDF (like SHA-3 or HKDF) to derive a Qrypton encryption key. Instead, pair a **memory-hard Password KDF** (**Argon2id** per OWASP, or **`scrypt`** when restricted to language standard libraries) with **Qrypton's CMT-4 Key-Committing XChaCha20-Poly1305 AEAD** or **Suite `0x0002` Signcrypted Envelopes**.

> **Full runnable Rust demo:** See [`examples/06_password_vault_and_auth.rs`](https://github.com/fabrianivan/qrypton-demo/blob/main/examples/06_password_vault_and_auth.rs) in [`fabrianivan/qrypton-demo`](https://github.com/fabrianivan/qrypton-demo) (`cargo run --release --example 06_password_vault_and_auth`).

---

## Choosing the Right Password Architecture

| Use Case | Recommended Architecture | Key Benefits |
| :--- | :--- | :--- |
| **Encrypt local files, password-manager vaults, or Qrypton secret seed backups (`96 B` / `64 B`)** | **Pattern 1 — Password-Based Encryption (PBE):** `Argon2id` / `scrypt` + random 32 B salt → `AeadKey::from_bytes` + CMT-4 AEAD (`AAD = header \|\| context`) | Blocks offline GPU cracking, Invisible Salamanders multi-key decryption, KDF parameter downgrade attacks, and cross-context blob substitution. |
| **Store & verify user login passwords in a database** | **Pattern 2 — Server Pepper-at-Rest:** Hash password with `Argon2id` / `scrypt`, then wrap the PHC/hash record using an HSM/KMS `AeadKey` (`AAD = user_id`) | A full SQL dump is completely useless for offline GPU cracking without the HSM pepper; `AAD = user_id` blocks cross-user hash swaps; supports **instant offline pepper rotation** without knowing user passwords. |
| **Split-privilege signup vs. login microservices** (works in all 10 languages including Swift & Ruby) | **Pattern 3 — Asymmetric Post-Quantum Pepper:** Signup service wraps hashed passwords using `seal_authenticated(signup_sk, auth_enclave_pk, phc_hash, user_id, rng)` | Even if the signup API server is fully compromised, attackers still cannot unwrap existing password hashes (`auth_enclave_sk` never leaves the login enclave). |

### OWASP Memory-Hard KDF Baselines

| KDF | Recommended Parameters | Memory Cost | Notes |
| :--- | :--- | :---: | :--- |
| **Argon2id** *(preferred)* | `m = 65536 KiB` (64 MiB), `t = 3`, `p = 1`, `salt = 16–32 B`, `out = 32 B` | 64 MiB | Resistant to both GPU/ASIC cracking and cache-timing attacks. |
| **scrypt** *(stdlib fallback)* | `N = 32768` (`2^15`), `r = 8`, `p = 1`, `salt = 16–32 B`, `dklen = 32 B` | 32 MiB | Built directly into Python (`hashlib.scrypt`) and Node.js (`crypto.scryptSync`) with zero third-party packages. |

---

## Pattern 1 — Password-Based Encryption (PBE) & Encrypted Key Backup

Self-describing binary envelope format:
```text
"QPBE" (4 B) || kdf_params (12 B, big-endian) || salt (32 B) || Qrypton CMT-4 AEAD ciphertext
\____________________________ bound into AEAD AAD ____________________________/
```

Binding the header (`magic || kdf_params || salt`) + application `context` into Qrypton's **AAD** guarantees that an attacker cannot silently lower `m_kib` / `N` to force weak derivation or replay a vault blob across different contexts. Always enforce a **minimum KDF policy floor** before running the KDF on untrusted blobs.

> **Large multi-GB vaults:** Once you import the Argon2id/`scrypt`-derived 32-byte key via `AeadKey::from_bytes`, you can also stream arbitrarily large archive files in constant $O(\text{chunk\_size})$ RAM across all 10 languages using `encrypt_file` / `decrypt_file` (`qrypton_aead_encrypt_file` / `qrypton_aead_decrypt_file`), which automatically removes any partial output file on authentication failure.

### A. Rust (`argon2` + `qrypton`)

Add `argon2 = "0.5"` and `zeroize = "1.9"` alongside `qrypton` in `Cargo.toml`:

```rust
use argon2::{Algorithm, Argon2, Params, Version};
use qrypton::aead;
use qrypton::types::{QryptonAeadKey, QryptonCiphertext, QryptonNonce};
use qrypton::{QryptonError, QryptonRng, QryptonSecretKey, Result, kem};
use zeroize::Zeroizing;

const ARGON2_M_KIB: u32 = 65_536; // 64 MiB
const ARGON2_T_COST: u32 = 3;
const ARGON2_P_LANES: u32 = 1;
const PBE_SALT_LEN: usize = 32;

fn pbe_encrypt(password: &[u8], plaintext: &[u8], context: &[u8], rng: &mut QryptonRng) -> Result<Vec<u8>> {
    let salt = rng.bytes::<PBE_SALT_LEN>()?;

    let mut header = Vec::with_capacity(4 + 12 + PBE_SALT_LEN);
    header.extend_from_slice(b"QPBE");
    header.extend_from_slice(&ARGON2_M_KIB.to_be_bytes());
    header.extend_from_slice(&ARGON2_T_COST.to_be_bytes());
    header.extend_from_slice(&ARGON2_P_LANES.to_be_bytes());
    header.extend_from_slice(salt.as_slice());

    let params = Params::new(ARGON2_M_KIB, ARGON2_T_COST, ARGON2_P_LANES, Some(32))
        .map_err(|_| QryptonError::CryptoFailure)?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);

    let mut raw_key = Zeroizing::new([0u8; 32]);
    argon2
        .hash_password_into(password, salt.as_slice(), raw_key.as_mut_slice())
        .map_err(|_| QryptonError::CryptoFailure)?;
    let aead_key = QryptonAeadKey::from_bytes(*raw_key);

    let mut aad = header.clone();
    aad.extend_from_slice(context);

    let nonce = QryptonNonce::generate(rng)?;
    let ct = aead::encrypt(&aead_key, nonce, plaintext, &aad)?;

    let mut wire = header;
    wire.extend_from_slice(&ct.to_bytes());
    Ok(wire)
}

fn pbe_decrypt(password: &[u8], wire: &[u8], context: &[u8]) -> Result<qrypton::QryptonPlaintext> {
    let hdr_len = 4 + 12 + PBE_SALT_LEN;
    if wire.len() < hdr_len {
        return Err(QryptonError::InvalidLength);
    }
    let (header, ct_bytes) = wire.split_at(hdr_len);
    if &header[0..4] != b"QPBE" {
        return Err(QryptonError::InvalidEncoding);
    }
    let m_kib = u32::from_be_bytes(header[4..8].try_into().map_err(|_| QryptonError::InvalidLength)?);
    let t_cost = u32::from_be_bytes(header[8..12].try_into().map_err(|_| QryptonError::InvalidLength)?);
    let p_lanes = u32::from_be_bytes(header[12..16].try_into().map_err(|_| QryptonError::InvalidLength)?);
    let salt = &header[16..hdr_len];

    // Enforce minimum KDF policy floor to block downgrade DoS/cracking
    if m_kib < 16_384 || t_cost < 2 || p_lanes == 0 {
        return Err(QryptonError::InvalidEncoding);
    }

    let params = Params::new(m_kib, t_cost, p_lanes, Some(32))
        .map_err(|_| QryptonError::InvalidEncoding)?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);

    let mut raw_key = Zeroizing::new([0u8; 32]);
    argon2
        .hash_password_into(password, salt, raw_key.as_mut_slice())
        .map_err(|_| QryptonError::CryptoFailure)?;
    let aead_key = QryptonAeadKey::from_bytes(*raw_key);

    let mut aad = header.to_vec();
    aad.extend_from_slice(context);
    let ct = QryptonCiphertext::from_bytes(ct_bytes)?;
    aead::decrypt(&aead_key, &ct, &aad)
}
```

### B. Python 3 (Zero External Dependencies: `hashlib.scrypt` + `qrypton.AeadKey.from_bytes`)

*(For Argon2id in Python, swap `hashlib.scrypt(...)` for `argon2.low_level.hash_secret_raw(..., type=Type.ID)` from `argon2-cffi`.)*

```python
import hashlib
import struct
import qrypton

MAGIC = b"QPBE"
SCRYPT_N, SCRYPT_R, SCRYPT_P = 2**15, 8, 1  # 32 MiB memory-hard

def pbe_encrypt(password: bytes, plaintext: bytes, context: bytes, rng: qrypton.Rng) -> bytes:
    salt = rng.random_bytes(32)
    header = MAGIC + struct.pack(">III", SCRYPT_N, SCRYPT_R, SCRYPT_P) + salt
    raw_key = bytearray(
        hashlib.scrypt(password, salt=salt, n=SCRYPT_N, r=SCRYPT_R, p=SCRYPT_P, maxmem=64 * 1024 * 1024, dklen=32)
    )
    try:
        with qrypton.AeadKey.from_bytes(raw_key) as key:
            ct = key.encrypt(plaintext, header + context, rng)
    finally:
        qrypton.secure_zero(raw_key)
    return header + ct

def pbe_decrypt(password: bytes, wire: bytes, context: bytes) -> bytes:
    hdr_len = 4 + 12 + 32
    if len(wire) < hdr_len or wire[:4] != MAGIC:
        raise qrypton.QryptonError(qrypton.ERR_INVALID_ENCODING, "invalid QPBE header")
    n, r, p = struct.unpack(">III", wire[4:16])
    if n < 2**14 or r < 8 or p < 1:  # Policy floor against KDF downgrade
        raise qrypton.QryptonError(qrypton.ERR_INVALID_ENCODING, "KDF parameters below policy floor")
    header, ct = wire[:hdr_len], wire[hdr_len:]
    salt = header[16:hdr_len]
    raw_key = bytearray(
        hashlib.scrypt(password, salt=salt, n=n, r=r, p=p, maxmem=128 * 1024 * 1024, dklen=32)
    )
    try:
        with qrypton.AeadKey.from_bytes(raw_key) as key:
            return key.decrypt(ct, header + context)
    finally:
        qrypton.secure_zero(raw_key)

# Example: password-protect a 96-byte Hybrid KEM secret backup seed
qrypton.harden_process()
with qrypton.Rng() as rng, qrypton.KemSecretKey.generate(rng) as sk:
    seed = sk.export_seed()
    try:
        backup = pbe_encrypt(b"correct-horse-battery-staple", bytes(seed), b"kem-backup-v1", rng)
        restored_seed = pbe_decrypt(b"correct-horse-battery-staple", backup, b"kem-backup-v1")
        assert restored_seed == bytes(seed)
    finally:
        qrypton.secure_zero(seed)
```

### C. C++20 (`qrypton::AeadKey::from_bytes` + RAII `SecretArray` / `SecureBytes`)

Combine any C/C++ Argon2id implementation (such as `libargon2` or libsodium's `crypto_pwhash`) with Qrypton's self-zeroizing RAII wrappers:

```cpp
#include <array>
#include <span>
#include <vector>
#include "qrypton.hpp"
// #include <argon2.h>  // or <sodium.h>

std::vector<uint8_t> wrap_with_derived_key(
    const qrypton::SecretArray<qrypton::kAeadKeyLen> &derived_key, // filled by argon2id_hash_raw()
    std::span<const uint8_t> plaintext,
    std::span<const uint8_t> header_and_context,
    qrypton::Rng &rng) {
    auto key = qrypton::AeadKey::from_bytes(derived_key.span());
    return key.encrypt(plaintext, header_and_context, rng);
} // `key` and `derived_key` are deterministically wiped via volatile writes on scope exit

qrypton::SecureBytes unwrap_with_derived_key(
    const qrypton::SecretArray<qrypton::kAeadKeyLen> &derived_key,
    std::span<const uint8_t> ciphertext,
    std::span<const uint8_t> header_and_context) {
    auto key = qrypton::AeadKey::from_bytes(derived_key.span());
    return key.decrypt(ciphertext, header_and_context);
}
```

### D. C11 (`qrypton_aead_key_from_bytes` + `qrypton_secure_zero`)

```c
/* After deriving `uint8_t derived_key[32]` via argon2id_hash_raw(...) */
QryptonAeadKeyHandle *key = NULL;
QryptonStatus st = qrypton_aead_key_from_bytes(derived_key, &key);
qrypton_secure_zero(derived_key, sizeof(derived_key)); /* wipe immediately after import */
if (st == QRYPTON_OK) {
    QryptonBuffer ct = {0};
    st = qrypton_aead_encrypt(key, rng, plaintext, pt_len, aad, aad_len, &ct);
    /* store `header || ct.data[0..ct.len]` ... */
    qrypton_buffer_free(&ct);
    qrypton_aead_key_free(key);
}
```

---

## Pattern 2 — Database Password Auth with Qrypton Server Pepper-at-Rest

Instead of storing raw Argon2id/scrypt hashes directly in SQL/NoSQL tables, wrap every password hash with a **server-side Qrypton `AeadKey`** stored in an HSM / KMS (never in the database), binding `user_id` into **AAD**:

```text
DB Column `password_blob` = Qrypton_CMT4_AEAD_Encrypt(
    key       = HSM_PEPPER_KEY,
    plaintext = "$argon2id$v=19$m=65536,t=3,p=1$<salt>$<hash>",
    aad       = "qrypton-pwd-hash-v1|user=<user_id>"
)
```

**Why this outperforms traditional HMAC-pepper:**
1. **Zero offline cracking on DB leak:** Without `HSM_PEPPER_KEY`, attackers cannot even see the Argon2id salt or run GPU cracking rigs.
2. **Blocks cross-user hash swap:** Copying `admin`'s `password_blob` into an attacker's row (or vice versa) immediately fails with `AuthenticationFailed` because `user_id` is cryptographically authenticated in AAD.
3. **Instant offline pepper rotation:** Unlike `Argon2id(HMAC(pepper, password))` — which forces you to wait for every user to log in again before retiring an old pepper — Qrypton AEAD-wrapped hashes can be re-encrypted from `pepper_v1` → `pepper_v2` in a background migration job in milliseconds without ever knowing a user's password.

### A. Rust (`argon2` PHC + `QryptonAeadKey` + Offline Pepper Rotation)

```rust
use argon2::{
    Algorithm, Argon2, Params, PasswordHash, PasswordHasher, PasswordVerifier, Version,
    password_hash::SaltString,
};
use qrypton::aead;
use qrypton::types::{QryptonAeadKey, QryptonCiphertext, QryptonNonce};
use qrypton::{QryptonError, QryptonRng, Result};
use zeroize::Zeroizing;

fn store_user_password(
    pepper_key: &QryptonAeadKey,
    user_id: &str,
    password: &[u8],
    rng: &mut QryptonRng,
) -> Result<Vec<u8>> {
    let salt_raw = rng.bytes::<16>()?;
    let salt = SaltString::encode_b64(salt_raw.as_slice()).map_err(|_| QryptonError::CryptoFailure)?;
    let params = Params::new(65_536, 3, 1, Some(32)).map_err(|_| QryptonError::CryptoFailure)?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);

    let phc = Zeroizing::new(
        argon2
            .hash_password(password, &salt)
            .map_err(|_| QryptonError::CryptoFailure)?
            .to_string(),
    );

    let aad = format!("qrypton-pwd-hash-v1|user={user_id}");
    let nonce = QryptonNonce::generate(rng)?;
    let ct = aead::encrypt(pepper_key, nonce, phc.as_bytes(), aad.as_bytes())?;
    Ok(ct.to_bytes())
}

fn verify_user_password(
    pepper_key: &QryptonAeadKey,
    user_id: &str,
    candidate_password: &[u8],
    stored_record: &[u8],
) -> Result<bool> {
    let aad = format!("qrypton-pwd-hash-v1|user={user_id}");
    let ct = QryptonCiphertext::from_bytes(stored_record)?;
    let phc_pt = aead::decrypt(pepper_key, &ct, aad.as_bytes())?;
    let phc_str = core::str::from_utf8(phc_pt.as_slice()).map_err(|_| QryptonError::InvalidEncoding)?;
    let parsed = PasswordHash::new(phc_str).map_err(|_| QryptonError::InvalidEncoding)?;

    Ok(Argon2::default().verify_password(candidate_password, &parsed).is_ok())
}

fn rotate_pepper_key(
    old_pepper: &QryptonAeadKey,
    new_pepper: &QryptonAeadKey,
    user_id: &str,
    stored_record: &[u8],
    rng: &mut QryptonRng,
) -> Result<Vec<u8>> {
    let aad = format!("qrypton-pwd-hash-v1|user={user_id}");
    let ct = QryptonCiphertext::from_bytes(stored_record)?;
    let phc_pt = aead::decrypt(old_pepper, &ct, aad.as_bytes())?;
    let nonce = QryptonNonce::generate(rng)?;
    Ok(aead::encrypt(new_pepper, nonce, phc_pt.as_slice(), aad.as_bytes())?.to_bytes())
}
```

### B. Python 3 (Zero External Dependencies: `hashlib.scrypt` + `qrypton.AeadKey`)

```python
import hashlib
import hmac
import qrypton

SCRYPT_N, SCRYPT_R, SCRYPT_P = 2**15, 8, 1

def store_password(pepper: qrypton.AeadKey, user_id: str, password: bytes, rng: qrypton.Rng) -> bytes:
    salt = rng.random_bytes(16)
    dk = hashlib.scrypt(password, salt=salt, n=SCRYPT_N, r=SCRYPT_R, p=SCRYPT_P, maxmem=64 * 1024 * 1024, dklen=32)
    record = f"scrypt${SCRYPT_N}${SCRYPT_R}${SCRYPT_P}${salt.hex()}${dk.hex()}".encode("ascii")
    aad = f"qrypton-pwd-v1|user={user_id}".encode("utf-8")
    return pepper.encrypt(record, aad, rng)

def verify_password(pepper: qrypton.AeadKey, user_id: str, candidate: bytes, blob: bytes) -> bool:
    aad = f"qrypton-pwd-v1|user={user_id}".encode("utf-8")
    record = pepper.decrypt(blob, aad).decode("ascii")
    _, n_s, r_s, p_s, salt_hex, dk_hex = record.split("$")
    calc = hashlib.scrypt(
        candidate, salt=bytes.fromhex(salt_hex),
        n=int(n_s), r=int(r_s), p=int(p_s), maxmem=128 * 1024 * 1024, dklen=32,
    )
    return hmac.compare_digest(calc, bytes.fromhex(dk_hex))

def rotate_pepper(
    old_pepper: qrypton.AeadKey, new_pepper: qrypton.AeadKey, user_id: str, blob: bytes, rng: qrypton.Rng
) -> bytes:
    aad = f"qrypton-pwd-v1|user={user_id}".encode("utf-8")
    record = old_pepper.decrypt(blob, aad)
    return new_pepper.encrypt(record, aad, rng)
```

### C. Node.js / TypeScript (Zero npm Dependencies: `crypto.scryptSync` + `AeadKey`)

```ts
import crypto from "node:crypto";
import { Rng, AeadKey, secureZero } from "./bindings/node/index.mjs";

const SCRYPT_OPTS = { N: 32768, r: 8, p: 1, maxmem: 64 * 1024 * 1024 };

export function storePassword(pepper: AeadKey, userId: string, password: string, rng: Rng): Buffer {
  const salt = crypto.randomBytes(16);
  const dk = crypto.scryptSync(password, salt, 32, SCRYPT_OPTS);
  const record = Buffer.from(`scrypt$32768$8$1$${salt.toString("hex")}$${dk.toString("hex")}`, "ascii");
  const aad = Buffer.from(`qrypton-pwd-v1|user=${userId}`, "utf8");
  try {
    return pepper.encrypt(record, aad, rng);
  } finally {
    secureZero(dk);
    secureZero(record);
  }
}

export function verifyPassword(pepper: AeadKey, userId: string, candidate: string, blob: Uint8Array): boolean {
  const aad = Buffer.from(`qrypton-pwd-v1|user=${userId}`, "utf8");
  const record = pepper.decrypt(blob, aad);
  try {
    const [, n, r, p, saltHex, dkHex] = record.toString("ascii").split("$");
    const expected = Buffer.from(dkHex, "hex");
    const calc = crypto.scryptSync(candidate, Buffer.from(saltHex, "hex"), 32, {
      N: Number(n), r: Number(r), p: Number(p), maxmem: 128 * 1024 * 1024,
    });
    try {
      return crypto.timingSafeEqual(calc, expected);
    } finally {
      secureZero(calc);
      secureZero(expected);
    }
  } finally {
    secureZero(record);
  }
}

export function rotatePepper(oldPepper: AeadKey, newPepper: AeadKey, userId: string, blob: Uint8Array, rng: Rng): Buffer {
  const aad = Buffer.from(`qrypton-pwd-v1|user=${userId}`, "utf8");
  const record = oldPepper.decrypt(blob, aad);
  try {
    return newPepper.encrypt(record, aad, rng);
  } finally {
    secureZero(record);
  }
}
```

### D. Go (`golang.org/x/crypto/argon2` + `qrypton.AeadKey`)

```go
package auth

import (
	"crypto/subtle"
	"encoding/hex"
	"fmt"
	"strings"

	qrypton "github.com/code-alchemica/qrypton/bindings/go"
	"golang.org/x/crypto/argon2"
)

const (
	argonTime    uint32 = 3
	argonMemory  uint32 = 64 * 1024 // 64 MiB
	argonThreads uint8  = 1
	argonKeyLen  uint32 = 32
)

func StorePassword(pepper *qrypton.AeadKey, userID string, password []byte, rng *qrypton.Rng) ([]byte, error) {
	salt := make([]byte, 16)
	if err := rng.Fill(salt); err != nil {
		return nil, err
	}
	hash := argon2.IDKey(password, salt, argonTime, argonMemory, argonThreads, argonKeyLen)
	defer qrypton.SecureZero(hash)

	record := []byte(fmt.Sprintf("argon2id$%d$%d$%d$%s$%s",
		argonMemory, argonTime, argonThreads, hex.EncodeToString(salt), hex.EncodeToString(hash)))
	defer qrypton.SecureZero(record)

	aad := []byte("qrypton-pwd-v1|user=" + userID)
	return pepper.Encrypt(record, aad, rng)
}

func VerifyPassword(pepper *qrypton.AeadKey, userID string, candidate, blob []byte) (bool, error) {
	aad := []byte("qrypton-pwd-v1|user=" + userID)
	record, err := pepper.Decrypt(blob, aad)
	if err != nil {
		return false, err // Wrong pepper, tampered blob, or cross-user swap
	}
	defer qrypton.SecureZero(record)

	parts := strings.Split(string(record), "$")
	if len(parts) != 6 || parts[0] != "argon2id" {
		return false, qrypton.ErrInvalidEncoding
	}
	salt, err := hex.DecodeString(parts[4])
	if err != nil {
		return false, err
	}
	expected, err := hex.DecodeString(parts[5])
	if err != nil {
		return false, err
	}
	defer qrypton.SecureZero(expected)

	calc := argon2.IDKey(candidate, salt, argonTime, argonMemory, argonThreads, argonKeyLen)
	defer qrypton.SecureZero(calc)
	return subtle.ConstantTimeCompare(calc, expected) == 1, nil
}
```

### E. C# / .NET (`Rfc2898DeriveBytes` or Argon2id + `Qrypton.AeadKey`)

```csharp
using System.Security.Cryptography;
using System.Text;
using Qrypton;

static byte[] StorePassword(AeadKey pepper, string userId, string password, Rng rng)
{
    byte[] salt = RandomNumberGenerator.GetBytes(16);
    // Replace with Argon2id (e.g. Konscious.Security.Cryptography) if allowed by your dependencies
    byte[] dk = Rfc2898DeriveBytes.Pbkdf2(password, salt, 600_000, HashAlgorithmName.SHA512, 32);
    byte[] record = Encoding.ASCII.GetBytes($"pbkdf2-sha512$600000${Convert.ToHexString(salt)}${Convert.ToHexString(dk)}");
    try
    {
        return pepper.Encrypt(record, Encoding.UTF8.GetBytes($"qrypton-pwd-v1|user={userId}"), rng);
    }
    finally
    {
        QryptonCrypto.SecureZero(dk);
        QryptonCrypto.SecureZero(record);
    }
}

static bool VerifyPassword(AeadKey pepper, string userId, string candidate, byte[] blob)
{
    byte[] record = pepper.Decrypt(blob, Encoding.UTF8.GetBytes($"qrypton-pwd-v1|user={userId}"));
    try
    {
        string[] parts = Encoding.ASCII.GetString(record).Split('$');
        int iters = int.Parse(parts[1]);
        byte[] salt = Convert.FromHexString(parts[2]);
        byte[] expected = Convert.FromHexString(parts[3]);
        byte[] calc = Rfc2898DeriveBytes.Pbkdf2(candidate, salt, iters, HashAlgorithmName.SHA512, 32);
        try
        {
            return CryptographicOperations.FixedTimeEquals(calc, expected);
        }
        finally
        {
            QryptonCrypto.SecureZero(calc);
            QryptonCrypto.SecureZero(expected);
        }
    }
    finally
    {
        QryptonCrypto.SecureZero(record);
    }
}
```

### F. Java (`SecretKeyFactory` / Argon2id + `Qrypton.AeadKey`)

```java
import io.qrypton.Qrypton;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.HexFormat;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;

// Tip: For Argon2id on JVM, swap PBKDF2WithHmacSHA512 for BouncyCastle's Argon2BytesGenerator.
static byte[] storePassword(Qrypton.AeadKey pepper, String userId, char[] password, Qrypton.Rng rng) throws Exception {
    byte[] salt = new byte[16];
    new SecureRandom().nextBytes(salt);
    PBEKeySpec spec = new PBEKeySpec(password, salt, 600_000, 256);
    byte[] dk = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA512").generateSecret(spec).getEncoded();
    spec.clearPassword();
    byte[] record = ("pbkdf2-sha512$600000$" + HexFormat.of().formatHex(salt) + "$" + HexFormat.of().formatHex(dk))
            .getBytes(StandardCharsets.US_ASCII);
    try {
        return pepper.encrypt(record, ("qrypton-pwd-v1|user=" + userId).getBytes(StandardCharsets.UTF_8), rng);
    } finally {
        Qrypton.secureZero(dk);
        Qrypton.secureZero(record);
    }
}

static boolean verifyPassword(Qrypton.AeadKey pepper, String userId, char[] candidate, byte[] blob) throws Exception {
    byte[] record = pepper.decrypt(blob, ("qrypton-pwd-v1|user=" + userId).getBytes(StandardCharsets.UTF_8));
    try {
        String[] parts = new String(record, StandardCharsets.US_ASCII).split("\\$");
        byte[] salt = HexFormat.of().parseHex(parts[2]);
        byte[] expected = HexFormat.of().parseHex(parts[3]);
        PBEKeySpec spec = new PBEKeySpec(candidate, salt, Integer.parseInt(parts[1]), 256);
        byte[] calc = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA512").generateSecret(spec).getEncoded();
        spec.clearPassword();
        try {
            return MessageDigest.isEqual(calc, expected);
        } finally {
            Qrypton.secureZero(calc);
            Qrypton.secureZero(expected);
        }
    } finally {
        Qrypton.secureZero(record);
    }
}
```

---

## Pattern 3 — Split-Privilege Post-Quantum Auth (`seal_authenticated` / `open_authenticated`)

In high-security microservice architectures, separate **registration** from **login verification** using Qrypton **Suite `0x0002`** (works identically in **all 10 languages**, including **Swift 6** and **Ruby**):

1. **Signup Service** holds only `signup_sk` (signing) and `auth_enclave_pk` (public KEM key). It computes the Argon2id/scrypt hash and seals it with `seal_authenticated(signup_sk, auth_enclave_pk, phc_hash, "user=<id>", rng)`.
2. **Database** stores only the resulting `"QRYP"` envelope.
3. **Isolated Login Enclave** holds `auth_enclave_sk` and `signup_vk`. On login, it verifies the signup service's hybrid signature (`Ed25519 + ML-DSA-87`), decrypts the Argon2id/scrypt record, and verifies the user's password inside the enclave.

Even a complete compromise of **both** the Database **and** the Signup Service cannot decrypt existing user password hashes!

---

## Production Hardening Checklist for Passwords

- **Never reuse salts:** Always generate a fresh 16–32 byte random salt per password/vault using `QryptonRng` or OS CSPRNG.
- **Always zeroize intermediate buffers:** Wipe raw passwords, derived 32-byte keys, and decrypted PHC strings immediately (`Zeroizing` in Rust, `qrypton.secure_zero` / `QryptonCrypto.SecureZero` / `SecureZero` in FFI bindings).
- **Normalize Unicode consistently:** Apply Unicode normalization (NFC or NFKC) before hashing if users enter non-ASCII passwords across iOS/macOS/Windows/Web clients.
- **Enforce rate limiting & lockout:** Memory-hard KDFs defend offline attacks; pair them with online per-account + per-IP rate limits to prevent credential stuffing and KDF CPU-exhaustion DoS.
- **Keep the pepper out of the DB:** Store `pepper_key` in a KMS/HSM or dedicated secrets manager (never inside the database or `.env` checked into Git).
