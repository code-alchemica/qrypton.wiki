# Wire Format & Security Model

**Language:** **English** | [Bahasa Indonesia](https://github.com/code-alchemica/qrypton/wiki/Panduan-Bahasa-Indonesia)

---

## 1. Qrypton Envelope Wire Format (`QRYP`)

Every single-shot envelope and ratchet frame begins with a fixed 15-byte big-endian header:

```text
Offset  Size  Field           Value / Rules
------  ----  --------------  ------------------------------------------------------
0..4    4 B   Magic Bytes     0x51 0x52 0x59 0x50 ("QRYP")
4..5    1 B   Version         0x01 (strict; no downgrade negotiation)
5..7    2 B   Cipher Suite    Big-endian u16 (see table below)
7..15   8 B   Payload Length  Big-endian u64 (exact remaining byte count, <= 64 MiB)
```

### Cipher Suite Registry

| Suite ID | Enum Variant | Wire Body Layout |
| :---: | :--- | :--- |
| `0x0001` | `HybridKemAead` | `kem_ct (1600 B)` \|\| `aead_ct (24 B nonce \|\| 32 B commit_tag \|\| ct \|\| 16 B tag)` |
| `0x0002` | `HybridSigncrypted` | `kem_ct (1600 B)` \|\| `aead_ct (>= 72 B)` \|\| `hybrid_sig (64 B Ed25519 \|\| 4627 B ML-DSA-87)` |
| `0x0003` | `HybridStream` | `7 B preamble + 1600 B kem_ct + 39 B StreamHeader + chunk frames (is_final \|\| u32_be len \|\| aead_ct)` |
| `0x0004` | `HybridRatchet` | `flag (1 B) \|\| epoch (8 B) \|\| counter (8 B) \|\| [kem_ct + new_pk if flag=1] \|\| aead_ct` |
| `0x0005` | `HybridStreamAuthenticated` | `7 B preamble + 1600 B kem_ct + 4691 B hybrid_sig + 39 B StreamHeader + chunk frames` *(Verify-before-Decrypt in $O(\text{chunk\_size})$ RAM)* |

Any truncation, unknown suite, wrong version, or extra trailing byte is immediately rejected before cryptographic processing.

---

## 2. Exact Canonical Sizes

| Structure | Exact Size (bytes) |
| :--- | ---: |
| `QryptonPublicKey` (`X25519 \|\| ML-KEM-1024`) | 1,600 |
| `QryptonSecretKey` backup seed | 96 |
| `QryptonKemCiphertext` | 1,600 |
| `QryptonVerifyingKey` (`Ed25519 \|\| ML-DSA-87`) | 2,624 |
| `QryptonSigningKey` backup seed | 64 |
| `QryptonSignature` | 4,691 |
| `SlhDsa256f` (verifying key / secret key / signature) | 64 / 128 / 49,856 |
| `SlhDsa256s` (verifying key / secret key / signature) | 64 / 128 / 29,792 |
| `HandshakeInit` / `HandshakeResponse` | 3,200 / 3,200 |
| `AuthenticatedHandshakeInit` / `AuthenticatedHandshakeResponse` | 7,891 / 7,891 |
| `HKDF-SHA3-512` max output (`QRYPTON_HKDF_MAX_OUTPUT_LEN`) | 16,320 |

---

## 3. Opaque Error Codes (`QryptonError` / C ABI `QryptonStatus`)

Errors never leak which sub-algorithm failed or secret byte positions:

| Code | C Constant | Rust Variant | Meaning |
| ---: | :--- | :--- | :--- |
| `0` | `QRYPTON_OK` | `Ok(_)` | Success |
| `1` | `QRYPTON_ERR_INVALID_LENGTH` | `InvalidLength` | Wrong length, truncated frame, or trailing bytes |
| `2` | `QRYPTON_ERR_INVALID_ENCODING` | `InvalidEncoding` | Bad magic, small-order X25519, or non-canonical ML-KEM/Ed25519 |
| `3` | `QRYPTON_ERR_UNSUPPORTED_VERSION` | `UnsupportedVersion` | Protocol version != `0x01` (anti-downgrade) |
| `4` | `QRYPTON_ERR_UNSUPPORTED_SUITE` | `UnsupportedSuite` | Unknown or mismatched Cipher Suite ID |
| `5` | `QRYPTON_ERR_AUTHENTICATION_FAILED` | `AuthenticationFailed` | AEAD tag, CMT-4 commitment, transcript, or replay check failed |
| `6` | `QRYPTON_ERR_VERIFICATION_FAILED` | `VerificationFailed` | Hybrid Ed25519 + ML-DSA-87 (or SLH-DSA) verification failed |
| `7` | `QRYPTON_ERR_INVALID_KEY_AGREEMENT` | `InvalidKeyAgreement` | Degenerate / non-contributory key agreement |
| `8` | `QRYPTON_ERR_ENTROPY_FAILURE` | `EntropyFailure` | Kernel RNG error or SP 800-90B health test tripped |
| `9` | `QRYPTON_ERR_CONTEXT_TOO_LONG` | `ContextTooLong` | Application context > 255 bytes |
| `10` | `QRYPTON_ERR_LIMIT_EXCEEDED` | `LimitExceeded` | Payload > 64 MiB or message/chunk counter cap hit |
| `11` | `QRYPTON_ERR_INVALID_STATE` | `InvalidState` | Truncated stream, closed handle, or consumed single-use session |
| `12` | `QRYPTON_ERR_CRYPTO_FAILURE` | `CryptoFailure` | Underlying cryptographic primitive failure |
| `13` | `QRYPTON_ERR_HARDENING_UNAVAILABLE` | `HardeningUnavailable` | OS memory locking (`mlock`) or `rlimit` hardening unavailable |
| `14` | `QRYPTON_ERR_IO` | `Io` | Stream reader/writer I/O error |
| `15` | `QRYPTON_ERR_NULL_POINTER` | *(FFI only)* | Required pointer argument was `NULL` |
| `99` | `QRYPTON_ERR_INTERNAL` | *(FFI only)* | Caught Rust panic or unexpected internal FFI fault |

---

## 4. Production Key Rotation Playbook

1. **Key Identifiers (`kid`)**: Use `pk.fingerprint()` / `vk.fingerprint()` (domain-separated SHA3-256) in outer routing metadata so services can seamlessly decrypt/verify across 2 overlapping key generations during rotation.
2. **Rotation Cadence**:
   - Static KEM keys (`QryptonSecretKey`): every **30–90 days**; always prefer `QryptonSession` with periodic `ratchet_send` for long-lived connections.
   - Identity Signing keys (`QryptonSigningKey`): every **90–180 days**, signed by an offline **SLH-DSA-SHAKE-256s** Root CA.
   - Server Password Pepper (`QryptonAeadKey`): rotate offline at any cadence using AEAD re-wrapping ([Password Security Guide](https://github.com/code-alchemica/qrypton/wiki/Password-Security-Guide#pattern-2--database-password-auth-with-qrypton-server-pepper-at-rest)).
3. **Host Hardening**: Always invoke `harden_process()` at startup, disable OS swap, keep `panic = "unwind"`, and wrap any exported seed (`export_seed()`) exclusively inside an HSM/KMS envelope.
