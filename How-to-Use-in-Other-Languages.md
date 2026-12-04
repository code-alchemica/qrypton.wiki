# How to Use Qrypton in Other Languages

**Language:** **English** | [Bahasa Indonesia](https://github.com/code-alchemica/qrypton/wiki/Panduan-Bahasa-Indonesia)

You can use Qrypton from **Python, Node.js/TypeScript, Go, Java, C#/.NET, Swift, Ruby, C++20, or C11** — all powered by the same audited 72-symbol Rust cryptography engine (`libqrypton_ffi`). Every language produces **100% identical encrypted envelopes (`"QRYP"`)**, so data encrypted in one language can be verified and decrypted in any other language.

### Full Feature Parity Across All 10 Languages

Every binding exposes the complete Qrypton cryptographic suite (zero external dependencies):
- **Hybrid KEM (`X25519 + ML-KEM-1024`, FIPS 203)** — keygen, deterministic seed backup/restore, SHA3-256 fingerprint (`kid`), encapsulate/decapsulate with implicit rejection
- **Hybrid Signatures (`Ed25519 + ML-DSA-87`, FIPS 204)** — hedged sign, strict non-short-circuiting AND verify, seed backup/restore, SHA3-256 fingerprint (`kid`)
- **Stateless Hash-Based Root of Trust (`SLH-DSA-SHAKE-256f` & `256s`, FIPS 205)** — keygen, key export/import (`128 B`), fingerprint, sign (`49,856 B` / `29,792 B`), verify
- **Zeroizing KDF (`RFC 5869 HKDF-SHA3-512`)** — derives up to 16,320 bytes while wiping all internal HMAC/SHA3 state
- **CMT-4 Key-Committing AEAD (`XChaCha20-Poly1305`)** — in-memory `encrypt`/`decrypt` + constant-RAM `encrypt_file`/`decrypt_file`
- **Hybrid Envelopes & STREAM** — `seal`/`open` (`0x0001`), `seal_authenticated`/`open_authenticated` (`0x0002`), in-memory `seal_stream*`/`open_stream*` (`0x0003` & `0x0005`), and constant-RAM **File Streaming** `seal_file*`/`open_file*` (automatically removes partial output on auth/verification error)
- **PQ Double Ratchet (`Suite 0x0004`)** — both Ephemeral (`initiate`/`respond`) and **Mutually Authenticated** (`initiate_authenticated`/`respond_authenticated`, `7,891 B` signed handshakes), per-message symmetric ratchet (PFS), and on-demand PQ KEM ratchet (PCS)

---

## Pick Your Language

| Language | How It Connects | Extra Packages | Jump to Guide |
| :--- | :--- | :---: | :--- |
| **Rust** | Native crate (`#![forbid(unsafe_code)]`) | None (Cargo) | [How to Use in Rust](https://github.com/code-alchemica/qrypton/wiki/Rust-Usage-Guide) |
| **Python 3** | Built-in `ctypes` | **0** | [1. Python 3](#1-python-3) |
| **Node.js / TypeScript** | Native N-API addon + `.d.ts` | **0** | [2. Node.js / TypeScript](#2-nodejs--typescript) |
| **Go** | `cgo` Go module | **0** | [3. Go](#3-go) |
| **Java (JDK 17+)** | Lightweight JNI bridge (`AutoCloseable`) | **0** | [4. Java (JDK 17+)](#4-java-jdk-17) |
| **C# / .NET** | Built-in P/Invoke (`SafeHandle`) | **0** | [5. C# / .NET](#5-c--net) |
| **Swift 6** | Swift Package Manager (`SwiftPM`) | **0** | [6. Swift 6](#6-swift-6) |
| **Ruby** | Built-in `Fiddle` | **0** | [7. Ruby](#7-ruby) |
| **C++20** | Single RAII header (`qrypton.hpp`) | **0** | [8. C++20](#8-c20) |
| **C11** | Standard C header (`qrypton.h`) | **0** | [9. C11](#9-c11) |

---

## Step 0 — Build or Download the Core Library (Do This Once)

All non-Rust languages call the compiled shared library **`libqrypton_ffi`** (`libqrypton_ffi.dylib` on macOS, `libqrypton_ffi.so` on Linux, `qrypton_ffi.dll` on Windows) plus the language wrapper folder inside this repository.

### Option A — Build From Source (Recommended: Linux, macOS & Windows)

Requires **Rust 1.85+** ([`rustup.rs`](https://rustup.rs)):

```bash
git clone https://github.com/code-alchemica/qrypton.git
cd qrypton
cargo build --release --locked -p qrypton-ffi
```

This generates:
- `target/release/libqrypton_ffi.dylib` *(macOS)* / `libqrypton_ffi.so` *(Linux)* / `qrypton_ffi.dll` *(Windows)*
- `include/qrypton.h` *(C header)* and `bindings/<language>/` *(wrapper files for each language)*

Set these two variables in your terminal (from inside the `qrypton/` folder) for all examples below:

```bash
export QRYPTON_ROOT="$PWD"
# macOS:
export QRYPTON_LIB_PATH="$QRYPTON_ROOT/target/release/libqrypton_ffi.dylib"
# Linux:
# export QRYPTON_LIB_PATH="$QRYPTON_ROOT/target/release/libqrypton_ffi.so"
```

### Option B — Prebuilt Download (macOS Apple Silicon `arm64` Only)

If you prefer not to install Rust on macOS Apple Silicon, clone the repo for the language wrappers and download the SHA-256-verified prebuilt binary from [Release `v0.1.0`](https://github.com/code-alchemica/qrypton/releases/tag/v0.1.0):

```bash
git clone https://github.com/code-alchemica/qrypton.git
cd qrypton
curl -fsSLO https://github.com/code-alchemica/qrypton/releases/download/v0.1.0/qrypton-0.1.0-aarch64-apple-darwin.tar.gz
curl -fsSLO https://github.com/code-alchemica/qrypton/releases/download/v0.1.0/SHA256SUMS.txt
grep qrypton-0.1.0-aarch64-apple-darwin.tar.gz SHA256SUMS.txt | shasum -a 256 -c -
tar -xzf qrypton-0.1.0-aarch64-apple-darwin.tar.gz

export QRYPTON_ROOT="$PWD"
export QRYPTON_LIB_PATH="$QRYPTON_ROOT/lib/libqrypton_ffi.dylib"
```

> **Test everything at once:** Run `./scripts/verify_all_bindings.sh` inside `qrypton/` to automatically test every language runtime installed on your machine plus a live **Python → Node.js → Ruby** encrypted message relay.

---

## 1. Python 3

**Requires:** Python 3.9+ (zero `pip install` needed).

### Save as `app.py`

```python
import qrypton

qrypton.harden_process()

with (
    qrypton.Rng() as rng,
    qrypton.KemSecretKey.generate(rng) as bob,
    qrypton.SigningKey.generate(rng) as alice,
):
    aad = b"service=vault;v1"
    envelope = qrypton.seal_authenticated(
        alice, bob.public_key, b"hello from Python", aad, rng
    )
    plaintext = qrypton.open_authenticated(
        alice.verifying_key, bob, envelope, aad
    )
    assert plaintext == b"hello from Python"
    print("Python OK:", plaintext.decode())
```

### Run

```bash
PYTHONPATH="$QRYPTON_ROOT/bindings/python" QRYPTON_LIB_PATH="$QRYPTON_LIB_PATH" python3 app.py
```

---

## 2. Node.js / TypeScript

**Requires:** Node.js 18+ and a C compiler (`cc`) to compile the small native addon once (zero `npm install` needed).

### Step 1 — Compile the native addon once

```bash
NODE_INC=$(node -e "const p=require('path'); console.log(p.resolve(process.execPath, '../../include/node'))")
LIB_DIR=$(dirname "$QRYPTON_LIB_PATH")
mkdir -p "$QRYPTON_ROOT/bindings/node/build"

# macOS:
cc -O3 -bundle -undefined dynamic_lookup \
  -I"$QRYPTON_ROOT/include" -I"$NODE_INC" \
  "$QRYPTON_ROOT/bindings/node/native/qrypton_napi.c" \
  -L"$LIB_DIR" -lqrypton_ffi -Wl,-rpath,"$LIB_DIR" \
  -o "$QRYPTON_ROOT/bindings/node/build/qrypton.node"

# Linux:
# cc -O3 -shared -fPIC \
#   -I"$QRYPTON_ROOT/include" -I"$NODE_INC" \
#   "$QRYPTON_ROOT/bindings/node/native/qrypton_napi.c" \
#   -L"$LIB_DIR" -lqrypton_ffi -Wl,-rpath,"$LIB_DIR" \
#   -o "$QRYPTON_ROOT/bindings/node/build/qrypton.node"
```

### Step 2 — Save as `app.mjs`

*(Uses `try / finally` so it works on all Node 18/20/22/24+ releases. On Node 24+ or TypeScript 5.2+, you can also use `using rng = new Rng();`.)*

```js
import {
  Rng,
  KemSecretKey,
  SigningKey,
  hardenProcess,
  sealAuthenticated,
  openAuthenticated,
  secureZero,
} from "./bindings/node/index.mjs";

hardenProcess();

const rng = new Rng();
const bob = KemSecretKey.generate(rng);
const alice = SigningKey.generate(rng);

try {
  const aad = Buffer.from("service=vault;v1");
  const env = sealAuthenticated(alice, bob.publicKey, Buffer.from("hello from Node"), aad, rng);
  const pt = openAuthenticated(alice.verifyingKey, bob, env, aad);
  console.log("Node.js OK:", pt.toString("utf8"));
  secureZero(pt); // Deterministically wipe plaintext buffer
} finally {
  alice.close();
  bob.close();
  rng.close();
}
```

### Step 3 — Run

```bash
node app.mjs
```

---

## 3. Go

**Requires:** Go 1.22+ with `CGO_ENABLED=1` (links directly to `$QRYPTON_ROOT/target/release/libqrypton_ffi.*`).

### Step 1 — Point your `go.mod` to the local checkout

```bash
mkdir myapp && cd myapp
go mod init myapp
go mod edit -require=github.com/code-alchemica/qrypton/bindings/go@v0.0.0
go mod edit -replace=github.com/code-alchemica/qrypton/bindings/go="$QRYPTON_ROOT/bindings/go"
```

### Step 2 — Save as `main.go`

```go
package main

import (
	"fmt"
	"log"

	qrypton "github.com/code-alchemica/qrypton/bindings/go"
)

func main() {
	if err := qrypton.HardenProcess(); err != nil {
		log.Fatal(err)
	}
	rng, err := qrypton.NewRng()
	if err != nil {
		log.Fatal(err)
	}
	defer rng.Close()

	bob, err := qrypton.GenerateKemKeypair(rng)
	if err != nil {
		log.Fatal(err)
	}
	defer bob.Close()

	alice, err := qrypton.GenerateSigningKeypair(rng)
	if err != nil {
		log.Fatal(err)
	}
	defer alice.Close()

	aad := []byte("service=vault;v1")
	env, err := qrypton.SealAuthenticated(alice, bob.PublicKey(), []byte("hello from Go"), aad, rng)
	if err != nil {
		log.Fatal(err)
	}
	pt, err := qrypton.OpenAuthenticated(alice.VerifyingKey(), bob, env, aad)
	if err != nil {
		log.Fatal(err)
	}
	defer qrypton.SecureZero(pt)

	fmt.Println("Go OK:", string(pt))
}
```

### Step 3 — Run

```bash
CGO_ENABLED=1 go run .
```

---

## 4. Java (JDK 17+)

**Requires:** JDK 17+ (`JAVA_HOME` set) and a C compiler (`cc`) to build the small JNI bridge once (zero Maven/Gradle dependencies).

### Step 1 — Compile the Java wrapper & JNI bridge once

```bash
LIB_DIR=$(dirname "$QRYPTON_LIB_PATH")
mkdir -p "$QRYPTON_ROOT/bindings/java/build"

javac --release 17 -d "$QRYPTON_ROOT/bindings/java/build" \
  "$QRYPTON_ROOT/bindings/java/src/io/qrypton/Qrypton.java"

# macOS:
cc -O3 -shared -fPIC \
  -I"$QRYPTON_ROOT/include" -I"$JAVA_HOME/include" -I"$JAVA_HOME/include/darwin" \
  "$QRYPTON_ROOT/bindings/java/native/qrypton_jni.c" \
  -L"$LIB_DIR" -lqrypton_ffi -Wl,-rpath,"$LIB_DIR" \
  -o "$QRYPTON_ROOT/bindings/java/build/libqrypton_jni.dylib"

# Linux: replace `darwin` with `linux` and `.dylib` with `.so`
```

### Step 2 — Save as `App.java`

```java
import io.qrypton.Qrypton;
import java.nio.charset.StandardCharsets;

public class App {
    public static void main(String[] args) {
        Qrypton.hardenProcess();

        try (var rng = new Qrypton.Rng();
             var bob = Qrypton.KemSecretKey.generate(rng);
             var alice = Qrypton.SigningKey.generate(rng)) {
            byte[] msg = "hello from Java".getBytes(StandardCharsets.UTF_8);
            byte[] aad = "service=vault;v1".getBytes(StandardCharsets.UTF_8);

            byte[] env = Qrypton.sealAuthenticated(alice, bob.publicKey(), msg, aad, rng);
            byte[] pt = Qrypton.openAuthenticated(alice.verifyingKey(), bob, env, aad);
            System.out.println("Java OK: " + new String(pt, StandardCharsets.UTF_8));
            Qrypton.secureZero(pt);
        }
    }
}
```

### Step 3 — Compile & Run

```bash
javac --release 17 -cp "$QRYPTON_ROOT/bindings/java/build" App.java
QRYPTON_JNI_LIB_PATH="$QRYPTON_ROOT/bindings/java/build/libqrypton_jni.dylib" \
  java -cp ".:$QRYPTON_ROOT/bindings/java/build" App
```

*(On JDK 24+, you can pass `--enable-native-access=ALL-UNNAMED` to silence the native-access notice.)*

---

## 5. C# / .NET

**Requires:** .NET 8+ SDK (zero NuGet dependencies).

### Step 1 — Reference the Qrypton class library in your project

```bash
dotnet new console -n QryptonApp && cd QryptonApp
dotnet add reference "$QRYPTON_ROOT/bindings/csharp/Qrypton/Qrypton.csproj"
```

### Step 2 — Replace `Program.cs`

```csharp
using System.Text;
using Qrypton;

QryptonCrypto.HardenProcess();

using var rng = new Rng();
using var bob = KemSecretKey.Generate(rng);
using var alice = SigningKey.Generate(rng);

byte[] aad = "service=vault;v1"u8.ToArray();
byte[] env = QryptonCrypto.SealAuthenticated(
    alice, bob.PublicKey, Encoding.UTF8.GetBytes("hello from C#"), aad, rng
);
byte[] pt = QryptonCrypto.OpenAuthenticated(alice.VerifyingKey, bob, env, aad);

Console.WriteLine("C# OK: " + Encoding.UTF8.GetString(pt));
QryptonCrypto.SecureZero(pt);
```

### Step 3 — Run

```bash
QRYPTON_LIB_PATH="$QRYPTON_LIB_PATH" dotnet run
```

---

## 6. Swift 6

**Requires:** Swift 5.9+ / Swift 6 toolchain (Swift Package Manager).

### Quick test using the bundled SwiftPM package

```bash
cd "$QRYPTON_ROOT/bindings/swift"
swift run QryptonCheck
```

### Use in your own SwiftPM `Package.swift`

Add `.package(path: "/path/to/qrypton/bindings/swift")` to `dependencies` and `"Qrypton"` to your target, then:

```swift
import Foundation
import Qrypton

try Qrypton.hardenProcess()
let rng = try QryptonRng()
let bob = try QryptonKemSecretKey.generate(rng: rng)
let alice = try QryptonSigningKey.generate(rng: rng)

let aad = Data("service=vault;v1".utf8)
let env = try Qrypton.sealAuthenticated(
    sender: alice,
    recipientPublicKey: bob.publicKey,
    plaintext: Data("hello from Swift".utf8),
    aad: aad,
    rng: rng
)
let pt = try Qrypton.openAuthenticated(
    senderVerifyingKey: alice.verifyingKey,
    recipient: bob,
    envelope: env,
    aad: aad
)
print("Swift OK:", String(data: pt, encoding: .utf8)!)
```

---

## 7. Ruby

**Requires:** Ruby 2.6+ (zero gems needed).

### Save as `app.rb`

```ruby
require File.join(ENV.fetch("QRYPTON_ROOT"), "bindings/ruby/lib/qrypton")

Qrypton.harden_process

Qrypton::Rng.open do |rng|
  bob = Qrypton::KemSecretKey.generate(rng)
  alice = Qrypton::SigningKey.generate(rng)
  begin
    aad = "service=vault;v1"
    env = Qrypton.seal_authenticated(alice, bob.public_key, "hello from Ruby", aad, rng)
    pt  = Qrypton.open_authenticated(alice.verifying_key, bob, env, aad)
    puts "Ruby OK: #{pt}"
  ensure
    alice.close
    bob.close
  end
end
```

### Run

```bash
QRYPTON_ROOT="$QRYPTON_ROOT" QRYPTON_LIB_PATH="$QRYPTON_LIB_PATH" ruby app.rb
```

---

## 8. C++20

**Requires:** Any C++20 compiler (`clang++` or `g++`) — uses the single RAII header `bindings/cpp/qrypton.hpp` *(all secret handles & `SecureBytes` buffers zeroize automatically on scope exit)*.

### Save as `app.cpp`

```cpp
#include <cassert>
#include <iostream>
#include "qrypton.hpp"

int main() {
    qrypton::harden_process();
    qrypton::Rng rng;
    auto bob = qrypton::KemSecretKey::generate(rng);
    auto alice = qrypton::SigningKey::generate(rng);

    auto as_bytes = [](std::string_view s) {
        return std::span<const uint8_t>{reinterpret_cast<const uint8_t *>(s.data()), s.size()};
    };

    std::string_view msg = "hello from C++20", aad = "service=vault;v1";
    auto env = qrypton::seal_authenticated(alice, bob.public_key(), as_bytes(msg), as_bytes(aad), rng);
    auto pt  = qrypton::open_authenticated(alice.verifying_key(), bob, env, as_bytes(aad));

    assert(pt.to_string() == msg);
    std::cout << "C++20 OK: " << pt.to_string() << "\n";
}
```

### Compile & Run

```bash
LIB_DIR=$(dirname "$QRYPTON_LIB_PATH")
c++ -std=c++20 -O3 -I"$QRYPTON_ROOT/include" -I"$QRYPTON_ROOT/bindings/cpp" \
  app.cpp -L"$LIB_DIR" -lqrypton_ffi -Wl,-rpath,"$LIB_DIR" -o app
./app
```

---

## 9. C11

**Requires:** Any C11 compiler (`cc`, `clang`, or `gcc`) — links directly against `include/qrypton.h`.

### Save as `app.c`

```c
#include <assert.h>
#include <stdio.h>
#include <string.h>
#include "qrypton.h"

int main(void) {
    qrypton_harden_process();

    QryptonRngHandle *rng = NULL;
    QryptonKemSecretKeyHandle *bob = NULL;
    QryptonSigningKeyHandle *alice = NULL;
    uint8_t bob_pk[QRYPTON_KEM_PUBLIC_KEY_LEN];
    uint8_t alice_vk[QRYPTON_SIG_VERIFYING_KEY_LEN];

    assert(qrypton_rng_new(&rng) == QRYPTON_OK);
    assert(qrypton_kem_keypair_generate(rng, &bob, bob_pk) == QRYPTON_OK);
    assert(qrypton_sig_keypair_generate(rng, &alice, alice_vk) == QRYPTON_OK);

    const uint8_t msg[] = "hello from C11";
    const uint8_t aad[] = "service=vault;v1";
    QryptonBuffer env = {0}, pt = {0};

    assert(qrypton_seal_authenticated(alice, bob_pk, msg, sizeof(msg) - 1, aad, sizeof(aad) - 1, rng, &env) == QRYPTON_OK);
    assert(qrypton_open_authenticated(alice_vk, bob, env.data, env.len, aad, sizeof(aad) - 1, &pt) == QRYPTON_OK);
    assert(pt.len == sizeof(msg) - 1 && memcmp(pt.data, msg, pt.len) == 0);
    printf("C11 OK: %.*s\n", (int)pt.len, (const char *)pt.data);

    qrypton_buffer_free(&pt);  /* automatically wipes plaintext via volatile writes before free */
    qrypton_buffer_free(&env);
    qrypton_sig_secret_free(alice);
    qrypton_kem_secret_free(bob);
    qrypton_rng_free(rng);
    return 0;
}
```

### Compile & Run

```bash
LIB_DIR=$(dirname "$QRYPTON_LIB_PATH")
cc -std=c11 -O3 -I"$QRYPTON_ROOT/include" \
  app.c -L"$LIB_DIR" -lqrypton_ffi -Wl,-rpath,"$LIB_DIR" -o app
./app
```

---

## Sending Encrypted Data Between Different Languages

Because every language calls the same Rust core with exact binary sizes, services written in different languages interoperate out of the box:

```text
  Python Service                                 Go / Node.js / Rust Service
  ──────────────                                 ───────────────────────────
  1. Read recipient bob_pk (1,600 B raw/b64)
  2. seal_authenticated(alice_sk, bob_pk, ...) ──►  "QRYP" binary envelope (Suite 0x0002)
                                                 3. open_authenticated(alice_vk, bob_sk, env, aad)
                                                    -> Verifies Ed25519 + ML-DSA-87 BEFORE decrypting
```

- **Exact wire sizes:** `KEM Public Key = 1,600 B` · `Signing Verifying Key = 2,624 B` · `Hybrid Signature = 4,691 B` · `SLH-DSA-256f/256s = 49,856 B / 29,792 B` · `PQ Ratchet Handshake = 3,200 B` · `Mutually Auth Handshake = 7,891 B`.
- **Verify live on your machine:** `./scripts/verify_all_bindings.sh` runs a live **Python → Node.js → Ruby** authenticated relay test.

---

## Troubleshooting

| Symptom | Fix |
| :--- | :--- |
| `Library not loaded: libqrypton_ffi.dylib` / `.so` | Export `QRYPTON_LIB_PATH` pointing to your `libqrypton_ffi.*` file, or pass `-Wl,-rpath,"$LIB_DIR"` when compiling C/C++/Node/Java bridges. |
| Node.js `SyntaxError: Unexpected identifier 'rng'` on `using rng` | Use `try { ... } finally { rng.close(); }` (works on Node 18/20/22/24+) instead of `using`. |
| Go `cgo: C compiler not found` or link error | Ensure `CGO_ENABLED=1` and that `cargo build --release --locked -p qrypton-ffi` was run inside `$QRYPTON_ROOT`. |
| `QryptonError: authentication failed` across services | Confirm both sides pass byte-identical `aad` and didn't truncate or double-encode base64 bytes. |

---

## Related Guides

- **[Getting Started](https://github.com/code-alchemica/qrypton/wiki/Getting-Started)** — Cargo features, SHA-256 verification, and building from source
- **[How to Use in Rust](https://github.com/code-alchemica/qrypton/wiki/Rust-Usage-Guide)** — Envelopes, STREAM files, PQ Double Ratchet, SLH-DSA, and `LockedSecret`
- **[How to Use for Passwords](https://github.com/code-alchemica/qrypton/wiki/Password-Security-Guide)** — Argon2id / `scrypt` + Qrypton CMT-4 AEAD vaults & peppered database auth across languages
- **[Wire Format & Security Model](https://github.com/code-alchemica/qrypton/wiki/Wire-Format-and-Security-Model)** — Exact `"QRYP"` framing and C ABI `QryptonStatus` error codes
