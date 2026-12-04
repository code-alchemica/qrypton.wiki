# Multi-Language Bindings (9 Foreign Languages + Rust)

**Language:** **English** | [Bahasa Indonesia](https://github.com/code-alchemica/qrypton/wiki/Panduan-Bahasa-Indonesia)

All foreign bindings call the hardened Rust C11 ABI (`libqrypton_ffi.dylib` / `.so` / `.dll` + `include/qrypton.h`). Every language produces **100% identical `"QRYP"` wire envelopes** — an envelope sealed in Python can be verified and decrypted in Go, Node.js, Java, Swift, C#, Ruby, C, or C++20.

> **Prerequisite:** Clone the repository (`git clone https://github.com/code-alchemica/qrypton.git`), then either download the prebuilt macOS ARM64 library from [Release `v0.1.0`](https://github.com/code-alchemica/qrypton/releases/tag/v0.1.0) or build from source on Linux/macOS/Windows via `cargo build --release --locked -p qrypton-ffi`.

---

## 1. C11

Compile & run:
```bash
cc -std=c11 -O3 -Iinclude app.c -Ltarget/release -lqrypton_ffi -Wl,-rpath,target/release -o app
./app
```

```c
#include <assert.h>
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
    const uint8_t aad[] = "ctx-v1";
    QryptonBuffer env = {0}, pt = {0};

    assert(qrypton_seal_authenticated(alice, bob_pk, msg, sizeof(msg)-1, aad, sizeof(aad)-1, rng, &env) == QRYPTON_OK);
    assert(qrypton_open_authenticated(alice_vk, bob, env.data, env.len, aad, sizeof(aad)-1, &pt) == QRYPTON_OK);
    assert(pt.len == sizeof(msg)-1 && memcmp(pt.data, msg, pt.len) == 0);

    qrypton_buffer_free(&pt);  /* automatically zeroizes plaintext before free */
    qrypton_buffer_free(&env);
    qrypton_sig_secret_free(alice);
    qrypton_kem_secret_free(bob);
    qrypton_rng_free(rng);
    return 0;
}
```

---

## 2. C++20 (Header-Only RAII)

Compile & run:
```bash
c++ -std=c++20 -O3 -Iinclude -Ibindings/cpp app.cpp -Ltarget/release -lqrypton_ffi -Wl,-rpath,target/release -o app
./app
```

```cpp
#include <cassert>
#include "qrypton.hpp"

int main() {
    qrypton::harden_process();
    qrypton::Rng rng;
    auto bob = qrypton::KemSecretKey::generate(rng);
    auto alice = qrypton::SigningKey::generate(rng);

    std::string_view msg = "hello from C++20", aad = "ctx-v1";
    auto as_bytes = [](std::string_view s) {
        return std::span<const uint8_t>{reinterpret_cast<const uint8_t *>(s.data()), s.size()};
    };

    auto env = qrypton::seal_authenticated(alice, bob.public_key(), as_bytes(msg), as_bytes(aad), rng);
    auto pt  = qrypton::open_authenticated(alice.verifying_key(), bob, env, as_bytes(aad));
    assert(pt.to_string() == msg);
    // All secret handles and `pt` (`SecureBytes`) are wiped deterministically on scope exit
}
```

---

## 3. Python 3 (Zero External Dependencies)

```bash
export PYTHONPATH=/path/to/qrypton/bindings/python
export QRYPTON_LIB_PATH=/path/to/libqrypton_ffi.dylib  # or .so / .dll
```

```python
import qrypton

qrypton.harden_process()
with qrypton.Rng() as rng, \
     qrypton.KemSecretKey.generate(rng) as bob, \
     qrypton.SigningKey.generate(rng) as alice:
    env = qrypton.seal_authenticated(alice, bob.public_key, b"hello from Python", b"ctx-v1", rng)
    pt = qrypton.open_authenticated(alice.verifying_key, bob, env, b"ctx-v1")
    assert pt == b"hello from Python"
```

---

## 4. Go (`cgo`)

In your project's `go.mod`, reference `github.com/code-alchemica/qrypton/bindings/go` (and point `replace` to your local checkout of `https://github.com/code-alchemica/qrypton` containing the built `target/release/libqrypton_ffi.*`):
```text
require github.com/code-alchemica/qrypton/bindings/go v0.1.0
replace github.com/code-alchemica/qrypton/bindings/go => /path/to/qrypton/bindings/go
```

```go
package main

import (
    "fmt"
    qrypton "github.com/code-alchemica/qrypton/bindings/go"
)

func main() {
    _ = qrypton.HardenProcess()
    rng, _ := qrypton.NewRng(); defer rng.Close()
    bob, _ := qrypton.GenerateKemKeypair(rng); defer bob.Close()
    alice, _ := qrypton.GenerateSigningKeypair(rng); defer alice.Close()

    env, _ := qrypton.SealAuthenticated(alice, bob.PublicKey(), []byte("hello from Go"), []byte("ctx-v1"), rng)
    pt, _ := qrypton.OpenAuthenticated(alice.VerifyingKey(), bob, env, []byte("ctx-v1"))
    defer qrypton.SecureZero(pt)
    fmt.Println(string(pt))
}
```

---

## 5. Node.js / TypeScript (Native N-API + `using` / `Symbol.dispose`)

Build the native addon once (zero npm dependencies):
```bash
NODE_INC=$(node -e "const p=require('path'); console.log(p.resolve(process.execPath, '../../include/node'))")
mkdir -p bindings/node/build

# macOS:
cc -O3 -bundle -undefined dynamic_lookup -Iinclude -I"$NODE_INC" \
  bindings/node/native/qrypton_napi.c -Ltarget/release -lqrypton_ffi \
  -Wl,-rpath,@loader_path/../../../target/release -o bindings/node/build/qrypton.node

# Linux:
# cc -O3 -shared -fPIC -Iinclude -I"$NODE_INC" \
#   bindings/node/native/qrypton_napi.c -Ltarget/release -lqrypton_ffi \
#   -Wl,-rpath,'$ORIGIN/../../../target/release' -o bindings/node/build/qrypton.node
```

```ts
import { Rng, KemSecretKey, SigningKey, sealAuthenticated, openAuthenticated, secureZero } from "./bindings/node/index.mjs";

using rng = new Rng();
using bob = KemSecretKey.generate(rng);
using alice = SigningKey.generate(rng);

const env = sealAuthenticated(alice, bob.publicKey, Buffer.from("hello from Node"), Buffer.from("ctx-v1"), rng);
const pt = openAuthenticated(alice.verifyingKey, bob, env, Buffer.from("ctx-v1"));
console.log(pt.toString("utf8"));
secureZero(pt);
```

---

## 6. Java (JDK 17+ JNI + `AutoCloseable`)

Build the JNI bridge once (zero Maven/Gradle dependencies):
```bash
mkdir -p bindings/java/build
javac -d bindings/java/build bindings/java/src/io/qrypton/Qrypton.java

# macOS (replace darwin with linux and .dylib with .so on Linux):
cc -O3 -shared -fPIC -Iinclude -I"$JAVA_HOME/include" -I"$JAVA_HOME/include/darwin" \
  bindings/java/native/qrypton_jni.c -Ltarget/release -lqrypton_ffi \
  -Wl,-rpath,@loader_path/../../../target/release -o bindings/java/build/libqrypton_jni.dylib
```

```java
import io.qrypton.Qrypton;
import java.nio.charset.StandardCharsets;

try (var rng = new Qrypton.Rng();
     var bob = Qrypton.KemSecretKey.generate(rng);
     var alice = Qrypton.SigningKey.generate(rng)) {
    byte[] msg = "hello from Java".getBytes(StandardCharsets.UTF_8);
    byte[] aad = "ctx-v1".getBytes(StandardCharsets.UTF_8);
    byte[] env = Qrypton.sealAuthenticated(alice, bob.publicKey(), msg, aad, rng);
    byte[] pt = Qrypton.openAuthenticated(alice.verifyingKey(), bob, env, aad);
    System.out.println(new String(pt, StandardCharsets.UTF_8));
    Qrypton.secureZero(pt);
}
```

---

## 7. Swift 6 (SwiftPM)

Run directly via Swift Package Manager from `bindings/swift`:
```bash
cd bindings/swift && swift run QryptonCheck
```

```swift
import Foundation
import Qrypton

let rng = try QryptonRng()
let bob = try QryptonKemSecretKey.generate(rng: rng)
let alice = try QryptonSigningKey.generate(rng: rng)

let env = try Qrypton.sealAuthenticated(
    sender: alice, recipientPublicKey: bob.publicKey,
    plaintext: Data("hello from Swift".utf8), aad: Data("ctx-v1".utf8), rng: rng
)
let pt = try Qrypton.openAuthenticated(
    senderVerifyingKey: alice.verifyingKey, recipient: bob, envelope: env, aad: Data("ctx-v1".utf8)
)
print(String(data: pt, encoding: .utf8)!)
```

---

## 8. C# / .NET (`SafeHandle` + `using`)

```bash
export QRYPTON_LIB_PATH=/path/to/libqrypton_ffi.dylib  # or .so / .dll
dotnet run --project bindings/csharp/Qrypton.Tests
```

```csharp
using System.Text;
using Qrypton;

using var rng = new Rng();
using var bob = KemSecretKey.Generate(rng);
using var alice = SigningKey.Generate(rng);

byte[] env = QryptonCrypto.SealAuthenticated(alice, bob.PublicKey, Encoding.UTF8.GetBytes("hello from C#"), "ctx-v1"u8.ToArray(), rng);
byte[] pt  = QryptonCrypto.OpenAuthenticated(alice.VerifyingKey, bob, env, "ctx-v1"u8.ToArray());
Console.WriteLine(Encoding.UTF8.GetString(pt));
QryptonCrypto.SecureZero(pt);
```

---

## 9. Ruby (Stdlib `Fiddle`, Zero Gems)

```bash
export QRYPTON_LIB_PATH=/path/to/libqrypton_ffi.dylib  # or .so / .dll
```

```ruby
require_relative "bindings/ruby/lib/qrypton"

Qrypton::Rng.open do |rng|
  bob = Qrypton::KemSecretKey.generate(rng)
  alice = Qrypton::SigningKey.generate(rng)
  begin
    env = Qrypton.seal_authenticated(alice, bob.public_key, "hello from Ruby", "ctx-v1", rng)
    pt  = Qrypton.open_authenticated(alice.verifying_key, bob, env, "ctx-v1")
    puts pt
  ensure
    alice.close
    bob.close
  end
end
```

---

## Cross-Language Wire Interoperability

Because every binding delegates to `libqrypton_ffi` with exact canonical wire layouts:
- Public keys (`1600 B` KEM, `2624 B` VerifyingKey), ciphertexts, envelopes (`QRYP...`), and PQ Double Ratchet handshake messages (`3200 B`) are **100% interchangeable** across all 10 languages.
- Run `./scripts/verify_all_bindings.sh` to see a live **Python → Node.js → Ruby** authenticated envelope relay in action.

---

## Password Vaults & Database Password Auth Across Languages

Looking for **Password-Based Encryption (Argon2id / scrypt + Qrypton CMT-4 AEAD)** or **Database Password Hashing with Qrypton Server Pepper-at-Rest** in Rust, Python 3, Node.js/TypeScript, Go, C#/.NET, Java, C++20, and C11?

See the dedicated **[Password Security Guide](https://github.com/code-alchemica/qrypton/wiki/Password-Security-Guide)**.
