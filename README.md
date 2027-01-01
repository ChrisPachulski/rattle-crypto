<h1 align="center">rattle-crypto</h1>

<p align="center"><em>The names that you already import.</em></p>

Code that hashes or encrypts starts with a line like `use sha2::Sha256`. Here that line becomes `use rattle_crypto::sha2::Sha256`,
since each module has the names of the crate that it replaces.

rattle-crypto has hashes, MACs, key derivation, AES-256-GCM, base64, RS256 verification, random bytes, ULIDs and UUIDs for Rattle.

**It has had no security audit.** Use it where you accept that.

| Module | Replaces, and was compared with |
|---|---|
| `sha2`: SHA-256 | sha2 0.10.9 |
| `hmac`, `hkdf` | hmac 0.12.1, hkdf 0.12.4 |
| `blake2`: BLAKE2s without a key | blake2 0.10.6 |
| `aes_gcm`: AES-256-GCM | aes-gcm 0.11.1 |
| `base64` | base64 0.23.1 |
| `subtle`: `ct_eq` | subtle 2.6.1 |
| `signature`: RS256 verification | ring 0.17.14 |
| `ulid`, `uuid` (version 4) | ulid 3.0.0, uuid 1.29.0 |
| `rand`: bytes from the system, `shuffle` | a part of rand (not compared) |
| `rsa_test_signing` | RS256 signing **for tests only**: it isn't constant-time |

```rust
use rattle_crypto::sha2::{Digest, Sha256};

println!("{:x}", Sha256::digest(b"abc"));
```

## Quick start

It is for x86-64 Linux, like [Rattle](https://github.com/anthropics/rattle) itself. In `MODULE.bazel`:

```python
bazel_dep(name = "rattle_crypto")
local_path_override(
    module_name = "rattle_crypto",
    path = "../rattle-crypto",
)
```

and in `BUILD.bazel`, `"@rattle_crypto//:rattle_crypto"` among the `deps`. Bazel reads overrides only
from the module that you build, so yours needs one for `rattle` too, as in this repository's `MODULE.bazel`.
The paths are local ones: change the one of `rattle` to your checkout of it, and replace the others
with the published URL of each repository (`git_override`).

With cargo: `rattle_crypto = { path = "../rattle-crypto" }`.

A program that uses it needs `cc_deps = []` in its rule, since it calls C. cargo needs a C compiler, and the crate `cc`.

## How it works

```mermaid
%%{init: {"flowchart": {"defaultRenderer": "elk"}} }%%
flowchart TD
    start["Aes256Gcm::new"] --> asks{"does the processor have AVX, AES and carry-less multiply?"}
    asks -->|"yes"| c["c/gcm.c, with those instructions"]
    asks -->|"no"| rust["src/aes.rs and src/ghash.rs, in Rust"]
    c --> out["ciphertext and tag"]
    rust --> out
    class start source
    class asks,c,rust step
    class out output
    classDef source fill:#2a4858,stroke:#00f0ff,color:#e0e0e0
    classDef step fill:#1a1a2a,stroke:#8888cc,color:#c0c0c0
    classDef output fill:#1a3a2a,stroke:#00ff88,color:#e0e0e0
```

AES is bitsliced, GHASH multiplies integers and base64 computes its symbols, so none of them is written with a branch or a table
index that depends on a secret, except that decoding base64 branches on whether the text is valid, and where it isn't. Nobody has checked the compiled code for that. On processors with AVX, AES and
carry-less multiply instructions, `c/gcm.c` does AES-256-GCM with them.

## Tests

```sh
bazel test //:rattle_crypto_test   # the unit tests, built by Rattle
cargo test                      # the same, built by rustc
(cd oracle && cargo test --release)   # against the real crates
bazel run //bench:bench_crypto   # also: cd bench && cargo run --release
```

| | Passed |
|---|---|
| Unit tests, Rattle | 46 of 46, with vectors from NIST, FIPS and the RFCs |
| Unit tests, rustc | 46 of 46 |
| Oracle, rustc, `--release` | 39 of 39 |

Some of what the oracle compares: 2.7 million base64 texts, 42,065 AES-256-GCM cases, 61,685 of hashes, MACs and key derivation,
859,257 ULIDs and UUIDs, about 298,000 RS256 cases, and the 6,202 PKCS #1 v1.5 vectors of Wycheproof. Without `--release` cargo
skips the slow RSA tests.

Run with Rattle at commit `3237c1496`, Bazel 9.3.1 and rustc 1.96.1. The benchmark's 15 workloads gave the same checksums from both
compilers. No times are given here.

## Proof status

Built with `proved = False`; no contracts. Rattle proves nothing about this library. It also calls C, in
`c/gcm.c`.

## Limits

- No SHA-512, no AES-128, no other padding for RSA, no signing for real use, no UUIDs of its own but version 4. It reads any version.
- RS256 verification takes keys of 2048 to 8192 bits, as ring does. The length is counted in whole bytes, so 2041 bits are enough.
- Keys aren't wiped from memory.
- The RSA keys in `src/test_keys.rs` were made for the tests and are public.

## Licence and credits

MIT: see [LICENSE](LICENSE). It follows the names and behaviour of crates by the RustCrypto developers and others, and uses designs from BearSSL by Thomas Pornin. See [NOTICE](NOTICE).
Rattle is a separate project under the Apache License 2.0.
