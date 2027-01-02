<h1 align="center">rattle-crypto</h1>

<p align="center"><em>The names that you already import.</em></p>

Code that hashes or encrypts starts with a line like `use sha2::Sha256`. Here that line becomes `use rattle_crypto::sha2::Sha256`,
since each module has the names of the crate that it replaces.

rattle-crypto has hashes, MACs, key derivation, AES-256-GCM, base64, RS256 verification, random bytes, ULIDs and UUIDs for Rattle.

SHA-256, HMAC, HKDF, BLAKE2s, AES-256-GCM, base64, RS256 verification and the text forms of ULIDs and UUIDs are
**proved to compute what their standards define**, when Rattle builds them: see [Proof status](#proof-status).

**It has had no security audit, how long it takes isn't proved, and keys aren't wiped from memory.**

**AES-256-GCM is slow when Rattle builds it**, about 7 times slower than the `aes-gcm` crate on 64 KiB, since the proved code uses no AES
instructions. Cargo's build uses them and is faster than the crate there, but that code is **tested, not proved**.

| Module | Replaces, and was compared with |
|---|---|
| `sha2`: SHA-256 | sha2 0.10.9 |
| `hmac`, `hkdf` | hmac 0.12.1, hkdf 0.12.4 |
| `blake2`: BLAKE2s without a key | blake2 0.10.6 |
| `aes_gcm`: AES-256-GCM, 96-bit nonces | aes-gcm 0.11.1 |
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
bazel_dep(name = "rattle")
local_path_override(module_name = "rattle", path = "/path/to/rattle/rattle")

bazel_dep(name = "rattle_crypto")
git_override(
    module_name = "rattle_crypto",
    remote = "https://github.com/ChrisPachulski/rattle-crypto.git",
    branch = "main",  # or pin it: commit = "..."
)
```

and in `BUILD.bazel`, `"@rattle_crypto//:rattle_crypto"` among the `deps` of a rule. `rattle` is the `rattle/` folder of a checkout
of Rattle whose compiler is built. Bazel reads overrides only from the module that you build, so name both there.

With cargo: `rattle_crypto = { git = "https://github.com/ChrisPachulski/rattle-crypto" }`. What cargo builds isn't proved, only
tested: see [Proof status](#proof-status).

Neither build has C or assembly in it unless you ask for it. Cargo's build has `unsafe` code that calls the processor's instructions, in two
files of `twin/`.

### AES instructions in Rattle's build

Off by default, since this part isn't proved. To switch it on, put this in your `.bazelrc`, and `cc_deps = []` into each
`rattle_binary` and `rattle_test` above this library:

```
build --define=rattle_crypto_aes=instructions
```

AES-256-GCM then runs C code on processors that have AES, PCLMULQDQ and AVX, and the proved code on others. **You then trust that
`native/gcm/c/gcm.c`, its compiler and the link do what the two contracts in `native/gcm/src/lib.rt` say**: that it seals and opens as the
definition of AES-256-GCM does, or leaves the text alone and says that it can't. What is built on those contracts is proved from them.

## How it works

```mermaid
%%{init: {"flowchart": {"defaultRenderer": "elk"}} }%%
flowchart TD
    specs["specs/: the standards, as definitions"] --> check{"Rattle: does the code meet its contracts?"}
    code["proved/: the code, with contracts"] --> check
    check -->|"no"| stop["no build"]
    check -->|"yes"| api["src/: the names of the usual crates"]
    code -->|"tools/make_twin.py takes the contracts out"| twin["twin/: for cargo, not proved"]
    fast["tools/twin_overrides/: AES and vector instructions, tested"] --> twin
    twin --> api
    class specs,code,fast source
    class check,twin,stop step
    class api output
    classDef source fill:#2a4858,stroke:#00f0ff,color:#e0e0e0
    classDef step fill:#1a1a2a,stroke:#8888cc,color:#c0c0c0
    classDef output fill:#1a3a2a,stroke:#00ff88,color:#e0e0e0
```

As far as the source shows, no branch and no table index depends on a secret, with two exceptions: decoding base64 branches on whether
the text is valid, and where it isn't, and writing a ULID looks its digits up in a table. AES is bitsliced, GHASH multiplies
integers and base64 computes its symbols, or finds them by a shuffle within a register. Nobody has checked the compiled code for that.

## Tests

```sh
bazel build //proved/...        # checks every proof
bazel test //:rattle_crypto_test   # the unit tests, built by Rattle
cargo test                      # the same, built by rustc
(cd twin && cargo test --release)   # the code with processor instructions, against plain code
(cd oracle && cargo test --release)   # against the real crates
bazel run //bench:bench_crypto   # also: cd bench && cargo run --release
```

| | Passed |
|---|---|
| Proofs, Rattle | all of `proved/` |
| Unit tests, Rattle | 42 of 42 |
| Unit tests, rustc | 42 of 42, with vectors from NIST, FIPS and the RFCs |
| Code with processor instructions, rustc | 5 of 5 |
| Oracle, rustc, `--release` | 42 of 42 |
| Wycheproof and NIST vectors, rustc | 6 of 6 |
| The C of `native/gcm` by itself, with both sets of vectors | 6 of 6 |

Some of what the oracle compares: 2.8 million base64 texts, 61,329 AES-256-GCM cases, each with AES instructions and without, 61,685
of hashes, MACs and key derivation, 859,257 ULIDs and UUIDs, about 298,000 RS256 cases, and the 6,202 PKCS #1 v1.5 vectors of
Wycheproof. `oracle/tests/vectors.rs` runs Wycheproof's vectors for AES-256-GCM, HMAC and HKDF, and NIST's for AES-256-GCM, HMAC and
SHA-256. NIST's files aren't included: the top of that file says how to run them. Without `--release` cargo skips the slow RSA
tests.

`agree/` computes nine checksums over 150,300 results, and Rattle's build and cargo's gave the same ones.

Run with Rattle at commit `3237c1496`, Bazel 9.4.0 and rustc 1.96.1.

## Speed

Microseconds, medians of 11 rounds. The host wasn't quiet, and macOS held its processor at 84 to 86 percent of its speed, so take the times as
rough; the comparisons are from within the rounds. [bench/RESULTS.md](bench/RESULTS.md) has all of it, with four rivals in Rattle.

| | This library, Rattle | This library, cargo | The crates |
|---|---|---|---|
| SHA-256 of 1 MiB | 3,121 | 3,955 | 4,265 |
| HMAC-SHA-256 of about 80 bytes | 0.99 | 1.25 | 1.33 |
| AES-256-GCM, encrypt 64 KiB | 215 * | 23 | 31 |
| AES-256-GCM, encrypt 256 bytes | 1.6 * | 0.21 | 0.30 |
| base64, encode 1 MiB | 283 | 206 | 581 |
| base64, decode 1 MiB | 513 | 748 | 618 |
| RS256, verify with 2048 bits | 36 | 43 | 19 |

\* Measured by itself, after a faster GHASH was added; the rest of the table is from before it. With the
[switch for AES instructions](#aes-instructions-in-rattles-build) it was 23 and 0.29, which is trusted C and not proved.

Built by Rattle, it was faster than the crates in all 11 rounds on SHA-256, HMAC and both directions of base64. Cargo's build was faster in
at least 10 rounds on SHA-256, HMAC, AES-256-GCM with 64 KiB and encoding base64. With 256 bytes it won 9, which we don't count as faster.

On processors without AES, PCLMULQDQ and AVX, cargo's build runs the copy of the proved AES-256-GCM, which takes about 880 microseconds for 64 KiB.

## Proof status

`proved/` has no axiom, no `unproved` and no `proved = False`, and its contracts say what the code returns. Some of them:

```
sha256(data: &[u8]) -> [u8; 32]
    ensures { length data.now ≤ 2 ^ 61 - 1 → result ≡ fips256.sha256 data.now }

HmacSha256::finalize(self) -> [u8; 32]
    ensures { (key m : List ℕ) → length m ≤ 2 ^ 61 - 65 → specs.Keyed self key m → result ≡ rfc2104.hmac key m }

Aes256Gcm::open_in_place(&self, iv, aad, text, tag) -> bool
    ensures opened { result ≡ true → (length tag.now ≡ 16) × (length aad.now ≤ 2 ^ 61 - 1)
        × (seal aes_gcm self.now iv.now aad.now text.new ≡ Ok (text.old ++ tag.now)) }

decode(url: bool, mode: Padding, input: &[u8]) -> Result<Vec<u8>, DecodeError>
    ensures exact { (x : List ℕ) → (result ≡ Ok x) ↔ specs.is_encoding url mode x input.now }

rsa::verify(n, e, message, signature) -> bool
    ensures standard { result ≡ true ↔ (specs.acceptable n.now e.now message.now signature.now
        × rfc8017.Valid n.now e.now message.now signature.now) }
```

The definitions on the right were written from FIPS 180-4, FIPS 197, SP 800-38D, RFC 2104, 4648, 5869, 7693, 8017 and 9562, and
each proof is as good as its definition. They are short, in `proved/*/specs/`, so read them. Known answers of the standards are
proved about those of SHA-256, HMAC, AES-256-GCM, BLAKE2s, RSA and base64.

What isn't proved:

- **Timing**, and that keys leave memory. Nothing is wiped.
- **`src/`**, which gives the cores the names of the crates and is built with `proved = False`; `rand`; and `rsa_test_signing`.
- **`twin/`, so everything that cargo builds.** It is the same code without its contracts, and BLAKE2s and AES use plain words
  there instead of vectors, which stable Rust lacks. Two files are other code: `twin/src/gcm/hardware.rs` is AES-256-GCM with the
  processor's AES and carry-less multiply instructions, and `twin/src/base64/vectors.rs` encodes base64 with SSSE3 or AVX2. They run
  where the processor has those, and else the copies do. Tests compare them with the copies and the crates.
- **Security itself.** That a cipher or a hash can't be broken is an assumption, as everywhere.

## Limits

- No SHA-512, no AES-128, no other padding for RSA, no signing for real use, no UUIDs of its own but version 4. It reads any version.
- Reading a ULID whose first character is above `7` drops its two highest bits, as the `ulid` crate does. The ULID
  specification says to refuse it.
- The proved AES-256-GCM needs memory for a copy of the text, also where it works in place.
- RS256 verification takes keys of 2048 to 8192 bits, as ring does. The length is counted in whole bytes, so 2041 bits are enough.
- Keys aren't wiped from memory.
- The RSA keys in `src/test_keys.rs` were made for the tests and are public.

## Licence and credits

MIT: see [LICENSE](LICENSE), except for what `proved/` and `twin/` took from projects under the Apache License 2.0. [NOTICE](NOTICE)
names every source, with its commit and licence:

- AES-256-GCM, with its definition and proofs, and a part of BLAKE2s are from
  [rattlebell/fundamentals](https://github.com/rattlebell/fundamentals) (Apache-2.0). The AES and the GHASH
  that take sixteen blocks at a time were added here.
- The definition of SHA-256 and a part of its proofs, and the starts of HKDF's and base64's definitions, are by Mike Kelly (MIT); that
  of SHA-256 goes back to HACL* (Apache-2.0).
- The names and behaviour follow crates by the RustCrypto developers and others.

Rattle is a separate project under the Apache License 2.0.
