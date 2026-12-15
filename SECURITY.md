# Security

## Reporting a vulnerability

Report suspected security vulnerabilities privately through GitHub's private vulnerability reporting for this repository. Include the exact git commit SHA, platform, and the smallest reproducing input or program.

## Operator obligations

Callers and operators must uphold the following boundaries (protocol definitions and conformance test vectors live in the [BLINCS Specification](https://servil-software-factory.github.io/blincs-paper/BLINCS_SPEC.pdf)):

- **Authenticate the verifying key (`SignetId`):** verify against an expected `SignetId` obtained from a pinned configuration or authenticated channel.
- **Per-key signing budget (`10^9` signatures per key):** keep aggregate signing across all copies, replicas, and retries of a key within one billion signatures (`blincs` is stateless and leaves lifetime enforcement to operators, e.g., via aggregate signing rate × key lifespan). Modeled FORS occupancy degrades gradually past the budget.
- **Randomness and OS RNG failure:**
  - Host `Signet::imprint` and `imprint_with` draw 32 fresh bytes from the OS CSPRNG (`getrandom(2)` on Linux, `getentropy(2)` on macOS, `BCryptGenRandom` on Windows) on every call and mix them into a fast-key-erasure ratcheting key seeded from the local state file, overwriting the in-memory key on every draw. On any OS CSPRNG error, signing panics immediately.
  - `#![no_std]` `CompactSignet` callers must supply 32 fresh bytes from a 256-bit-strength hardware TRNG/RBG on every production signing call and abort on any RNG error.
  - Provision the `Randomness` state file as a dedicated private 32-byte regular file (`0600` on Unix) inside a private directory on a local filesystem whose ancestor directories are writable only by the signing user or system administrator. On Windows, restrict access through the directory's inherited ACLs; the library rejects reparse points on the state file but does not check ACLs. Re-run `Randomness::initialize` in child processes after `fork()` or after restoring a live VM snapshot.
- **Key generation & seed entropy:** create new keys with `Signet::generate(&rng)`. `Signet::from_seed` expands any 64-byte seed (`sk_seed || P`) directly; supply full-entropy seeds, never passwords or low-entropy strings.
- **Repeatable streaming producer (`Signet::imprint_with`):** pass the original message or stream directly to `imprint`/`imprint_with` and `verify`/`verify_with`. `imprint_with` reads the stream twice and returns `Err(ImprintError::StreamChanged)` if the bytes or length change between passes.
- **Fault hardening (`glitch-hardening`) & Crash-Only fail-stop:** default signing runs pre-output self-verification (`verify_core`, optional in the specification and on by default in `blincs`) before returning a signature and panics immediately on any self-verify, cache-integrity (`C3`), or OS CSPRNG failure. On physically exposed hardware, enable the `glitch-hardening` Cargo feature to run two independent signing passes and compare them in constant time (behind `core::hint::black_box` barriers) before `verify_core`. Build production signers with `panic = "abort"` and keep signing calls outside `std::panic::catch_unwind` (never inspect caller-supplied buffers such as `CompactSignet::imprint_into`'s `out` after a panic).
- **Memory retention:** `seed`, derived `SecretKey`, and per-thread signing scratch remain in process memory until the thread or process exits; `TopCache` holds only public layer-2 Merkle digests, integrity-checked by `C3`. Verification keeps separate stack state and allocates zero heap memory.

## Timing and secret independence

In `blincs` and `blincs-verify` Rust code, branches and memory indices during signing and verification depend only on public inputs or values reconstructible from the message and signature. Secret bytes are copied or hashed only by `blake3-servil-core`, whose assembly kernels are Z3-proved branch- and address-independent of keys and inputs; constant-time digest comparison uses `blake3-servil-core`'s branchless `Hash::eq`.
