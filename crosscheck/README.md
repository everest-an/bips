# crosscheck — independent verification of the KAT vectors

Re-verifies `ref/test-vectors/p2mr_pq_v1_kat.json` using **`fips204`** (an
independent, pure-Rust FIPS 204 implementation) and mirrors the OP_CHECKSIGPQ
logic:

1. length checks (`pk` 1312, `sig` 2420, `sighash` 32),
2. `pk_hash == SHA256("P2MR-PQ/v1/pkhash" || pk)`,
3. ML-DSA-44 `verify(pk, sighash, sig, ctx="P2MR-PQ/v1")`.

## Result (this machine)

```
CROSS-CHECK PASS (8 vectors)
```

Every vector verifies positively, and all 9 negative cases per vector
(tampered sig/pk, wrong pk_hash, bare `SHA256(pk)`, wrong sighash, wrong ctx,
short pk/sig/sighash) match the Python expectations.

This is evidence the vectors are **interoperable across two independent
ML-DSA-44 implementations** (dilithium-py for generation, fips204 for
verification), not tied to a single library.

## Run

```
cargo run --manifest-path crosscheck/Cargo.toml -- ref/test-vectors/p2mr_pq_v1_kat.json
```

Not production code.
