# P2MR PQ — reference verifier & KAT generator (v0.1.0)

Reference implementation of the opcode semantics proposed in
`bip-post-quantum-signature.mediawiki` (`OP_CHECKSIGPQ`, v1 = **ML-DSA-44**).

> **⚠️ NOT PRODUCTION CODE. NOT AUDITED. Pure-Python (not constant-time).**
> Use only to exercise the spec and generate Known-Answer Test vectors. A real
> consensus implementation must be C++ in Bitcoin Core, constant-time, and
> independently reviewed. Do not secure funds with this script.

## What it models

Given `(pk, sig, pk_hash, sighash)`, the opcode accepts **iff**:

1. `len(pk) == 1312`, `len(sig) == 2420`, `len(sighash) == 32`
2. `pk_hash == SHA256("P2MR-PQ/v1/pkhash" || pk)`
3. `ML-DSA-44.Verify(pk, sighash, sig, ctx="P2MR-PQ/v1") == true`

* `pk` / `sig` come from the **witness**.
* `pk_hash` is the 32-byte constant committed in the **leaf script**.
* `sighash` is the 32-byte **BIP-342 sighash**, treated here as an opaque
  message; computing it from a transaction is the consensus implementation's
  job, not this script's.

The signature is **pure** ML-DSA (FIPS 204), not HashML-DSA pre-hash. The ML-DSA
`context` string is what separates this use from any other use of the key.

## Install

```
py -m pip install -r requirements.txt
```

(`dilithium-py` is pure Python; it needs no compiler.)

## Use

```
# positive + negative self-tests (exit 0 on PASS)
py p2mr_pq.py selftest

# generate KAT vectors (deterministic where the backend allows)
py p2mr_pq.py vectors --n 4 --seed 000102030405060708090a0b0c0d0e0f \
  --out test-vectors/p2mr_pq_v1_kat.json

# verify a single vector supplied as hex
py p2mr_pq.py verify \
  --pk <hex> --sig <hex> --pk-hash <hex> --sighash <hex>
```

## Files

| File | Purpose |
|---|---|
| `p2mr_pq.py` | opcode semantics + `selftest` / `vectors` / `verify` CLI |
| `requirements.txt` | pinned dependency (`dilithium-py==1.5.1`) |
| `test-vectors/p2mr_pq_v1_kat.json` | generated KAT vectors |

## Vector format

Each vector contains the valid input set (`pk`, `sig`, `pk_hash`, `sighash`,
all hex) plus `expected_valid: true`, and a `negative_cases` object. Every
negative case was produced by actually running the verifier, e.g.:

* `tampered_sig`, `tampered_pk`, `wrong_pk_hash`, `wrong_sighash`, `wrong_ctx`
  → `accepted: false`
* `short_pk`, `short_sig` → `accepted: false` with a `structural_error`

## Before this can be a real BIP artifact

1. Port the opcode logic into a Bitcoin Core reference PR (C++, constant-time).
2. Cross-check against the NIST **FIPS 204 ACVP/CAVP** KATs.
3. Regenerate vectors from the C++ implementation, not this script.
4. Independent cryptographic + consensus review.

This script is a stepping stone for that work, not a substitute.
