# OpenSSL cross-check (third implementation)

The 8 ML-DSA-44 KAT vectors in `test-vectors/p2mr_pq_v1_kat.json` were
generated with `dilithium-py` and re-verified with the Rust `fips204` crate.
A third, independent check was done by `@Blackcoin-Dev` using **OpenSSL 3.6.4
on macOS arm64** (Homebrew). This documents how to reproduce it.

## Requirements

- OpenSSL **3.5+** with ML-DSA-44 (`mldsa44`). Check with:
  ```
  openssl list -public-key-algorithms | grep -i mldsa
  ```
- macOS example: `brew install openssl@3` then use `$(brew --prefix openssl@3)/bin/openssl`.

## What the check verifies

For each vector: the ML-DSA-44 signature is valid over the exact 32-byte
`sighash` with `context-string = "P2MR-PQ/v1"`, and the committed
`pk_hash == SHA256("P2MR-PQ/v1/pkhash" || pk)`.

## Reproduce

Run the helper (writes the DER/PEM wrapper and the verify command):

```
python verify_openssl.py --index 0 --run
```

Or manually, given `pk.bin` (1312 B), `sig.bin` (2420 B), `msg.bin` (32 B):

1. Wrap the raw public key in SubjectPublicKeyInfo under the ML-DSA-44 OID
   `2.16.840.1.101.3.4.3.17` (the helper does this for you and writes
   `openssl-check/pub.pem`).
2. Verify:
   ```
   openssl pkeyutl -verify -rawin -pubin \
     -inkey openssl-check/pub.pem \
     -in    openssl-check/msg.bin \
     -sigfile openssl-check/sig.bin \
     -pkeyopt context-string:P2MR-PQ/v1
   ```
3. Recompute the commitment:
   ```
   printf 'P2MR-PQ/v1/pkhash' | cat - openssl-check/pk.bin | openssl dgst -sha256
   ```
   (must equal the vector's `pk_hash_hex`)

## Status

- `@Blackcoin-Dev` (OpenSSL 3.6.4 / macOS arm64): all 8 signatures verified,
  all 8 `pk_hash` commitments matched. Recorded on the Darky repo issue.
- This workspace has no OpenSSL 3.5+, so `--run` is not exercised here; the
  file-format + command are provided for anyone to run.
