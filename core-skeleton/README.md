# core-skeleton — OP_CHECKSIGPQ for Bitcoin Core (skeleton)

**Status: skeleton, NOT compiled.** There is no C++ toolchain in this workspace,
so this code has not been built or run here. It exists to seed a real Bitcoin
Core PR and to document exactly where the opcode plugs in.

The executed, working proof of the opcode *semantics* is the Python reference at
`ref/p2mr_pq.py` (selftest 9/9 PASS, 8 KAT vectors, `check-vectors` 8/8 OK).

## Files

| File | Purpose |
|---|---|
| `pq_checksig.h` | interface + constants; injected SHA-256 and ML-DSA-44 verifier |
| `pq_checksig.cpp` | length checks, domain-separated `pk_hash`, constant-time compare, verify |
| `interpreter_integration.md` | where/how to wire it into Bitcoin Core |

## Why injected dependencies

`CheckPQSignature` takes function pointers for:

* `Hash256Fn` — wrap Core's `CSHA256` in production.
* `MLDSA44VerifyFn` — a constant-time FIPS 204 ML-DSA-44 implementation.

This keeps the skeleton library-independent and testable with stubs.

## What a real PR must additionally do

1. Put `pq_checksig.{h,cpp}` under `src/crypto/` (or `src/script/`).
2. Add the opcode to `src/script/script.h` / `script.cpp` (an OP_SUCCESS value).
3. Add the `EvalScript` case in `src/script/interpreter.cpp` (see integration
   doc; compute the tapscript sighash and pop `pk_hash, pk, sig`).
4. Wire `SetHash256` / `SetMLDSA44Verify` at startup.
5. Bundle and audit a constant-time ML-DSA-44 implementation.
6. Add unit tests, fuzz targets, and the KAT vectors.
7. Activate via version bits.

## Safety

Do **not** merge as-is. The crypto is injected and unaudited; the activation and
error codes are placeholders. Consensus-grade ML-DSA code and review are
mandatory before any deployment.
