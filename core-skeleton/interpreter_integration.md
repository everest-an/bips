# Bitcoin Core integration notes — OP_CHECKSIGPQ (ML-DSA-44)

Skeleton only. **Not compiled** in this workspace (no C++ toolchain). This
document maps the skeleton onto real Bitcoin Core files. Do **not** open this as
a Core PR until the BIP is discussed and a constant-time ML-DSA-44 dependency is
chosen and reviewed.

## 1. Opcode value

BIP-342 makes every currently-undefINED opcode in the tapscript OP_SUCCESS set
anyone-can-spend. Reassigning one of those to a real opcode is a **soft fork**.
Pick one OP_SUCCESS value, e.g. `0x5x`/`0x6x`/`0x8x`/`0x9x`/`0xbx` from the
BIP-342 list, and add it to:

- `src/script/script.h` — `enum opcodetype { ... OP_CHECKSIGPQ = 0x?? ... }`
- `src/script/script.cpp` — `GetOpName()` mapping for debugging.

Before activation the value stays OP_SUCCESS (accepted by old nodes); after
activation `EvalScript` executes it.

## 2. EvalScript dispatch

In `src/script/interpreter.cpp`, inside the `EvalScript` loop, add a `case` for
the new opcode in `SIGVERSION_TAPSCRIPT` (and reject it under
`SIGVERSION_BASE`/`WITNESS_V0`). Semantics (stack top = `stack.back()`):

```
case OP_CHECKSIGPQ: {
    // witness initial stack: [sig, pk]; leaf script pushes pk_hash
    // so top->bottom is: pk_hash, pk, sig
    if (stack.size() < 3) return set_error(SCRIPT_ERR_INVALID_STACK_OPERATION);
    valtype pk_hash = stacktop(-1);  // 32 bytes
    valtype pk      = stacktop(-2);  // 1312 bytes
    valtype sig     = stacktop(-3);  // 2420 bytes
    if (pk_hash.size() != 32) return set_error(SCRIPT_ERR_PUBKEYTYPE);
    // Compute the BIP-342 sighash for this leaf:
    uint256 sighash;
    if (!SignatureHash(tapscript, txTo, nIn, nHashType, amount, sigversion,
                       execdata, &sighash)) return false;
    if (!pq::CheckPQSignature(pk, sig, pk_hash.data(), sighash.data()))
        return set_error(SCRIPT_ERR_SIG_NULLFAIL /* or a new code */);
    popstack(stack); popstack(stack); popstack(stack);
    stack.push_back(vchTrue);
}
```

Notes:
- `SignatureHash(...)` is the same call tapscript `OP_CHECKSIG` uses; the leaf
  version/script (including `pk_hash`) is committed via the tapleaf hash.
- Add a dedicated `SCRIPT_ERR_*` for PQ failures (e.g. `SCRIPT_ERR_PQ_SIG`).
- Validate lengths **before** hashing/verifying; reject non-canonical sizes.
- The canonical leaf is `<32-byte pk_hash> OP_CHECKSIGPQ`; consensus only needs
  the opcode semantics, but wallets SHOULD emit exactly this template.

## 3. Verification flags / activation

- Add a `SCRIPT_VERIFY_*` flag in `src/script/interpreter.h` if you want policy
  gating separate from consensus activation.
- Deploy via version bits: `src/consensus/params.h` (`VBDeploymentInfo` /
  `BIP9Deployment`), `src/versionbits.cpp`, `src/chainparams.cpp`.
- Failure must be **fail-closed**: if the ML-DSA verifier is unavailable, the
  opcode invalidates the input.

## 4. Dependencies

Bundle a **constant-time** FIPS 204 ML-DSA-44 implementation and adapt it to
`MLDSA44VerifyFn`. Candidates: `mldsa-native`, the `libbitcoinpqc` ML-DSA code
(referenced by BIP-360), or another audited FIPS 204 implementation. Audit it
for timing/side channels and fault resistance; this is the hardest part.

## 5. Tests to add

- `src/test/script_tests.cpp` + `src/test/data/script_tests.json`: positive and
  negative vectors (length, pk_hash mismatch, bad sig, wrong sighash, wrong
  ctx).
- Fuzz: `src/test/fuzz/script.cpp` and `src/test/fuzz/script_flags.cpp`
  (exercises OP_SUCCESS -> opcode activation boundary).
- Unit tests mirroring `ref/p2mr_pq.py selftest` and the 8 KAT vectors.
- Interop: verify the Python KAT file against the C++ path.

## 6. Weight / policy

- The input carries ~1312 + 2420 + 34 witness bytes (~3.8 kB; ~0.95 kvB).
- Price under normal weight accounting; no discount.
- Add a relay/mempool bound on the number of `OP_CHECKSIGPQ` executions per
  transaction to bound worst-case ~21 µs verifications.

## 7. Do NOT

- Do not use a variable-time or floating-point ML-DSA implementation.
- Do not let `pk_hash` be attacker-controlled at spend (commit it in the leaf).
- Do not activate without the BIP being discussed and vectors cross-checked
  against NIST FIPS 204 ACVP/CAVP.
