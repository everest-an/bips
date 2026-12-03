#!/usr/bin/env python3
"""Reference verifier + KAT generator for the proposed OP_CHECKSIGPQ opcode.

BIP: "Post-Quantum Signature Opcode for P2MR (v1: ML-DSA-44)".

  !!! NOT PRODUCTION CODE. NOT AUDITED. Pure-Python (not constant-time). !!!

This tool exists to (a) exercise the opcode semantics described in the BIP and
(b) generate / re-check Known-Answer Test (KAT) vectors so reviewers can run
them. A real consensus implementation must be C++ in Bitcoin Core,
constant-time, and independently reviewed.

Opcode semantics modelled (see BIP):
  1. len(pk) == 1312 and len(sig) == 2420 and len(sighash) == 32
  2. pk_hash == SHA256("P2MR-PQ/v1/pkhash" || pk)
  3. ML-DSA-44.Verify(pk, sighash, sig, ctx="P2MR-PQ/v1") == true

`pk` and `sig` come from the witness; `pk_hash` is the constant committed in the
leaf script; `sighash` is the 32-byte BIP-342 sighash, treated here as an opaque
message (computing it is the consensus implementation's job).

Signature is *pure* ML-DSA (FIPS 204), not HashML-DSA pre-hash.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path

from dilithium_py.ml_dsa import ML_DSA_44

VERSION = "0.2.0"
SCHEME = "ML-DSA-44"
SCHEME_ID = 0x01
PK_LEN = 1312
SIG_LEN = 2420
SIGHASH_LEN = 32
PK_HASH_DOMAIN = b"P2MR-PQ/v1/pkhash"
CTX = b"P2MR-PQ/v1"


class OpcodeError(ValueError):
    """Structural (pre-verification) failure: the spend is invalid."""


def pk_hash(pk: bytes) -> bytes:
    return hashlib.sha256(PK_HASH_DOMAIN + pk).digest()


def _req_len(name: str, value: bytes, expected: int) -> None:
    if len(value) != expected:
        raise OpcodeError(f"{name}: length {len(value)} != {expected}")


def verify_opcode(pk: bytes, sig: bytes, expected_pk_hash: bytes,
                  sighash: bytes, ctx: bytes = CTX) -> bool:
    """Return True iff the witness satisfies OP_CHECKSIGPQ.

    Raises OpcodeError on structural failure (bad lengths); returns False on a
    cryptographic failure (hash mismatch or bad signature).
    """
    _req_len("pk", pk, PK_LEN)
    _req_len("sig", sig, SIG_LEN)
    _req_len("sighash", sighash, SIGHASH_LEN)
    _req_len("pk_hash", expected_pk_hash, 32)
    if pk_hash(pk) != expected_pk_hash:
        return False
    return bool(ML_DSA_44.verify(pk, sighash, sig, ctx=ctx))


def sign_spend(pk: bytes, sk: bytes, sighash: bytes, *,
               deterministic: bool = True) -> tuple[bytes, bytes]:
    """Build a valid witness: return (sig, pk_hash)."""
    _req_len("sighash", sighash, SIGHASH_LEN)
    sig = ML_DSA_44.sign(sk, sighash, ctx=CTX, deterministic=deterministic)
    return sig, pk_hash(pk)


def _attempt(fn) -> dict:
    try:
        return {"accepted": bool(fn())}
    except OpcodeError as exc:
        return {"accepted": False, "structural_error": str(exc)}


def _negatives(pk: bytes, sig: bytes, ph: bytes, sighash: bytes) -> dict:
    """Every negative case, computed by actually running the verifier.

    Deterministic given (pk, sig, ph, sighash), so it can be reused to re-check
    a stored KAT file.
    """
    bad_sig = bytearray(sig)
    bad_sig[0] ^= 0x01
    bad_pk = bytearray(pk)
    bad_pk[0] ^= 0x01
    wrong_ph = bytearray(ph)
    wrong_ph[0] ^= 0x01
    wrong_sh = bytearray(sighash)
    wrong_sh[0] ^= 0x01
    raw_ph = hashlib.sha256(pk).digest()  # BAD: no domain separation

    return {
        "tampered_sig": _attempt(lambda: verify_opcode(pk, bytes(bad_sig), ph, sighash)),
        "tampered_pk": _attempt(lambda: verify_opcode(bytes(bad_pk), sig, ph, sighash)),
        "wrong_pk_hash": _attempt(lambda: verify_opcode(pk, sig, bytes(wrong_ph), sighash)),
        "raw_sha256_pk_hash": _attempt(lambda: verify_opcode(pk, sig, raw_ph, sighash)),
        "wrong_sighash": _attempt(lambda: verify_opcode(pk, sig, ph, bytes(wrong_sh))),
        "wrong_ctx": _attempt(lambda: verify_opcode(pk, sig, ph, sighash, ctx=b"P2MR-PQ/v1-wrong")),
        "short_pk": _attempt(lambda: verify_opcode(pk[:-1], sig, ph, sighash)),
        "short_sig": _attempt(lambda: verify_opcode(pk, sig[:-1], ph, sighash)),
        "short_sighash": _attempt(lambda: verify_opcode(pk, sig, ph, sighash[:-1])),
    }


def _seed(seed_hex: str | None) -> None:
    if not seed_hex:
        return
    try:
        ML_DSA_44.set_drbg_seed(bytes.fromhex(seed_hex))
    except Exception as exc:  # best-effort reproducibility only
        print(f"warning: set_drbg_seed failed ({exc}); using OS randomness",
              file=sys.stderr)


def gen_vectors(n: int, seed_hex: str | None = None) -> list[dict]:
    _seed(seed_hex)
    out: list[dict] = []
    for i in range(n):
        pk, sk = ML_DSA_44.keygen()
        sighash = hashlib.sha256(b"P2MR-PQ/v1/kat-msg" + i.to_bytes(4, "big")).digest()
        sig = ML_DSA_44.sign(sk, sighash, ctx=CTX, deterministic=True)
        ph = pk_hash(pk)
        out.append({
            "id": f"p2mr-pq-v1-{i:04d}",
            "scheme": SCHEME,
            "scheme_id": SCHEME_ID,
            "ctx_hex": CTX.hex(),
            "sighash_len": SIGHASH_LEN,
            "sighash_hex": sighash.hex(),
            "pk_len": len(pk),
            "pk_hex": pk.hex(),
            "sig_len": len(sig),
            "sig_hex": sig.hex(),
            "pk_hash_hex": ph.hex(),
            "expected_valid": verify_opcode(pk, sig, ph, sighash),
            "negative_cases": _negatives(pk, sig, ph, sighash),
        })
    return out


def check_vectors(path: str) -> int:
    """Re-verify a stored KAT file: positive result and every negative case."""
    doc = json.loads(Path(path).read_text(encoding="utf-8"))
    vecs = doc.get("vectors", [])
    ok = True
    for v in vecs:
        pk = bytes.fromhex(v["pk_hex"])
        sig = bytes.fromhex(v["sig_hex"])
        ph = bytes.fromhex(v["pk_hash_hex"])
        sh = bytes.fromhex(v["sighash_hex"])
        row_ok = bool(verify_opcode(pk, sig, ph, sh)) == bool(v["expected_valid"])
        got = _negatives(pk, sig, ph, sh)
        for name, res in got.items():
            exp = v.get("negative_cases", {}).get(name)
            if exp is None or bool(res.get("accepted")) != bool(exp.get("accepted")):
                row_ok = False
        ok = ok and row_ok
        print(f"[{'OK' if row_ok else 'FAIL'}] {v['id']}")
    print("CHECK-VECTORS", "PASS" if ok else "FAIL", f"({len(vecs)} vectors)")
    return 0 if ok else 1


def selftest() -> int:
    pk, sk = ML_DSA_44.keygen()
    sighash = hashlib.sha256(b"selftest").digest()
    sig, ph = sign_spend(pk, sk, sighash)

    bad_sig = bytearray(sig)
    bad_sig[0] ^= 0x01
    wrong_ph = bytearray(ph)
    wrong_ph[0] ^= 0x01
    wrong_sh = bytearray(sighash)
    wrong_sh[0] ^= 0x01
    raw_ph = hashlib.sha256(pk).digest()

    results: list[tuple[str, bool, bool]] = [
        ("valid_accepted", verify_opcode(pk, sig, ph, sighash), True),
        ("tampered_sig_rejected", verify_opcode(pk, bytes(bad_sig), ph, sighash), False),
        ("wrong_pk_hash_rejected", verify_opcode(pk, sig, bytes(wrong_ph), sighash), False),
        ("raw_sha256_pk_hash_rejected", verify_opcode(pk, sig, raw_ph, sighash), False),
        ("wrong_sighash_rejected", verify_opcode(pk, sig, ph, bytes(wrong_sh)), False),
        ("wrong_ctx_rejected", verify_opcode(pk, sig, ph, sighash, ctx=b"nope"), False),
    ]
    for name, fn in (
        ("short_pk_raises", lambda: verify_opcode(pk[:-1], sig, ph, sighash)),
        ("short_sig_raises", lambda: verify_opcode(pk, sig[:-1], ph, sighash)),
        ("short_sighash_raises", lambda: verify_opcode(pk, sig, ph, sighash[:-1])),
    ):
        try:
            fn()
            results.append((name, False, True))  # should have raised
        except OpcodeError:
            results.append((name, True, True))

    ok = True
    for name, got, want in results:
        good = got == want
        ok = ok and good
        print(f"[{'OK' if good else 'FAIL'}] {name}: got={got} want={want}")
    print("SELFTEST", "PASS" if ok else "FAIL")
    return 0 if ok else 1


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--version", action="version", version=VERSION)
    sub = parser.add_subparsers(dest="cmd", required=True)

    sub.add_parser("selftest", help="run positive/negative self-tests")

    pv = sub.add_parser("vectors", help="generate KAT vectors")
    pv.add_argument("--n", type=int, default=8)
    pv.add_argument("--seed", default=None, help="optional DRBG seed (hex, 48 bytes)")
    pv.add_argument("--out", required=True)

    pc = sub.add_parser("check-vectors", help="re-verify a stored KAT file")
    pc.add_argument("--file", required=True)

    pf = sub.add_parser("verify", help="verify a single vector from hex")
    pf.add_argument("--pk", required=True)
    pf.add_argument("--sig", required=True)
    pf.add_argument("--pk-hash", required=True, dest="pk_hash")
    pf.add_argument("--sighash", required=True)

    args = parser.parse_args(argv)

    if args.cmd == "selftest":
        return selftest()

    if args.cmd == "vectors":
        vecs = gen_vectors(args.n, args.seed)
        out = Path(args.out)
        out.parent.mkdir(parents=True, exist_ok=True)
        doc = {
            "spec": "BIP: Post-Quantum Signature Opcode for P2MR (v1: ML-DSA-44)",
            "scheme": SCHEME,
            "scheme_id": SCHEME_ID,
            "ctx_hex": CTX.hex(),
            "count": len(vecs),
            "vectors": vecs,
        }
        out.write_text(json.dumps(doc, indent=2), encoding="utf-8")
        all_pos = all(v["expected_valid"] for v in vecs)
        any_neg = any(c["accepted"] for v in vecs for c in v["negative_cases"].values())
        print(f"wrote {len(vecs)} vector(s) -> {out}")
        print(f"all expected_valid = {all_pos}; any negative accepted = {any_neg}")
        return 0 if (all_pos and not any_neg) else 2

    if args.cmd == "check-vectors":
        return check_vectors(args.file)

    if args.cmd == "verify":
        try:
            ok = verify_opcode(
                bytes.fromhex(args.pk), bytes.fromhex(args.sig),
                bytes.fromhex(args.pk_hash), bytes.fromhex(args.sighash),
            )
        except OpcodeError as exc:
            print(json.dumps({"valid": False, "structural_error": str(exc)}))
            return 1
        print(json.dumps({"valid": ok}))
        return 0 if ok else 1

    return 1


if __name__ == "__main__":
    raise SystemExit(main())
