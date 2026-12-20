#!/usr/bin/env python3
"""OpenSSL cross-check for the P2MR-PQ KAT vectors (third implementation).

Requires OpenSSL 3.5+ with ML-DSA-44 (mldsa44). Not run in this workspace
(no OpenSSL 3.5+ here). The record that it works is from @Blackcoin-Dev on
OpenSSL 3.6.4 / macOS arm64.

For each vector it:
  1. decodes pk (1312 B), sig (2420 B), sighash (32 B), pk_hash (32 B);
  2. writes pk.bin / sig.bin / msg.bin and a SubjectPublicKeyInfo PEM
     (wrapping the raw ML-DSA-44 pk under OID 2.16.840.1.101.3.4.3.17);
  3. recomputes pk_hash = SHA256("P2MR-PQ/v1/pkhash" || pk) and checks it;
  4. prints (or runs, with --run) the pkeyutl verify command.

Usage:
  python verify_openssl.py [path-to-kat.json] [--index N] [--run]
"""

import base64
import hashlib
import json
import os
import shutil
import subprocess
import sys

PK_HASH_DOMAIN = b"P2MR-PQ/v1/pkhash"
CTX = b"P2MR-PQ/v1"

# ML-DSA-44 OID 2.16.840.1.101.3.4.3.17  (06 09 60 86 48 01 65 03 04 03 11)
OID_MLDSA44 = bytes.fromhex("0609608648016503040311")
NULL = b"\x05\x00"


def der_len(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(b)]) + b


def der_seq(content: bytes) -> bytes:
    return b"\x30" + der_len(len(content)) + content


def der_bitstring(data: bytes) -> bytes:
    return b"\x03" + der_len(len(data) + 1) + b"\x00" + data


def spki_pem(pk: bytes) -> str:
    alg_id = der_seq(OID_MLDSA44 + NULL)
    spki = der_seq(alg_id + der_bitstring(pk))
    b64 = base64.b64encode(spki).decode()
    lines = [b64[i : i + 64] for i in range(0, len(b64), 64)]
    return "-----BEGIN PUBLIC KEY-----\n" + "\n".join(lines) + "\n-----END PUBLIC KEY-----\n"


def main() -> int:
    args = sys.argv[1:]
    kat = "ref/test-vectors/p2mr_pq_v1_kat.json"
    idx = 0
    run = False
    i = 0
    while i < len(args):
        a = args[i]
        if a == "--index":
            idx = int(args[i + 1])
            i += 2
            continue
        if a == "--run":
            run = True
            i += 1
            continue
        kat = a
        i += 1

    doc = json.load(open(kat, encoding="utf-8"))
    v = doc["vectors"][idx]
    pk = bytes.fromhex(v["pk_hex"])
    sig = bytes.fromhex(v["sig_hex"])
    msg = bytes.fromhex(v["sighash_hex"])
    expect_ph = bytes.fromhex(v["pk_hash_hex"])

    outdir = "openssl-check"
    os.makedirs(outdir, exist_ok=True)
    with open(f"{outdir}/pk.bin", "wb") as f:
        f.write(pk)
    with open(f"{outdir}/sig.bin", "wb") as f:
        f.write(sig)
    with open(f"{outdir}/msg.bin", "wb") as f:
        f.write(msg)
    with open(f"{outdir}/pub.pem", "w") as f:
        f.write(spki_pem(pk))

    ph = hashlib.sha256(PK_HASH_DOMAIN + pk).digest()
    print(f"vector: {v['id']}")
    print(f"pk_hash matches: {ph == expect_ph}")

    cmd = [
        "openssl", "pkeyutl", "-verify", "-rawin", "-pubin",
        "-inkey", f"{outdir}/pub.pem",
        "-in", f"{outdir}/msg.bin",
        "-sigfile", f"{outdir}/sig.bin",
        "-pkeyopt", f"context-string:{CTX.decode()}",
    ]
    print("command:", " ".join(cmd))
    if run and shutil.which("openssl"):
        r = subprocess.run(cmd, capture_output=True, text=True)
        print("exit:", r.returncode)
        print("stdout:", r.stdout.strip())
        print("stderr:", r.stderr.strip())
    else:
        print("(openssl not on PATH or --run not given; files written under openssl-check/)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
