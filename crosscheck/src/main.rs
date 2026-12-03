// Cross-check: independently verify the Python-generated KAT vectors using
// `fips204` (an independent FIPS 204 implementation) and mirror the
// OP_CHECKSIGPQ semantics (SHA-256 pk_hash + ML-DSA-44 verify).
//
// Not production code. Purpose: prove the 8 vectors are not an artifact of a
// single library, and that the opcode's accept/reject logic is reproducible.

use std::collections::HashMap;
use std::convert::TryInto;

use fips204::ml_dsa_44;
use fips204::traits::{SerDes, Verifier};
use serde::Deserialize;
use sha2::{Digest, Sha256};

const PK_LEN: usize = 1312;
const SIG_LEN: usize = 2420;
const SIGHASH_LEN: usize = 32;
const PK_HASH_DOMAIN: &[u8] = b"P2MR-PQ/v1/pkhash";
const CTX: &[u8] = b"P2MR-PQ/v1";

#[derive(Deserialize)]
struct Doc {
    vectors: Vec<Vector>,
}

#[derive(Deserialize)]
struct Vector {
    id: String,
    pk_hex: String,
    sig_hex: String,
    pk_hash_hex: String,
    sighash_hex: String,
    expected_valid: bool,
    negative_cases: HashMap<String, NegCase>,
}

#[derive(Deserialize)]
struct NegCase {
    accepted: bool,
}

fn attempt<F: FnOnce() -> Result<bool, String>>(f: F) -> bool {
    matches!(f(), Ok(true))
}

fn verify_opcode(
    pk: &[u8],
    sig: &[u8],
    expect_pk_hash: &[u8],
    sighash: &[u8],
    ctx: &[u8],
) -> Result<bool, String> {
    if pk.len() != PK_LEN || sig.len() != SIG_LEN || sighash.len() != SIGHASH_LEN
        || expect_pk_hash.len() != 32
    {
        return Ok(false); // structural failure -> not accepted
    }

    // pk_hash = SHA256(domain || pk)
    let mut h = Sha256::new();
    h.update(PK_HASH_DOMAIN);
    h.update(pk);
    let computed = h.finalize();
    if computed.as_slice() != expect_pk_hash {
        return Ok(false);
    }

    let pk_arr: [u8; PK_LEN] = pk.try_into().map_err(|_| "pk len".to_string())?;
    let sig_arr: [u8; SIG_LEN] = sig.try_into().map_err(|_| "sig len".to_string())?;
    let vk = ml_dsa_44::PublicKey::try_from_bytes(pk_arr).map_err(|e| e.to_string())?;
    Ok(vk.verify(sighash, &sig_arr, ctx))
}

fn negatives(pk: &[u8], sig: &[u8], ph: &[u8], sh: &[u8]) -> Vec<(&'static str, bool)> {
    let mut s2 = sig.to_vec();
    if !s2.is_empty() { s2[0] ^= 1; }
    let mut p2 = pk.to_vec();
    if !p2.is_empty() { p2[0] ^= 1; }
    let mut h2 = ph.to_vec();
    if !h2.is_empty() { h2[0] ^= 1; }
    let mut m2 = sh.to_vec();
    if !m2.is_empty() { m2[0] ^= 1; }

    let mut raw = Sha256::new();
    raw.update(pk);
    let raw_ph = raw.finalize().to_vec();

    let tmp: [(&'static str, bool); 9] = [
        ("tampered_sig", attempt(|| verify_opcode(pk, &s2, ph, sh, CTX))),
        ("tampered_pk", attempt(|| verify_opcode(&p2, sig, ph, sh, CTX))),
        ("wrong_pk_hash", attempt(|| verify_opcode(pk, sig, &h2, sh, CTX))),
        ("raw_sha256_pk_hash", attempt(|| verify_opcode(pk, sig, &raw_ph, sh, CTX))),
        ("wrong_sighash", attempt(|| verify_opcode(pk, sig, ph, &m2, CTX))),
        ("wrong_ctx", attempt(|| verify_opcode(pk, sig, ph, sh, b"P2MR-PQ/v1-wrong"))),
        ("short_pk", attempt(|| verify_opcode(&pk[..pk.len().saturating_sub(1)], sig, ph, sh, CTX))),
        ("short_sig", attempt(|| verify_opcode(pk, &sig[..sig.len().saturating_sub(1)], ph, sh, CTX))),
        ("short_sighash", attempt(|| verify_opcode(pk, sig, ph, &sh[..sh.len().saturating_sub(1)], CTX))),
    ];
    tmp.to_vec()
}

fn main() {
    let path = std::env::args()
        .nth(1)
        .unwrap_or_else(|| "ref/test-vectors/p2mr_pq_v1_kat.json".to_string());
    let data = std::fs::read_to_string(&path).expect("read KAT json");
    let doc: Doc = serde_json::from_str(&data).expect("parse KAT json");

    let mut ok = true;
    let mut n = 0usize;
    for v in &doc.vectors {
        let pk = hex::decode(&v.pk_hex).expect("pk hex");
        let sig = hex::decode(&v.sig_hex).expect("sig hex");
        let ph = hex::decode(&v.pk_hash_hex).expect("pk_hash hex");
        let sh = hex::decode(&v.sighash_hex).expect("sighash hex");

        let pos = verify_opcode(&pk, &sig, &ph, &sh, CTX).unwrap_or(false);
        let pos_ok = pos == v.expected_valid;

        let mut neg_ok = true;
        let negs = negatives(&pk, &sig, &ph, &sh);
        for (name, accepted) in &negs {
            match v.negative_cases.get(*name) {
                Some(c) if c.accepted == *accepted => {}
                other => {
                    neg_ok = false;
                    eprintln!(
                        "  {} negative `{}` mismatch: rust accepted={} json={:?}",
                        v.id, name, accepted, other.map(|c| c.accepted)
                    );
                }
            }
        }

        let row = pos_ok && neg_ok;
        ok &= row;
        n += 1;
        println!(
            "[{}] {} pos={} negs_ok={}",
            if row { "OK" } else { "FAIL" },
            v.id,
            pos,
            neg_ok
        );
    }
    println!(
        "CROSS-CHECK {} ({} vectors)",
        if ok { "PASS" } else { "FAIL" },
        n
    );
    if !ok {
        std::process::exit(1);
    }
}
