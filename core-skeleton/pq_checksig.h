// pq_checksig.h — skeleton for OP_CHECKSIGPQ (ML-DSA-44) in Bitcoin Core.
//
// NOT compiled in this workspace (no C++ toolchain). This is a skeleton to seed
// a real Bitcoin Core PR. The SHA-256 and ML-DSA-44 verifier are *injected* so
// this file is independent of any specific library.
//
// Production MUST use Core's SHA256 and a constant-time FIPS 204 ML-DSA-44
// implementation. Do not merge as-is.
#ifndef BITCOIN_PQ_CHECKSIG_H
#define BITCOIN_PQ_CHECKSIG_H

#include <cstddef>
#include <cstdint>
#include <vector>

namespace pq {

static constexpr size_t MLDSA44_PK_LEN = 1312;  // FIPS 204 ML-DSA-44
static constexpr size_t MLDSA44_SIG_LEN = 2420; // FIPS 204 ML-DSA-44
static constexpr size_t SIGHASH_LEN = 32;
static constexpr size_t PK_HASH_LEN = 32;

extern const char* const DOMAIN_PKHASH; // "P2MR-PQ/v1/pkhash"
extern const char* const CTX;           // "P2MR-PQ/v1"

// SHA-256 over (data,len) -> out32. In Core, wrap CSHA256().
using Hash256Fn = bool (*)(const uint8_t* data, size_t len, uint8_t out32[32]);

// FIPS 204 ML-DSA-44 Verify(pk, msg, sig, ctx). Constant-time in production.
// Returns true iff the signature is valid.
using MLDSA44VerifyFn = bool (*)(const uint8_t* pk, size_t pk_len,
                                 const uint8_t* msg, size_t msg_len,
                                 const uint8_t* sig, size_t sig_len,
                                 const uint8_t* ctx, size_t ctx_len);

// Wire the dependencies once at startup (or per-test). If either is unset,
// CheckPQSignature fails closed.
void SetHash256(Hash256Fn fn);
void SetMLDSA44Verify(MLDSA44VerifyFn fn);

// Returns true iff the witness satisfies OP_CHECKSIGPQ:
//   1. len(pk) == 1312 and len(sig) == 2420
//   2. expect_pk_hash == SHA256("P2MR-PQ/v1/pkhash" || pk)
//   3. ML-DSA-44.Verify(pk, sighash, sig, ctx="P2MR-PQ/v1")
// `sighash` is the 32-byte BIP-342 sighash for the executing leaf.
bool CheckPQSignature(const std::vector<uint8_t>& pk,
                      const std::vector<uint8_t>& sig,
                      const uint8_t expect_pk_hash[PK_HASH_LEN],
                      const uint8_t sighash[SIGHASH_LEN]);

} // namespace pq

#endif // BITCOIN_PQ_CHECKSIG_H
