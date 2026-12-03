// pq_checksig.cpp — implementation of the OP_CHECKSIGPQ skeleton.
//
// NOT compiled in this workspace (no C++ toolchain). See README.md.
#include "pq_checksig.h"

#include <cstring>

namespace pq {

const char* const DOMAIN_PKHASH = "P2MR-PQ/v1/pkhash";
const char* const CTX = "P2MR-PQ/v1";

static Hash256Fn g_hash = nullptr;
static MLDSA44VerifyFn g_verify = nullptr;

void SetHash256(Hash256Fn fn) { g_hash = fn; }
void SetMLDSA44Verify(MLDSA44VerifyFn fn) { g_verify = fn; }

// Constant-time equality for fixed-size secrets/hashes.
static bool ConstantTimeEq(const uint8_t* a, const uint8_t* b, size_t n) {
    uint8_t diff = 0;
    for (size_t i = 0; i < n; ++i) diff |= static_cast<uint8_t>(a[i] ^ b[i]);
    return diff == 0;
}

bool CheckPQSignature(const std::vector<uint8_t>& pk,
                      const std::vector<uint8_t>& sig,
                      const uint8_t expect_pk_hash[PK_HASH_LEN],
                      const uint8_t sighash[SIGHASH_LEN]) {
    // Fail closed if dependencies are not wired.
    if (g_hash == nullptr || g_verify == nullptr) return false;

    // 1. Exact lengths (structural).
    if (pk.size() != MLDSA44_PK_LEN) return false;
    if (sig.size() != MLDSA44_SIG_LEN) return false;

    // 2. pk_hash = SHA256(domain || pk)
    const size_t dlen = std::strlen(DOMAIN_PKHASH);
    std::vector<uint8_t> buf;
    buf.reserve(dlen + pk.size());
    buf.insert(buf.end(), DOMAIN_PKHASH, DOMAIN_PKHASH + dlen);
    buf.insert(buf.end(), pk.begin(), pk.end());

    uint8_t computed[PK_HASH_LEN];
    if (!g_hash(buf.data(), buf.size(), computed)) return false;
    if (!ConstantTimeEq(computed, expect_pk_hash, PK_HASH_LEN)) return false;

    // 3. ML-DSA-44 verify over the sighash with the fixed context.
    const size_t clen = std::strlen(CTX);
    return g_verify(pk.data(), pk.size(),
                    sighash, SIGHASH_LEN,
                    sig.data(), sig.size(),
                    reinterpret_cast<const uint8_t*>(CTX), clen);
}

} // namespace pq
