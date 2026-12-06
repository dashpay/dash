// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_PQMN_MLDSA_H
#define BITCOIN_PQMN_MLDSA_H

#include <span.h>
#include <support/allocators/secure.h>

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string_view>
#include <vector>

/** ML-DSA (FIPS 204) in its three parameter sets, over the vendored mldsa-native.
 *
 *  This file is the only interface to that library for masternode keys. It knows nothing
 *  about masternodes: it makes keys from seeds and signs and verifies byte strings. */
namespace pqmn {

/** Parameter sets, numbered as they are on the wire (the algorithm id of a key). 1 is
 *  ML-DSA-65 so that it equals the scheme id of an ML-DSA attestation key; 2 is not ML-DSA. */
enum class MlDsa : uint8_t {
    LEVEL_65 = 1,
    LEVEL_44 = 3,
    LEVEL_87 = 4,
};

struct MlDsaSizes {
    size_t pubkey;
    size_t seckey;
    size_t sig;
};

inline constexpr size_t MLDSA_SEED_SIZE{32};
inline constexpr size_t MLDSA_RND_SIZE{32};
inline constexpr size_t MLDSA_MAX_CONTEXT_SIZE{255};
inline constexpr size_t MLDSA_MAX_PUBKEY_SIZE{2592};
inline constexpr size_t MLDSA_MAX_SIG_SIZE{4627};

[[nodiscard]] constexpr bool IsValidMlDsa(uint8_t value)
{
    return value == static_cast<uint8_t>(MlDsa::LEVEL_65) || value == static_cast<uint8_t>(MlDsa::LEVEL_44) ||
           value == static_cast<uint8_t>(MlDsa::LEVEL_87);
}

[[nodiscard]] constexpr MlDsaSizes GetMlDsaSizes(MlDsa level)
{
    switch (level) {
    case MlDsa::LEVEL_44:
        return {1312, 2560, 2420};
    case MlDsa::LEVEL_65:
        return {1952, 4032, 3309};
    case MlDsa::LEVEL_87:
        return {2592, 4896, 4627};
    }
    return {0, 0, 0};
}

[[nodiscard]] std::string_view MlDsaName(MlDsa level);

/** ML-DSA.KeyGen_internal: expands a 32-byte seed into a key pair. */
[[nodiscard]] bool MlDsaKeyGen(MlDsa level, Span<const uint8_t> seed, std::vector<uint8_t>& pubkey, SecureVector& seckey);

/** ML-DSA.Sign, pure mode with a context string, with an explicit 32-byte rnd. All-zero rnd
 *  is the deterministic variant of FIPS 204; fresh random bytes give the hedged variant. */
[[nodiscard]] bool MlDsaSign(MlDsa level, Span<const uint8_t> seckey, Span<const uint8_t> msg,
                             Span<const uint8_t> context, Span<const uint8_t> rnd, std::vector<uint8_t>& sig);

/** The hedged variant with rnd from the node's random number generator. */
[[nodiscard]] bool MlDsaSignHedged(MlDsa level, Span<const uint8_t> seckey, Span<const uint8_t> msg,
                                   Span<const uint8_t> context, std::vector<uint8_t>& sig);

/** ML-DSA.Verify. Wrong sizes are a verification failure, never an error. */
[[nodiscard]] bool MlDsaVerify(MlDsa level, Span<const uint8_t> pubkey, Span<const uint8_t> msg,
                               Span<const uint8_t> context, Span<const uint8_t> sig);

} // namespace pqmn

#endif // BITCOIN_PQMN_MLDSA_H
