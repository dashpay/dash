// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <pqmn/mldsa.h>

#include <pqmn/mldsa_level.h>
#include <random.h>
#include <support/cleanse.h>

#include <array>

namespace pqmn {

std::string_view MlDsaName(MlDsa level)
{
    switch (level) {
    case MlDsa::LEVEL_44:
        return "ML-DSA-44";
    case MlDsa::LEVEL_65:
        return "ML-DSA-65";
    case MlDsa::LEVEL_87:
        return "ML-DSA-87";
    }
    return "unknown";
}

bool MlDsaKeyGen(MlDsa level, Span<const uint8_t> seed, std::vector<uint8_t>& pubkey, SecureVector& seckey)
{
    const MlDsaSizes sizes{GetMlDsaSizes(level)};
    if (sizes.pubkey == 0 || seed.size() != MLDSA_SEED_SIZE) return false;
    pubkey.assign(sizes.pubkey, 0);
    seckey.assign(sizes.seckey, 0);
    bool ok{false};
    switch (level) {
    case MlDsa::LEVEL_44:
        ok = detail::MlDsa44KeyGen(seed.data(), pubkey.data(), seckey.data());
        break;
    case MlDsa::LEVEL_65:
        ok = detail::MlDsa65KeyGen(seed.data(), pubkey.data(), seckey.data());
        break;
    case MlDsa::LEVEL_87:
        ok = detail::MlDsa87KeyGen(seed.data(), pubkey.data(), seckey.data());
        break;
    }
    if (!ok) {
        pubkey.clear();
        seckey.clear();
    }
    return ok;
}

bool MlDsaSign(MlDsa level, Span<const uint8_t> seckey, Span<const uint8_t> msg, Span<const uint8_t> context,
               Span<const uint8_t> rnd, std::vector<uint8_t>& sig)
{
    const MlDsaSizes sizes{GetMlDsaSizes(level)};
    if (sizes.pubkey == 0 || seckey.size() != sizes.seckey || rnd.size() != MLDSA_RND_SIZE ||
        context.size() > MLDSA_MAX_CONTEXT_SIZE) {
        return false;
    }
    sig.assign(sizes.sig, 0);
    bool ok{false};
    switch (level) {
    case MlDsa::LEVEL_44:
        ok = detail::MlDsa44Sign(seckey.data(), msg, context, rnd.data(), sig.data());
        break;
    case MlDsa::LEVEL_65:
        ok = detail::MlDsa65Sign(seckey.data(), msg, context, rnd.data(), sig.data());
        break;
    case MlDsa::LEVEL_87:
        ok = detail::MlDsa87Sign(seckey.data(), msg, context, rnd.data(), sig.data());
        break;
    }
    if (!ok) sig.clear();
    return ok;
}

bool MlDsaSignHedged(MlDsa level, Span<const uint8_t> seckey, Span<const uint8_t> msg, Span<const uint8_t> context,
                     std::vector<uint8_t>& sig)
{
    std::array<uint8_t, MLDSA_RND_SIZE> rnd;
    GetStrongRandBytes(rnd);
    const bool ok{MlDsaSign(level, seckey, msg, context, rnd, sig)};
    memory_cleanse(rnd.data(), rnd.size());
    return ok;
}

bool MlDsaVerify(MlDsa level, Span<const uint8_t> pubkey, Span<const uint8_t> msg, Span<const uint8_t> context,
                 Span<const uint8_t> sig)
{
    const MlDsaSizes sizes{GetMlDsaSizes(level)};
    if (sizes.pubkey == 0 || pubkey.size() != sizes.pubkey || sig.size() != sizes.sig ||
        context.size() > MLDSA_MAX_CONTEXT_SIZE) {
        return false;
    }
    switch (level) {
    case MlDsa::LEVEL_44:
        return detail::MlDsa44Verify(pubkey.data(), msg, context, sig.data());
    case MlDsa::LEVEL_65:
        return detail::MlDsa65Verify(pubkey.data(), msg, context, sig.data());
    case MlDsa::LEVEL_87:
        return detail::MlDsa87Verify(pubkey.data(), msg, context, sig.data());
    }
    return false;
}

} // namespace pqmn
