// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <pqmn/signing.h>

#include <consensus/params.h>
#include <hash.h>
#include <mldsa/mldsa65.h>
#include <pqmn/bls24key.h>
#include <pqmn/keys.h>
#include <random.h>
#include <span.h>
#include <support/allocators/secure.h>
#include <uint256.h>
#include <util/check.h>
#include <util/strencodings.h>

#include <array>
#include <stddef.h>
#include <utility>

namespace pqmn {
namespace {
constexpr std::string_view PURPOSE_POP{"DashPQMN/pop/v1"};
constexpr std::string_view PURPOSE_PROTX{"DashPQMN/protx/v1"};
constexpr std::string_view PURPOSE_VOTE{"DashPQMN/vote/v1"};
constexpr std::string_view PURPOSE_GOBJECT{"DashPQMN/gobject/v1"};
constexpr std::string_view PURPOSE_MNAUTH{"DashPQMN/mnauth/v1"};

//! The FIPS 204 context string of every signature a key of this role makes
Span<const uint8_t> RoleContext(Role role)
{
    std::string_view context;
    switch (role) {
    case Role::OWNER:
        context = "DashPQMN/owner/v1";
        break;
    case Role::VOTING:
        context = "DashPQMN/voting/v1";
        break;
    case Role::OPERATOR:
        context = "DashPQMN/operator/v1";
        break;
    case Role::BLS24_OPERATOR:
        break;
    }
    return {reinterpret_cast<const uint8_t*>(context.data()), context.size()};
}

HashWriter Tagged(std::string_view purpose, const uint256& chain_id, Role role)
{
    HashWriter hw{};
    hw << purpose << chain_id << static_cast<uint8_t>(role);
    return hw;
}
} // namespace

std::string_view RoleName(Role role)
{
    switch (role) {
    case Role::OWNER:
        return "owner";
    case Role::VOTING:
        return "voting";
    case Role::OPERATOR:
        return "operator";
    case Role::BLS24_OPERATOR:
        return "operatorBls24";
    }
    return "unknown";
}

uint256 ChainId(const Consensus::Params& params)
{
    return params.hashDevnetGenesisBlock.IsNull() ? params.hashGenesisBlock : params.hashDevnetGenesisBlock;
}

uint256 RegistrationAnchor(const uint160& key_id_owner, Span<const uint8_t> bls_operator_key, const uint160& key_id_voting)
{
    HashWriter hw{};
    hw << key_id_owner;
    hw.write(AsBytes(bls_operator_key));
    hw << key_id_voting;
    return hw.GetHash();
}

uint256 PopMessage(const uint256& chain_id, Role role, Anchor anchor_type, const uint256& anchor, const uint256& key_id)
{
    return (Tagged(PURPOSE_POP, chain_id, role) << static_cast<uint8_t>(anchor_type) << anchor << key_id).GetHash();
}

uint256 ProTxMessage(const uint256& chain_id, Role role, uint16_t tx_type, const uint256& pro_tx_hash,
                     const uint256& sig_hash)
{
    return (Tagged(PURPOSE_PROTX, chain_id, role) << tx_type << pro_tx_hash << sig_hash).GetHash();
}

uint256 VoteMessage(const uint256& chain_id, Role role, const uint256& pro_tx_hash, const uint256& vote_sig_hash)
{
    return (Tagged(PURPOSE_VOTE, chain_id, role) << pro_tx_hash << vote_sig_hash).GetHash();
}

uint256 GovernanceObjectMessage(const uint256& chain_id, const uint256& pro_tx_hash, const uint256& object_sig_hash)
{
    return (Tagged(PURPOSE_GOBJECT, chain_id, Role::OPERATOR) << pro_tx_hash << object_sig_hash).GetHash();
}

uint256 MnAuthMessage(const uint256& chain_id, const uint256& pro_tx_hash, const uint256& sign_hash)
{
    return (Tagged(PURPOSE_MNAUTH, chain_id, Role::OPERATOR) << pro_tx_hash << sign_hash).GetHash();
}

bool Verify(Role role, Span<const uint8_t> public_key, const uint256& message, Span<const uint8_t> signature)
{
    return IsLatticeRole(static_cast<uint8_t>(role)) &&
           mldsa65::Verify(public_key, message, RoleContext(role), signature);
}

bool VerifyPop(const CKeyEntry& entry, const uint256& chain_id, Anchor anchor_type, const uint256& anchor)
{
    if (!entry.IsWellFormed()) return false;
    const uint256 m_pop{PopMessage(chain_id, entry.GetRole(), anchor_type, anchor, entry.GetKeyId())};
    if (entry.GetRole() == Role::BLS24_OPERATOR) return Bls24VerifyPossession(entry.pubKey, entry.pop, m_pop);
    return Verify(entry.GetRole(), entry.pubKey, m_pop, entry.pop);
}

bool VerifyAuth(const CAuth& auth, Role role, const uint256& key_id, const uint256& message)
{
    if (key_id.IsNull() || auth.pubKey.size() != mldsa65::PUBLIC_KEY_SIZE || auth.sig.size() != mldsa65::SIGNATURE_SIZE) {
        return false;
    }
    return KeyId(ALGORITHM_ID_ML_DSA_65, auth.pubKey) == key_id && Verify(role, auth.pubKey, message, auth.sig);
}

CSecretKey::CSecretKey(Role role, Span<const uint8_t> seed) : m_role{role}, m_seed{seed.begin(), seed.end()} {}

CSecretKey CSecretKey::Generate(Role role)
{
    std::vector<uint8_t, secure_allocator<uint8_t>> seed(mldsa65::SEED_SIZE);
    GetStrongRandBytes(seed);
    return std::move(*Assert(FromSeed(role, seed)));
}

std::optional<CSecretKey> CSecretKey::FromSeed(Role role, Span<const uint8_t> seed)
{
    if (!IsValidRole(static_cast<uint8_t>(role)) || seed.size() != mldsa65::SEED_SIZE) return std::nullopt;
    CSecretKey key{role, seed};
    if (role == Role::BLS24_OPERATOR) {
        auto pair{Bls24KeyFromSeed(seed)};
        if (!pair) return std::nullopt;
        key.m_bls24_secret = std::move(pair->secret);
        key.m_pubkey = std::move(pair->pubkey);
    } else {
        key.m_key = mldsa65::SecretKey::FromSeed(seed);
        if (!key.m_key) return std::nullopt;
        key.m_pubkey.assign(key.m_key->GetPublicKey().begin(), key.m_key->GetPublicKey().end());
    }
    key.m_key_id = *Assert(KeyId(role, key.m_pubkey));
    return key;
}

std::optional<mldsa65::Signature> CSecretKey::Sign(const uint256& message) const
{
    if (!m_key) return std::nullopt;
    return m_key->Sign(message, RoleContext(m_role));
}

std::optional<CKeyEntry> CSecretKey::MakeEntry(const uint256& chain_id, Anchor anchor_type, const uint256& anchor) const
{
    const uint256 m_pop{PopMessage(chain_id, m_role, anchor_type, anchor, m_key_id)};
    CKeyEntry entry;
    entry.role = static_cast<uint8_t>(m_role);
    entry.pubKey = m_pubkey;
    if (m_role == Role::BLS24_OPERATOR) {
        entry.pop = Bls24ProvePossession(m_bls24_secret, m_pop);
    } else if (const auto pop{Sign(m_pop)}) {
        entry.pop.assign(pop->begin(), pop->end());
    }
    if (entry.pop.empty()) return std::nullopt;
    return entry;
}

std::optional<CAuth> CSecretKey::MakeAuth(const uint256& message) const
{
    const auto sig{Sign(message)};
    if (!sig) return std::nullopt;
    CAuth auth;
    auth.pubKey = m_pubkey;
    auth.sig.assign(sig->begin(), sig->end());
    return auth;
}

std::optional<CSecretKey> SecretKeyFromHex(Role role, std::string_view hex)
{
    if (hex.size() != 2 * mldsa65::SEED_SIZE || !IsHex(hex)) return std::nullopt;
    std::vector<uint8_t, secure_allocator<uint8_t>> seed(mldsa65::SEED_SIZE);
    for (size_t i{0}; i < seed.size(); ++i) {
        seed[i] = static_cast<uint8_t>((HexDigit(hex[2 * i]) << 4) | HexDigit(hex[2 * i + 1]));
    }
    return CSecretKey::FromSeed(role, seed);
}

} // namespace pqmn
