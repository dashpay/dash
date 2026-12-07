// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <pqmn/keys.h>

#include <addresstype.h>
#include <arith_uint256.h>
#include <chainparams.h>
#include <consensus/params.h>
#include <hash.h>
#include <key_io.h>
#include <random.h>
#include <script/solver.h>
#include <support/cleanse.h>
#include <tinyformat.h>
#include <util/check.h>
#include <util/strencodings.h>

#include <univalue.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <limits>

namespace pqmn {
namespace {
constexpr std::string_view CONTEXT_OWNER{"DashPQMN/owner/v1"};
constexpr std::string_view CONTEXT_VOTING{"DashPQMN/voting/v1"};
constexpr std::string_view CONTEXT_OPERATOR{"DashPQMN/operator/v1"};

constexpr std::string_view PURPOSE_POP{"DashPQMN/pop/v1"};
constexpr std::string_view PURPOSE_PROTX{"DashPQMN/protx/v1"};
constexpr std::string_view PURPOSE_VOTE{"DashPQMN/vote/v1"};
constexpr std::string_view PURPOSE_GOBJECT{"DashPQMN/gobject/v1"};
constexpr std::string_view PURPOSE_MNAUTH{"DashPQMN/mnauth/v1"};

Span<const uint8_t> TextBytes(std::string_view text)
{
    return {reinterpret_cast<const uint8_t*>(text.data()), text.size()};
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

std::optional<Role> RoleFromName(std::string_view name)
{
    if (name == "owner") return Role::OWNER;
    if (name == "voting") return Role::VOTING;
    if (name == "operator") return Role::OPERATOR;
    if (name == "operatorBls24") return Role::BLS24_OPERATOR;
    return std::nullopt;
}

Span<const uint8_t> RoleContext(Role role)
{
    switch (role) {
    case Role::OWNER:
        return TextBytes(CONTEXT_OWNER);
    case Role::VOTING:
        return TextBytes(CONTEXT_VOTING);
    case Role::OPERATOR:
        return TextBytes(CONTEXT_OPERATOR);
    case Role::BLS24_OPERATOR:
        break;
    }
    return {};
}

namespace {
uint256 KeyIdForAlgorithm(uint8_t algorithm_id, Span<const uint8_t> pubkey)
{
    HashWriter hw{};
    hw << algorithm_id;
    WriteCompactSize(hw, pubkey.size());
    hw.write(AsBytes(pubkey));
    return hw.GetHash();
}
} // namespace

uint256 KeyId(MlDsa algorithm, Span<const uint8_t> pubkey) { return KeyIdForAlgorithm(static_cast<uint8_t>(algorithm), pubkey); }

std::optional<uint256> KeyId(Role role, Span<const uint8_t> pubkey)
{
    if (role == Role::BLS24_OPERATOR) return KeyIdForAlgorithm(BLS24_ALGORITHM_ID, pubkey);
    if (const auto algorithm{RoleAlgorithm(role)}) return KeyId(*algorithm, pubkey);
    return std::nullopt;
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

int32_t MnAuthRequiredHeight(int32_t operator_key_height, int32_t grace_blocks)
{
    return static_cast<int32_t>(std::min<int64_t>(int64_t{operator_key_height} + grace_blocks, std::numeric_limits<int32_t>::max()));
}

bool Verify(Role role, Span<const uint8_t> pubkey, const uint256& message, Span<const uint8_t> sig)
{
    const auto algorithm{RoleAlgorithm(role)};
    return algorithm && MlDsaVerify(*algorithm, pubkey, message, RoleContext(role), sig);
}

std::optional<CSecretKey> CSecretKey::FromSeed(Role role, Span<const uint8_t> seed)
{
    if (seed.size() != MLDSA_SEED_SIZE) return std::nullopt;
    CSecretKey key;
    key.m_role = role;
    if (role == Role::BLS24_OPERATOR) {
        if (!Bls24KeyFromSeed(seed, key.m_seckey, key.m_pubkey)) return std::nullopt;
    } else if (const auto algorithm{RoleAlgorithm(role)}; !algorithm || !MlDsaKeyGen(*algorithm, seed, key.m_pubkey, key.m_seckey)) {
        return std::nullopt;
    }
    key.m_seed.assign(seed.begin(), seed.end());
    key.m_key_id = *Assert(KeyId(role, key.m_pubkey));
    return key;
}

CSecretKey CSecretKey::Generate(Role role)
{
    std::vector<uint8_t, secure_allocator<uint8_t>> seed(MLDSA_SEED_SIZE);
    GetStrongRandBytes(seed);
    return *Assert(FromSeed(role, seed));
}

bool CSecretKey::Sign(const uint256& message, std::vector<uint8_t>& sig) const
{
    const auto algorithm{RoleAlgorithm(m_role)};
    if (!IsValid() || !algorithm) return false;
    return MlDsaSignHedged(*algorithm, m_seckey, message, RoleContext(m_role), sig);
}

bool CKeyEntry::IsWellFormed() const
{
    if (!IsValidRole(role)) return false;
    return pubKey.size() == RolePubKeySize(GetRole()) && pop.size() == RoleSigSize(GetRole());
}

bool CKeyEntry::VerifyPop(const uint256& chain_id, Anchor anchor_type, const uint256& anchor) const
{
    if (!IsWellFormed()) return false;
    const uint256 message{PopMessage(chain_id, GetRole(), anchor_type, anchor, GetKeyId())};
    if (GetRole() == Role::BLS24_OPERATOR) return VerifyBls24OperatorKey(pubKey, pop, message);
    return Verify(GetRole(), pubKey, message, pop);
}

bool AreKeyEntriesWellFormed(const std::vector<CKeyEntry>& keys)
{
    uint8_t last_role{0};
    for (const auto& entry : keys) {
        if (!entry.IsWellFormed() || entry.role <= last_role) return false;
        last_role = entry.role;
    }
    return true;
}

const CKeyEntry* FindKeyEntry(const std::vector<CKeyEntry>& keys, Role role)
{
    for (const auto& entry : keys) {
        if (entry.role == static_cast<uint8_t>(role)) return &entry;
    }
    return nullptr;
}

CKeyEntry MakeKeyEntry(const CSecretKey& key, const uint256& chain_id, Anchor anchor_type, const uint256& anchor)
{
    CKeyEntry entry;
    entry.role = static_cast<uint8_t>(key.GetRole());
    entry.pubKey = key.PubKey();
    const uint256 m_pop{PopMessage(chain_id, key.GetRole(), anchor_type, anchor, key.GetKeyId())};
    if (key.GetRole() == Role::BLS24_OPERATOR) {
        entry.pop = Bls24ProvePossession(key.SecretKey(), m_pop);
    } else if (!key.Sign(m_pop, entry.pop)) {
        entry.pop.clear();
    }
    return entry;
}

bool CAuth::Verify(Role role, const uint256& key_id, const uint256& message) const
{
    if (key_id.IsNull() || pubKey.size() != RolePubKeySize(role) || sig.size() != RoleSigSize(role)) return false;
    if (KeyId(role, pubKey) != key_id) return false;
    return pqmn::Verify(role, pubKey, message, sig);
}

CAuth MakeAuth(const CSecretKey& key, const uint256& message)
{
    CAuth auth;
    auth.pubKey = key.PubKey();
    if (!key.Sign(message, auth.sig)) auth.sig.clear();
    return auth;
}

const uint256& CMnState::KeyIdOf(Role role) const
{
    static const uint256 none{};
    switch (role) {
    case Role::OWNER:
        return ownerKeyId;
    case Role::VOTING:
        return votingKeyId;
    case Role::OPERATOR:
        return operatorKeyId;
    case Role::BLS24_OPERATOR:
        break;
    }
    return none;
}

bool CMnState::SetKeyId(Role role, const uint256& key_id, int32_t height)
{
    switch (role) {
    case Role::OWNER:
        ownerKeyId = key_id;
        return true;
    case Role::VOTING:
        votingKeyId = key_id;
        return true;
    case Role::OPERATOR:
        operatorKeyId = key_id;
        operatorKeyHeight = height;
        return true;
    case Role::BLS24_OPERATOR:
        break;
    }
    return false;
}

uint256 CMnState::Bls24OperatorKeyId() const
{
    return HasBls24OperatorKey() ? KeyIdForAlgorithm(BLS24_ALGORITHM_ID, bls24OperatorKey) : uint256{};
}

std::string CMnState::ToString() const
{
    return strprintf("pq(ownerKeyId=%s, votingKeyId=%s, operatorKeyId=%s, withdrawalScript=%s, classicalAuthHeight=%d, "
                     "operatorKeyHeight=%d, bls24OperatorKeyId=%s)",
                     ownerKeyId.ToString(), votingKeyId.ToString(), operatorKeyId.ToString(), HexStr(scriptLock),
                     classicalAuthHeight, operatorKeyHeight, Bls24OperatorKeyId().ToString());
}

UniValue CMnState::ToJson() const
{
    UniValue obj(UniValue::VOBJ);
    if (HasOwnerKey()) obj.pushKV("ownerKeyId", ownerKeyId.ToString());
    if (HasVotingKey()) obj.pushKV("votingKeyId", votingKeyId.ToString());
    if (HasOperatorKey()) {
        obj.pushKV("operatorKeyId", operatorKeyId.ToString());
        obj.pushKV("operatorKeyHeight", operatorKeyHeight);
    }
    if (HasBls24OperatorKey()) obj.pushKV("pubKeyOperatorBls24", HexStr(bls24OperatorKey));
    obj.pushKV("classicalAuthHeight", classicalAuthHeight);
    if (quorumExcluded) obj.pushKV("quorumExcluded", true);
    obj.pushKV("withdrawalAddressSet", IsLocked());
    if (IsLocked()) {
        obj.pushKV("withdrawalScript", HexStr(scriptLock));
        if (CTxDestination dest; ExtractDestination(scriptLock, dest)) {
            obj.pushKV("withdrawalAddress", EncodeDestination(dest));
            if (!IsLegacyAddressDestination(dest)) obj.pushKV("pqWithdrawalAddress", EncodeDestination(dest));
        }
        obj.pushKV("withdrawalAddressSetHeight", lockSetHeight);
        obj.pushKV("withdrawalAddressEffectiveHeight", lockSetHeight + Params().GetConsensus().pqmn.lockDelayBlocks);
    }
    return obj;
}

std::optional<CSecretKey> SecretKeyFromHex(Role role, std::string_view hex)
{
    if (hex.size() != 2 * MLDSA_SEED_SIZE || !IsHex(hex)) return std::nullopt;
    std::vector<uint8_t, secure_allocator<uint8_t>> seed(MLDSA_SEED_SIZE);
    for (size_t i{0}; i < seed.size(); ++i) {
        seed[i] = static_cast<uint8_t>((HexDigit(hex[2 * i]) << 4) | HexDigit(hex[2 * i + 1]));
    }
    return CSecretKey::FromSeed(role, seed);
}

static std::atomic<bool> g_shows_lattice_payloads{false};
bool ShowsLatticePayloads() { return g_shows_lattice_payloads.load(std::memory_order_relaxed); }
void SetShowsLatticePayloads(bool shows) { g_shows_lattice_payloads.store(shows, std::memory_order_relaxed); }

namespace {
constexpr size_t CONSENT_SIGNATURE_SIZE{65};
constexpr uint8_t CONSENT_HEADER_BASE{27};

const arith_uint256& GroupOrder()
{
    static const arith_uint256 order{UintToArith256(uint256S("fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141"))};
    return order;
}

//! S of a 65-byte message signature: its last 32 bytes, big endian
arith_uint256 ConsentSignatureS(Span<const uint8_t> sig)
{
    uint256 s;
    std::reverse_copy(sig.end() - 32, sig.end(), s.begin());
    return UintToArith256(s);
}
} // namespace

bool IsCanonicalConsentSignature(Span<const uint8_t> sig)
{
    return sig.size() == CONSENT_SIGNATURE_SIZE && sig[0] >= CONSENT_HEADER_BASE && sig[0] < CONSENT_HEADER_BASE + 8 &&
           ConsentSignatureS(sig) <= GroupOrder() / 2;
}

bool CanonicalizeConsentSignature(std::vector<uint8_t>& sig)
{
    if (sig.size() != CONSENT_SIGNATURE_SIZE) return false;
    // as the recovery of the key reads the header: the recovery id and the flag of a compressed key
    uint8_t recovery{static_cast<uint8_t>((int{sig[0]} - CONSENT_HEADER_BASE) & 7)};
    if (arith_uint256 s{ConsentSignatureS(sig)}; s > GroupOrder() / 2) {
        // the negative of S signs the same for the same key, with the other parity of the point
        const uint256 low{ArithToUint256(GroupOrder() - s)};
        std::reverse_copy(low.begin(), low.end(), sig.end() - 32);
        recovery ^= 1;
    }
    sig[0] = CONSENT_HEADER_BASE + recovery;
    return true;
}

std::string WithdrawalConsentMessage(const std::string& chain_name, const uint256& pro_tx_hash, const COutPoint& collateral,
                                     const CScript& withdrawal_script)
{
    // A post-quantum output is named from its bytes: the text a consensus check rebuilds does not
    // depend on how this node's solver classifies the script
    CTxDestination dest;
    const std::string address{withdrawal_script.IsPayToMerkleRoot()
                                  ? EncodeDestination(PQMerkleRoot{uint256{MakeUCharSpan(withdrawal_script).subspan(2)}})
                                  : ExtractDestination(withdrawal_script, dest) ? EncodeDestination(dest) : HexStr(withdrawal_script)};
    return strprintf("%s is the withdrawal address of Dash masternode %s (collateral %s:%u, chain %s)", address,
                     pro_tx_hash.ToString(), collateral.hash.ToString(), collateral.n, chain_name);
}

bool IsLockDestination(const CScript& script)
{
    std::vector<std::vector<unsigned char>> solutions;
    switch (Solver(script, solutions)) {
    case TxoutType::PUBKEYHASH:
    case TxoutType::SCRIPTHASH:
    case TxoutType::PQ_MERKLEROOT:
        return true;
    default:
        return false;
    }
}

} // namespace pqmn
