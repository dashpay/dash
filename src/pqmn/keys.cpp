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
#include <primitives/transaction.h>
#include <script/script.h>
#include <script/solver.h>
#include <serialize.h>
#include <span.h>
#include <uint256.h>
#include <util/check.h>
#include <util/strencodings.h>

#include <tinyformat.h>
#include <univalue.h>

#include <algorithm>
#include <limits>

namespace pqmn {

uint256 KeyId(uint8_t algorithm_id, Span<const uint8_t> public_key)
{
    HashWriter hw{};
    hw << algorithm_id;
    WriteCompactSize(hw, public_key.size());
    hw.write(AsBytes(public_key));
    return hw.GetHash();
}

bool AreKeyEntriesWellFormed(const std::vector<CKeyEntry>& keys)
{
    uint8_t last_role{0};
    for (const CKeyEntry& entry : keys) {
        if (!entry.IsWellFormed() || entry.role <= last_role) return false;
        last_role = entry.role;
    }
    return true;
}

int64_t KeyEntriesCheckCost(const std::vector<CKeyEntry>& keys)
{
    int64_t cost{0};
    for (const CKeyEntry& entry : keys) {
        cost += KeyEntryCheckCost(entry.role);
    }
    return cost;
}

UniValue CMnState::ToJson() const
{
    UniValue obj(UniValue::VOBJ);
    if (!ownerKeyId.IsNull()) obj.pushKV("ownerKeyId", ownerKeyId.ToString());
    if (!votingKeyId.IsNull()) obj.pushKV("votingKeyId", votingKeyId.ToString());
    if (!operatorKeyId.IsNull()) {
        obj.pushKV("operatorKeyId", operatorKeyId.ToString());
        obj.pushKV("operatorKeyHeight", operatorKeyHeight);
    }
    if (!bls24OperatorKey.empty()) obj.pushKV("pubKeyOperatorBls24", HexStr(bls24OperatorKey));
    obj.pushKV("classicalAuthHeight", classicalAuthHeight);
    if (quorumExcluded) obj.pushKV("quorumExcluded", true);
    obj.pushKV("withdrawalAddressSet", !withdrawalScript.empty());
    if (!withdrawalScript.empty()) {
        obj.pushKV("withdrawalScript", HexStr(withdrawalScript));
        if (CTxDestination dest; ExtractDestination(withdrawalScript, dest)) {
            obj.pushKV("withdrawalAddress", EncodeDestination(dest));
        }
        obj.pushKV("withdrawalAddressSetHeight", lockSetHeight);
        obj.pushKV("withdrawalAddressEffectiveHeight", lockSetHeight + Params().GetConsensus().pqmn.lockDelayBlocks);
    }
    return obj;
}

std::optional<Role> RoleFromName(std::string_view name)
{
    if (name == "owner") return Role::OWNER;
    if (name == "voting") return Role::VOTING;
    if (name == "operator") return Role::OPERATOR;
    if (name == "operatorBls24") return Role::BLS24_OPERATOR;
    return std::nullopt;
}

std::optional<uint256> KeyId(Role role, Span<const uint8_t> public_key)
{
    if (role == Role::BLS24_OPERATOR) return KeyId(ALGORITHM_ID_BLS24_509, public_key);
    if (!IsLatticeRole(static_cast<uint8_t>(role))) return std::nullopt;
    return KeyId(ALGORITHM_ID_ML_DSA_65, public_key);
}

int32_t MnAuthRequiredHeight(int32_t operator_key_height, int32_t grace_blocks)
{
    return static_cast<int32_t>(std::min<int64_t>(int64_t{operator_key_height} + grace_blocks, std::numeric_limits<int32_t>::max()));
}

int32_t MnAuthReauthHeight(int32_t operator_key_height, int32_t grace_blocks, const uint256& pro_tx_hash, int send)
{
    const int64_t spread{std::max<int64_t>(grace_blocks / 4, 1)};
    const int64_t offset{1 + static_cast<int64_t>(pro_tx_hash.GetUint64(0) % static_cast<uint64_t>(spread))};
    return static_cast<int32_t>(std::min<int64_t>(int64_t{operator_key_height} + offset + send * spread,
                                                  std::numeric_limits<int32_t>::max()));
}

const CKeyEntry* FindKeyEntry(const std::vector<CKeyEntry>& keys, Role role)
{
    for (const auto& entry : keys) {
        if (entry.role == static_cast<uint8_t>(role)) return &entry;
    }
    return nullptr;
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

bool CMnState::SetKey(const CKeyEntry& entry, int32_t height)
{
    if (entry.GetRole() != Role::BLS24_OPERATOR) return SetKeyId(entry.GetRole(), entry.GetKeyId(), height);
    bls24OperatorKey = entry.pubKey;
    return true;
}

uint256 CMnState::Bls24OperatorKeyId() const
{
    return HasBls24OperatorKey() ? KeyId(ALGORITHM_ID_BLS24_509, bls24OperatorKey) : uint256{};
}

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
    CTxDestination dest;
    const bool has_address{ExtractDestination(withdrawal_script, dest)};
    Assume(has_address);
    return strprintf("%s is the withdrawal address of Dash masternode %s (collateral %s:%u, chain %s)",
                     EncodeDestination(dest), pro_tx_hash.ToString(), collateral.hash.ToString(), collateral.n, chain_name);
}

bool IsLockDestination(const CScript& script)
{
    std::vector<std::vector<unsigned char>> solutions;
    switch (Solver(script, solutions)) {
    case TxoutType::PUBKEYHASH:
    case TxoutType::SCRIPTHASH:
        return true;
    default:
        return false;
    }
}

} // namespace pqmn
