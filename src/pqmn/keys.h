// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_PQMN_KEYS_H
#define BITCOIN_PQMN_KEYS_H

#include <mldsa/mldsa65.h>
#include <primitives/transaction.h>
#include <script/script.h>
#include <serialize.h>
#include <span.h>
#include <uint256.h>

#include <concepts>
#include <cstddef>
#include <cstdint>
#include <ios>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

class UniValue;

/** Post-quantum keys of a masternode (DEPLOYMENT_PQAI): the roles, and the records that provider
 *  transactions and the masternode state carry. */
namespace pqmn {

/** The role a key has for its masternode, numbered as on the wire. The keys of roles 1 to 3 are
 *  ML-DSA-65 (lattice keys); the operator's BLS24-509 key signs nothing but its proof of possession. */
enum class Role : uint8_t {
    OWNER = 1,
    VOTING = 2,
    OPERATOR = 3, //!< next to the BLS operator key
    BLS24_OPERATOR = 4,
};

[[nodiscard]] constexpr bool IsValidRole(uint8_t value) { return value >= 1 && value <= 4; }
[[nodiscard]] constexpr bool IsLatticeRole(uint8_t value) { return value >= 1 && value <= 3; }
[[nodiscard]] std::optional<Role> RoleFromName(std::string_view name);

//! The algorithm id of a public key in a key identifier
inline constexpr uint8_t ALGORITHM_ID_ML_DSA_65{1};
inline constexpr uint8_t ALGORITHM_ID_BLS24_509{5};
//! Key entries a payload may carry: one for each role
inline constexpr size_t MAX_KEY_ENTRIES{4};
//! A point of G2 and of G1, compressed
inline constexpr size_t BLS24_OPERATOR_KEY_SIZE{256};
inline constexpr size_t BLS24_POP_SIZE{64};

//! Nothing for a role this code does not know, so that every size compared with it is refused
[[nodiscard]] constexpr std::optional<size_t> RolePubKeySize(Role role)
{
    if (role == Role::BLS24_OPERATOR) return BLS24_OPERATOR_KEY_SIZE;
    return IsLatticeRole(static_cast<uint8_t>(role)) ? std::optional<size_t>{mldsa65::PUBLIC_KEY_SIZE} : std::nullopt;
}
//! Of a signature, and of the proof of possession in a key entry
[[nodiscard]] constexpr std::optional<size_t> RoleSigSize(Role role)
{
    if (role == Role::BLS24_OPERATOR) return BLS24_POP_SIZE;
    return IsLatticeRole(static_cast<uint8_t>(role)) ? std::optional<size_t>{mldsa65::SIGNATURE_SIZE} : std::nullopt;
}

/** SHA256d(algorithm id || CompactSize(len) || public key). */
[[nodiscard]] uint256 KeyId(uint8_t algorithm_id, Span<const uint8_t> public_key);
//! Nothing for a role this code does not know
[[nodiscard]] std::optional<uint256> KeyId(Role role, Span<const uint8_t> public_key);

/** The height from which the peers of a masternode ask for the signature of its operator
 *  lattice key: the grace after the block that gave it the key. */
[[nodiscard]] int32_t MnAuthRequiredHeight(int32_t operator_key_height, int32_t grace_blocks);

//! How many MNAUTH messages that add the signature of its operator lattice key a masternode sends
//! a peer to which it authenticated with its BLS key alone
static constexpr int MNAUTH_REAUTH_SENDS{3};

/** The height from which a masternode that authenticated to a peer with its BLS key alone sends
 *  the `send`-th (from 0) MNAUTH that adds the signature of its operator lattice key: the first
 *  after the block that gave it the key, in the first quarter of the grace, at an offset its
 *  `pro_tx_hash` gives, and each further one a quarter of the grace (at least a block) later, for
 *  a peer that had not connected that block when an earlier one arrived. */
[[nodiscard]] int32_t MnAuthReauthHeight(int32_t operator_key_height, int32_t grace_blocks, const uint256& pro_tx_hash,
                                         int send = 0);

/** A key as it is registered: role, public key, proof of possession. A role that is not known
 *  and a key or proof of another size than its algorithm's can be read and written, and are
 *  not well formed. */
class CKeyEntry
{
public:
    uint8_t role{0};
    std::vector<uint8_t> pubKey;
    std::vector<uint8_t> pop;

    SERIALIZE_METHODS(CKeyEntry, obj) { READWRITE(obj.role, obj.pubKey, obj.pop); }

    [[nodiscard]] bool IsWellFormed() const
    {
        return IsValidRole(role) && pubKey.size() == RolePubKeySize(GetRole()) && pop.size() == RoleSigSize(GetRole());
    }
    [[nodiscard]] Role GetRole() const { return static_cast<Role>(role); }
    //! Only for a well-formed entry
    [[nodiscard]] uint256 GetKeyId() const { return KeyId(GetRole(), pubKey).value_or(uint256{}); }

    friend bool operator==(const CKeyEntry& a, const CKeyEntry& b) = default;
};

//! Every entry well formed and the roles strictly ascending, so that no role is there twice
[[nodiscard]] bool AreKeyEntriesWellFormed(const std::vector<CKeyEntry>& keys);
[[nodiscard]] const CKeyEntry* FindKeyEntry(const std::vector<CKeyEntry>& keys, Role role);

/** The key entries of a payload: a count of one byte and the entries. */
struct KeyEntriesFormatter {
    template <typename Stream>
    static void Ser(Stream& s, const std::vector<CKeyEntry>& keys)
    {
        if (keys.size() > MAX_KEY_ENTRIES) throw std::ios_base::failure("too many keys");
        s << static_cast<uint8_t>(keys.size());
        for (const CKeyEntry& key : keys) {
            s << key;
        }
    }
    template <typename Stream>
    static void Unser(Stream& s, std::vector<CKeyEntry>& keys)
    {
        uint8_t count;
        s >> count;
        if (count > MAX_KEY_ENTRIES) throw std::ios_base::failure("too many keys");
        keys.assign(count, CKeyEntry{});
        for (CKeyEntry& key : keys) {
            s >> key;
        }
    }
};

/** A lattice signature with the public key that made it. The masternode state holds the
 *  identifier of the key, so the key travels with the signature. */
class CAuth
{
public:
    std::vector<uint8_t> pubKey;
    std::vector<uint8_t> sig;

    SERIALIZE_METHODS(CAuth, obj) { READWRITE(obj.pubKey, obj.sig); }

    [[nodiscard]] bool IsNull() const { return pubKey.empty() && sig.empty(); }

    friend bool operator==(const CAuth& a, const CAuth& b) = default;
};

//! What a check of a key costs a block, in thousands of instructions it retires
inline constexpr int64_t KEY_CHECK_COST_ML_DSA_65{1'941};
inline constexpr int64_t KEY_CHECK_COST_BLS24_POP{206'551};
//! What the checks of the keys of a block's provider transactions may cost: 100 proofs of role 4
inline constexpr int64_t MAX_BLOCK_KEY_CHECK_COST{100 * KEY_CHECK_COST_BLS24_POP};

//! The proof of a key entry, by its role: an entry of no known role costs as much as one of role 4
[[nodiscard]] constexpr int64_t KeyEntryCheckCost(uint8_t role)
{
    return IsLatticeRole(role) ? KEY_CHECK_COST_ML_DSA_65 : KEY_CHECK_COST_BLS24_POP;
}
[[nodiscard]] inline int64_t AuthCheckCost(const CAuth& auth)
{
    return auth.IsNull() ? 0 : KEY_CHECK_COST_ML_DSA_65;
}
[[nodiscard]] int64_t KeyEntriesCheckCost(const std::vector<CKeyEntry>& keys);

/** Reads or writes a section that follows the fields a payload always had: absent when
 *  `value.IsNull()`, so that a payload without it has the bytes it always had. A section that
 *  is present and null is refused when read, so that every payload has one encoding. Only a
 *  stream that can tell whether bytes are left can be read from. */
template <typename Stream, typename T>
void SerTrailingSection(Stream& s, const T& value, ActionSerialize)
{
    if (!value.IsNull()) s << value;
}
template <typename Stream, typename T>
    requires requires(Stream& s) {
        { s.empty() } -> std::convertible_to<bool>;
    }
void SerTrailingSection(Stream& s, T& value, ActionUnserialize)
{
    value = T{};
    if (s.empty()) return;
    s >> value;
    if (value.IsNull()) throw std::ios_base::failure("empty trailing section");
}

/** What a ProUpPqTx does to the predefined withdrawal address. Nothing removes one. */
enum class WithdrawalOp : uint8_t {
    NONE = 0,
    SET = 1, //!< set an address, or replace the one that is set
};
[[nodiscard]] constexpr bool IsValidWithdrawalOp(uint8_t value) { return value <= 1; }

/** What a masternode's state holds of its post-quantum keys and its predefined withdrawal address. */
class CMnState
{
public:
    uint256 ownerKeyId;
    uint256 votingKeyId;
    uint256 operatorKeyId;
    //! The one script a spend of the collateral must pay, or empty
    CScript withdrawalScript;
    //! The last block in which an owner or operator key was set or removed with no lattice key
    //! of the masternode signing for it. -1: never.
    int32_t classicalAuthHeight{-1};
    //! The block that set operatorKeyId to the value it has, or -1 without one
    int32_t operatorKeyHeight{-1};
    //! The masternode lacks a key it must have at the deadline, and is selected for no new quorum
    bool quorumExcluded{false};
    //! The operator's BLS24-509 key: empty, or BLS24_OPERATOR_KEY_SIZE bytes
    std::vector<uint8_t> bls24OperatorKey;
    //! The block that first set withdrawalScript, or -1. A replacement keeps it.
    int32_t lockSetHeight{-1};

    SERIALIZE_METHODS(CMnState, obj)
    {
        READWRITE(obj.ownerKeyId, obj.votingKeyId, obj.operatorKeyId, obj.withdrawalScript, obj.classicalAuthHeight,
                  obj.operatorKeyHeight, obj.quorumExcluded,
                  LIMITED_VECTOR(obj.bls24OperatorKey, BLS24_OPERATOR_KEY_SIZE), obj.lockSetHeight);
        SER_READ(obj, obj.ThrowIfMalformed());
    }
    void ThrowIfMalformed() const
    {
        if (withdrawalScript.empty() != (lockSetHeight == -1) || lockSetHeight < -1) {
            throw std::ios_base::failure("withdrawal address without the height that set it, or the other way round");
        }
        if (!bls24OperatorKey.empty() && bls24OperatorKey.size() != BLS24_OPERATOR_KEY_SIZE) {
            throw std::ios_base::failure("malformed BLS24-509 operator key");
        }
    }

    [[nodiscard]] bool IsNull() const { return *this == CMnState{}; }
    [[nodiscard]] bool HasOwnerKey() const { return !ownerKeyId.IsNull(); }
    [[nodiscard]] bool HasVotingKey() const { return !votingKeyId.IsNull(); }
    [[nodiscard]] bool HasOperatorKey() const { return !operatorKeyId.IsNull(); }
    [[nodiscard]] bool HasBls24OperatorKey() const { return !bls24OperatorKey.empty(); }
    //! The operator's keys besides its BLS12-381 key
    [[nodiscard]] bool HasPqOperatorKey() const { return HasOperatorKey() || HasBls24OperatorKey(); }
    //! Null without one
    [[nodiscard]] uint256 Bls24OperatorKeyId() const;
    //! The key the operator's server holds, named as the owner's or the voting key, which are kept off it
    [[nodiscard]] bool OperatorKeyIsReused() const
    {
        return HasOperatorKey() && (operatorKeyId == ownerKeyId || operatorKeyId == votingKeyId);
    }
    //! Null for a role this state names no lattice key of
    [[nodiscard]] const uint256& KeyIdOf(Role role) const;
    //! `height`: of the block that sets the key (kept for the operator's key). False, and
    //! nothing set, for a role this state names no lattice key of.
    [[nodiscard]] bool SetKeyId(Role role, const uint256& key_id, int32_t height);
    //! The key of a well-formed entry, as SetKeyId(); the BLS24-509 key is held itself
    [[nodiscard]] bool SetKey(const CKeyEntry& entry, int32_t height);
    void ClearOperatorKey()
    {
        operatorKeyId.SetNull();
        operatorKeyHeight = -1;
        bls24OperatorKey.clear();
    }
    //! Every key a masternode must have at the deadline: all three, or the operator key alone
    //! for a shared masternode, which has no owner key of any kind
    [[nodiscard]] bool HasFullSet(bool shared) const
    {
        return HasOperatorKey() && (shared || (HasOwnerKey() && HasVotingKey()));
    }
    [[nodiscard]] bool IsLocked() const { return !withdrawalScript.empty(); }
    //! Whether a spend of the collateral in a block at `height` must pay the address
    [[nodiscard]] bool IsLockInForceAt(int height, int delay_blocks) const
    {
        return IsLocked() && int64_t{height} >= int64_t{lockSetHeight} + delay_blocks;
    }

    [[nodiscard]] UniValue ToJson() const;

    friend bool operator==(const CMnState& a, const CMnState& b) = default;
};

/** Whether a script may be a predefined withdrawal address: pay to public key hash or pay to script hash. */
[[nodiscard]] bool IsLockDestination(const CScript& script);

/** The text the key of a collateral signs, as a message, to consent to one withdrawal address for it. */
[[nodiscard]] std::string WithdrawalConsentMessage(const std::string& chain_name, const uint256& pro_tx_hash,
                                                   const COutPoint& collateral, const CScript& withdrawal_script);

/** Whether a consent's signature is in the one encoding that is valid: 65 bytes, a header byte
 *  from 27 to 34 and S in the lower half of the group's order. */
[[nodiscard]] bool IsCanonicalConsentSignature(Span<const uint8_t> sig);
/** Brings a 65-byte message signature that recovers a key under any of those encodings into
 *  the valid one, for the same key. False, and nothing changed, for another size. */
bool CanonicalizeConsentSignature(std::vector<uint8_t>& sig);

} // namespace pqmn

#endif // BITCOIN_PQMN_KEYS_H
