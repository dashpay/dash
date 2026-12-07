// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_PQMN_KEYS_H
#define BITCOIN_PQMN_KEYS_H

#include <pqmn/bls24_seam.h>
#include <pqmn/mldsa.h>
#include <primitives/transaction.h>
#include <script/script.h>
#include <serialize.h>
#include <span.h>
#include <support/allocators/secure.h>
#include <uint256.h>
#include <util/check.h>

#include <array>
#include <concepts>
#include <cstdint>
#include <ios>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

class UniValue;
namespace Consensus {
struct Params;
} // namespace Consensus


/** Lattice (ML-DSA) keys of a masternode: the roles, what each key signs, and the records
 *  that provider transactions and the masternode state carry. */
namespace pqmn {

/** The role a key has for its masternode. Numbered as on the wire. */
enum class Role : uint8_t {
    OWNER = 1,    //!< ML-DSA-87
    VOTING = 2,   //!< ML-DSA-44
    OPERATOR = 3, //!< ML-DSA-65, next to the BLS operator key
    BLS24_OPERATOR = 4, //!< the operator's key on BLS24-509 (pqmn/bls24_seam.h)
};

[[nodiscard]] constexpr bool IsValidRole(uint8_t value) { return value >= 1 && value <= 4; }

//! What one check costs, in thousands of instructions retired (bench_dash, x86-64, see the DIP):
//! a signature or proof of possession by an ML-DSA key of each level, a proof by a BLS24-509 key
inline constexpr int64_t KEY_CHECK_COST_ML_DSA_44{1'180};
inline constexpr int64_t KEY_CHECK_COST_ML_DSA_65{1'941};
inline constexpr int64_t KEY_CHECK_COST_ML_DSA_87{3'281};
inline constexpr int64_t KEY_CHECK_COST_BLS24_POP{206'551};
/** The budget of a block for the checks of lattice and BLS24-509 keys its provider transactions
 *  ask for, in the unit above: 100 proofs of possession of BLS24-509 keys, about one second of a
 *  node's time. A check counts whether or not it is made. */
inline constexpr int64_t MAX_BLOCK_KEY_CHECK_COST{100 * KEY_CHECK_COST_BLS24_POP};
//! The algorithm id of a BLS24-509 public key in a key identifier (1, 3 and 4 are ML-DSA levels)
inline constexpr uint8_t BLS24_ALGORITHM_ID{5};
//! The ML-DSA level of a role's keys; nothing for the BLS24-509 key and for a role this code
//! does not know, so that no ML-DSA key, signature or proof is taken for one of them
[[nodiscard]] constexpr std::optional<MlDsa> RoleAlgorithm(Role role)
{
    switch (role) {
    case Role::OWNER:
        return MlDsa::LEVEL_87;
    case Role::VOTING:
        return MlDsa::LEVEL_44;
    case Role::OPERATOR:
        return MlDsa::LEVEL_65;
    case Role::BLS24_OPERATOR:
        return std::nullopt;
    }
    return std::nullopt;
}
//! Nothing for a role this code does not know, so that every size compared with it is refused
[[nodiscard]] constexpr std::optional<size_t> RolePubKeySize(Role role)
{
    if (role == Role::BLS24_OPERATOR) return BLS24_PUBKEY_SIZE;
    if (const auto algorithm{RoleAlgorithm(role)}) return GetMlDsaSizes(*algorithm).pubkey;
    return std::nullopt;
}
//! Of a signature, and of the proof of possession in a key entry
[[nodiscard]] constexpr std::optional<size_t> RoleSigSize(Role role)
{
    if (role == Role::BLS24_OPERATOR) return BLS24_SIG_SIZE;
    if (const auto algorithm{RoleAlgorithm(role)}) return GetMlDsaSizes(*algorithm).sig;
    return std::nullopt;
}
/** What one check of a signature or a proof of possession by a key of `role` costs a block's
 *  budget (MAX_BLOCK_KEY_CHECK_COST). Nothing for a role this code does not know. */
[[nodiscard]] constexpr std::optional<int64_t> KeyCheckCost(Role role)
{
    switch (role) {
    case Role::OWNER: return KEY_CHECK_COST_ML_DSA_87;
    case Role::VOTING: return KEY_CHECK_COST_ML_DSA_44;
    case Role::OPERATOR: return KEY_CHECK_COST_ML_DSA_65;
    case Role::BLS24_OPERATOR: return KEY_CHECK_COST_BLS24_POP;
    }
    return std::nullopt;
}
//! The role whose lattice keys have public keys of this size, if any
[[nodiscard]] constexpr std::optional<Role> LatticeRoleOfPubKeySize(size_t size)
{
    for (const Role role : {Role::OWNER, Role::VOTING, Role::OPERATOR}) {
        if (RolePubKeySize(role) == size) return role;
    }
    return std::nullopt;
}
[[nodiscard]] std::string_view RoleName(Role role);
[[nodiscard]] std::optional<Role> RoleFromName(std::string_view name);
/** The FIPS 204 context string of every signature a key of this role makes. */
[[nodiscard]] Span<const uint8_t> RoleContext(Role role);

/** SHA256d(algorithm id || CompactSize(len) || public key). */
[[nodiscard]] uint256 KeyId(MlDsa algorithm, Span<const uint8_t> pubkey);
//! Nothing for a role this code does not know
[[nodiscard]] std::optional<uint256> KeyId(Role role, Span<const uint8_t> pubkey);

/** The network a signature is for: the devnet genesis block of a devnet, else the genesis block. */
[[nodiscard]] uint256 ChainId(const Consensus::Params& params);

/** What a proof of possession names the key as registered for. */
enum class Anchor : uint8_t {
    PROTX = 1,        //!< the ProTx hash of an existing masternode
    REGISTRATION = 2, //!< the classical keys of a registration (RegistrationAnchor)
};
/** SHA256d(keyIDOwner || operator BLS key (48 bytes, basic scheme) || keyIDVoting). */
[[nodiscard]] uint256 RegistrationAnchor(const uint160& key_id_owner, Span<const uint8_t> bls_operator_key,
                                         const uint160& key_id_voting);

/** The 32-byte messages that are signed. Each is a tagged hash that names its purpose, the
 *  network, the role of the signing key and the masternode. */
[[nodiscard]] uint256 PopMessage(const uint256& chain_id, Role role, Anchor anchor_type, const uint256& anchor,
                                 const uint256& key_id);
[[nodiscard]] uint256 ProTxMessage(const uint256& chain_id, Role role, uint16_t tx_type, const uint256& pro_tx_hash,
                                   const uint256& sig_hash);
[[nodiscard]] uint256 VoteMessage(const uint256& chain_id, Role role, const uint256& pro_tx_hash,
                                  const uint256& vote_sig_hash);
[[nodiscard]] uint256 GovernanceObjectMessage(const uint256& chain_id, const uint256& pro_tx_hash,
                                              const uint256& object_sig_hash);
[[nodiscard]] uint256 MnAuthMessage(const uint256& chain_id, const uint256& pro_tx_hash, const uint256& sign_hash);

/** The height from which the peers of a masternode ask for the signature of its operator
 *  lattice key: the grace after the block that gave it the key. */
[[nodiscard]] int32_t MnAuthRequiredHeight(int32_t operator_key_height, int32_t grace_blocks);

/** Verifies a signature of a key of `role` over a 32-byte message. Wrong sizes fail. */
[[nodiscard]] bool Verify(Role role, Span<const uint8_t> pubkey, const uint256& message, Span<const uint8_t> sig);

/** A secret key: the 32-byte seed it is made from and what the seed expands to. */
class CSecretKey
{
    Role m_role{Role::OWNER};
    std::vector<uint8_t, secure_allocator<uint8_t>> m_seed;
    std::vector<uint8_t> m_pubkey;
    SecureVector m_seckey;
    uint256 m_key_id;

public:
    CSecretKey() = default;
    /** Expands a seed. Returns nullopt for a seed that is not 32 bytes and for a role this code does not know. */
    [[nodiscard]] static std::optional<CSecretKey> FromSeed(Role role, Span<const uint8_t> seed);
    /** A key from 32 fresh random bytes. */
    [[nodiscard]] static CSecretKey Generate(Role role);

    [[nodiscard]] bool IsValid() const { return !m_pubkey.empty(); }
    [[nodiscard]] Role GetRole() const { return m_role; }
    [[nodiscard]] Span<const uint8_t> Seed() const { return m_seed; }
    [[nodiscard]] const std::vector<uint8_t>& PubKey() const { return m_pubkey; }
    [[nodiscard]] const uint256& GetKeyId() const { return m_key_id; }
    [[nodiscard]] Span<const uint8_t> SecretKey() const { return m_seckey; }
    /** Hedged signature over a 32-byte message (lattice keys only). */
    [[nodiscard]] bool Sign(const uint256& message, std::vector<uint8_t>& sig) const;
};

/** A secret key from its seed in hex (64 characters), or nullopt */
[[nodiscard]] std::optional<CSecretKey> SecretKeyFromHex(Role role, std::string_view hex);

/** A key as it is registered: role, public key, proof of possession. */
class CKeyEntry
{
public:
    uint8_t role{0};
    std::vector<uint8_t> pubKey;
    std::vector<uint8_t> pop;

    SERIALIZE_METHODS(CKeyEntry, obj) { READWRITE(obj.role, obj.pubKey, obj.pop); }

    //! A known role, and a key and a proof of the sizes of its algorithm
    [[nodiscard]] bool IsWellFormed() const;
    [[nodiscard]] Role GetRole() const { return static_cast<Role>(role); }
    //! Only for a well-formed entry (null for a role this code does not know)
    [[nodiscard]] uint256 GetKeyId() const { return KeyId(GetRole(), pubKey).value_or(uint256{}); }
    [[nodiscard]] bool VerifyPop(const uint256& chain_id, Anchor anchor_type, const uint256& anchor) const;

    friend bool operator==(const CKeyEntry& a, const CKeyEntry& b) = default;
};

//! Roles strictly ascending (so none twice) and every entry well formed
[[nodiscard]] bool AreKeyEntriesWellFormed(const std::vector<CKeyEntry>& keys);
[[nodiscard]] const CKeyEntry* FindKeyEntry(const std::vector<CKeyEntry>& keys, Role role);
[[nodiscard]] CKeyEntry MakeKeyEntry(const CSecretKey& key, const uint256& chain_id, Anchor anchor_type,
                                     const uint256& anchor);

/** A lattice signature with the public key that made it. The masternode state holds the
 *  identifier of the key, so the key travels with the signature. */
class CAuth
{
public:
    std::vector<uint8_t> pubKey;
    std::vector<uint8_t> sig;

    SERIALIZE_METHODS(CAuth, obj) { READWRITE(obj.pubKey, obj.sig); }

    [[nodiscard]] bool IsNull() const { return pubKey.empty() && sig.empty(); }
    //! The key has the identifier `key_id` and its signature over `message` verifies
    [[nodiscard]] bool Verify(Role role, const uint256& key_id, const uint256& message) const;

    friend bool operator==(const CAuth& a, const CAuth& b) = default;
};
[[nodiscard]] CAuth MakeAuth(const CSecretKey& key, const uint256& message);

/** The sizes a CAuth of a key of this role has when it is serialized: the signature alone, and
 *  the signature with the key in front of it. */
[[nodiscard]] inline std::array<size_t, 2> AuthSerSizes(Role role)
{
    const size_t sig_size{*Assert(RoleSigSize(role))};
    const size_t pubkey_size{*Assert(RolePubKeySize(role))};
    const size_t sig{GetSizeOfCompactSize(sig_size) + sig_size};
    const size_t pubkey{GetSizeOfCompactSize(pubkey_size) + pubkey_size};
    return {GetSizeOfCompactSize(0) + sig, pubkey + sig};
}
/** The size of a signature of a key of this role where it is written with its length. */
[[nodiscard]] inline std::array<size_t, 1> SigSerSizes(Role role)
{
    const size_t sig_size{*Assert(RoleSigSize(role))};
    return {GetSizeOfCompactSize(sig_size) + sig_size};
}

/** Whether a stream that is being read has bytes left. Streams that cannot tell have none. */
template <typename Stream>
[[nodiscard]] bool HasTrailingBytes(Stream& s)
{
    if constexpr (requires {
                      { s.empty() } -> std::convertible_to<bool>;
                  }) {
        return !s.empty();
    } else {
        return false;
    }
}

/** Reads or writes a section that follows the fields a payload always had: absent when
 *  `is_null(value)`, so that a payload without it has the bytes it always had. A section that
 *  is present and null is refused when read, so that every payload has one encoding. */
template <typename Stream, typename T, typename IsNullFn>
void SerTrailingSection(Stream& s, const T& value, ActionSerialize, IsNullFn is_null)
{
    if (!is_null(value)) s << value;
}
template <typename Stream, typename T, typename IsNullFn>
void SerTrailingSection(Stream& s, T& value, ActionUnserialize, IsNullFn is_null)
{
    value = T{};
    if (!HasTrailingBytes(s)) return;
    s >> value;
    if (is_null(value)) throw std::ios_base::failure("empty trailing section");
}

/** What a ProUpPqTx does to the collateral lock. There is no operation that removes one: a
 *  collateral that has a withdrawal address has one until it is spent, so that whether a
 *  collateral has an address never depends on which later block a node has seen. */
enum class LockOp : uint8_t {
    NONE = 0,
    SET = 1, //!< commit a destination, or replace the committed one
};
[[nodiscard]] constexpr bool IsValidLockOp(uint8_t value) { return value <= 1; }

/** What a masternode's state holds of its lattice keys and its collateral lock. */
class CMnState
{
public:
    uint256 ownerKeyId;
    uint256 votingKeyId;
    uint256 operatorKeyId;
    //! The one script a spend of the collateral must pay, or empty: the collateral lock
    CScript scriptLock;
    //! The height of the last block in which the owner key or an operator key (lattice or
    //! BLS24-509) was set or removed with no lattice key of the masternode signing for it: by an ECDSA owner
    //! key, the BLS operator key, the share owners, or the registration itself. -1: never.
    //! What relies on these keys alone (a set of signers that is fixed at some height) follows
    //! a masternode's operator key only while this height is not above its own.
    int32_t classicalAuthHeight{-1};
    //! The height of the block that set operatorKeyId to the value it has, or -1 without one.
    //! The operator's node is given time from this height to hold the key before its peers
    //! ask for the key's signature (see CMNAuth).
    int32_t operatorKeyHeight{-1};
    //! Set from the selection height on for a masternode that lacks a key it needs at the
    //! deadline: it is selected for no new quorum, and the simplified masternode list shows it
    //! as not valid, so that a light client selects the members a node selects. It is paid, it
    //! authenticates and it signs in the quorums it is in, until the deadline bans it.
    bool quorumExcluded{false};
    //! The operator's key on BLS24-509 (role 4): empty, or the 256 bytes as registered
    std::vector<uint8_t> bls24OperatorKey;
    //! The height of the block that first gave the collateral its withdrawal address, or -1.
    //! A replacement keeps it. The address binds spends from lockSetHeight + the lock delay on.
    int32_t lockSetHeight{-1};

    SERIALIZE_METHODS(CMnState, obj)
    {
        READWRITE(obj.ownerKeyId, obj.votingKeyId, obj.operatorKeyId, obj.scriptLock, obj.classicalAuthHeight,
                  obj.operatorKeyHeight, obj.quorumExcluded, obj.bls24OperatorKey, obj.lockSetHeight);
        SER_READ(obj, obj.ThrowIfMalformed());
        SER_WRITE(obj, Assume(obj.HasConsistentLock()));
    }
    //! The address and the height that set it are both there, or neither
    [[nodiscard]] bool HasConsistentLock() const
    {
        return scriptLock.empty() ? lockSetHeight == -1 : lockSetHeight >= 0;
    }
    void ThrowIfMalformed() const
    {
        if (!HasConsistentLock()) {
            throw std::ios_base::failure("withdrawal address without the height that set it, or the other way round");
        }
        if (!bls24OperatorKey.empty() && bls24OperatorKey.size() != BLS24_PUBKEY_SIZE) {
            throw std::ios_base::failure("malformed BLS24-509 operator key");
        }
    }

    [[nodiscard]] bool IsNull() const
    {
        return ownerKeyId.IsNull() && votingKeyId.IsNull() && operatorKeyId.IsNull() && scriptLock.empty() &&
               classicalAuthHeight == -1 && operatorKeyHeight == -1 && !quorumExcluded && bls24OperatorKey.empty() &&
               lockSetHeight == -1;
    }
    [[nodiscard]] bool HasOwnerKey() const { return !ownerKeyId.IsNull(); }
    [[nodiscard]] bool HasVotingKey() const { return !votingKeyId.IsNull(); }
    [[nodiscard]] bool HasOperatorKey() const { return !operatorKeyId.IsNull(); }
    [[nodiscard]] bool HasBls24OperatorKey() const { return !bls24OperatorKey.empty(); }
    //! The keys of the operator that are not its BLS12-381 key: its lattice key and its key on BLS24-509
    [[nodiscard]] bool HasPqOperatorKey() const { return HasOperatorKey() || HasBls24OperatorKey(); }
    //! As a key entry's identifier (algorithm id 5); null without a key
    [[nodiscard]] uint256 Bls24OperatorKeyId() const;
    //! Null for a role this state has no key of
    [[nodiscard]] const uint256& KeyIdOf(Role role) const;
    //! `height`: of the block that sets the key (kept for the operator's key). False, and
    //! nothing set, for a role this state has no key of.
    [[nodiscard]] bool SetKeyId(Role role, const uint256& key_id, int32_t height);
    //! Both keys of the operator that are not its BLS12-381 key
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
    [[nodiscard]] bool IsLocked() const { return !scriptLock.empty(); }
    //! Whether a spend of the collateral in a block at `height` must pay the address
    [[nodiscard]] bool IsLockInForceAt(int height, int delay_blocks) const
    {
        return IsLocked() && int64_t{height} >= int64_t{lockSetHeight} + delay_blocks;
    }

    [[nodiscard]] std::string ToString() const;
    [[nodiscard]] UniValue ToJson() const;

    friend bool operator==(const CMnState& a, const CMnState& b) = default;
};

/** Whether transactions are shown with what they carry of lattice keys (JSON of a payload).
 *  False until the validation code says the deployment is active at the tip: a node on which
 *  it is not shows such a payload as the bytes it is, as a node without this code does. */
[[nodiscard]] bool ShowsLatticePayloads();
void SetShowsLatticePayloads(bool shows);

/** Whether a script may be the destination a collateral is locked to: pay to public key hash
 *  or pay to script hash. Scripts that state their keys (pay to public key, bare multisig)
 *  are not: an address that is to outlast the collateral's key must not publish its own. */
[[nodiscard]] bool IsLockDestination(const CScript& script);

/** The text the key of a collateral signs, as a message, to consent to one withdrawal address
 *  for it: every transaction that sets an address carries such a signature for that address.
 *  The address comes first, in the form a wallet shows a receiving address in, because it is
 *  the one thing the holder of the key can check on a device that shows the text; the network
 *  (by its name), the masternode and the coins follow. It names no lattice key: whoever
 *  holds the masternode's lattice owner key can use it, and only for this address. */
[[nodiscard]] std::string WithdrawalConsentMessage(const std::string& chain_name, const uint256& pro_tx_hash,
                                                   const COutPoint& collateral, const CScript& withdrawal_script);

/** Whether a consent's signature is in the one encoding that is valid: 65 bytes, a header byte
 *  from 27 to 34 (27, plus the recovery id, plus 4 for a compressed key) and S in the lower
 *  half of the group's order. Recovering the key alone would take 64 encodings of one
 *  signature (any header byte that is the same modulo 8, and either S). */
[[nodiscard]] bool IsCanonicalConsentSignature(Span<const uint8_t> sig);
/** Brings a 65-byte message signature that recovers a key under any of those encodings into
 *  the valid one, for the same key. False, and nothing changed, for another size. */
bool CanonicalizeConsentSignature(std::vector<uint8_t>& sig);

} // namespace pqmn

#endif // BITCOIN_PQMN_KEYS_H
