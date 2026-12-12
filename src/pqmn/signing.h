// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_PQMN_SIGNING_H
#define BITCOIN_PQMN_SIGNING_H

#include <mldsa/mldsa65.h>
#include <pqmn/keys.h>
#include <support/allocators/secure.h>
#include <uint256.h>

#include <cstdint>
#include <optional>
#include <string_view>
#include <vector>

template <typename C>
class Span;
namespace Consensus {
struct Params;
} // namespace Consensus

/** What the post-quantum keys of a masternode sign, and how it is verified. */
namespace pqmn {

[[nodiscard]] std::string_view RoleName(Role role);

/** The network a signature is for: the devnet genesis block of a devnet, else the genesis block. */
[[nodiscard]] uint256 ChainId(const Consensus::Params& params);

/** What a proof of possession names the key as registered for. */
enum class Anchor : uint8_t {
    PROTX = 1,        //!< the ProTx hash of a listed masternode
    REGISTRATION = 2, //!< the classical keys of a registration (RegistrationAnchor)
};
/** SHA256d(keyIDOwner || operator BLS key (48 bytes, basic scheme) || keyIDVoting). */
[[nodiscard]] uint256 RegistrationAnchor(const uint160& key_id_owner, Span<const uint8_t> bls_operator_key,
                                         const uint160& key_id_voting);

/** The 32-byte messages that are signed: SHA256d(purpose || chain id || role || body). */
[[nodiscard]] uint256 PopMessage(const uint256& chain_id, Role role, Anchor anchor_type, const uint256& anchor,
                                 const uint256& key_id);
[[nodiscard]] uint256 ProTxMessage(const uint256& chain_id, Role role, uint16_t tx_type, const uint256& pro_tx_hash,
                                   const uint256& sig_hash);
[[nodiscard]] uint256 VoteMessage(const uint256& chain_id, Role role, const uint256& pro_tx_hash,
                                  const uint256& vote_sig_hash);
[[nodiscard]] uint256 GovernanceObjectMessage(const uint256& chain_id, const uint256& pro_tx_hash,
                                              const uint256& object_sig_hash);
[[nodiscard]] uint256 MnAuthMessage(const uint256& chain_id, const uint256& pro_tx_hash, const uint256& sign_hash);

/** Whether `signature` is the signature of the lattice key of `role` over `message`. Wrong sizes fail, and so
 *  does the BLS24-509 key, which signs nothing but its proof of possession. */
[[nodiscard]] bool Verify(Role role, Span<const uint8_t> public_key, const uint256& message, Span<const uint8_t> signature);
/** Whether a well-formed entry proves possession of its key for the anchor. */
[[nodiscard]] bool VerifyPop(const CKeyEntry& entry, const uint256& chain_id, Anchor anchor_type, const uint256& anchor);
/** Whether `auth` carries the key with identifier `key_id` and that key's signature of `role` over `message`. */
[[nodiscard]] bool VerifyAuth(const CAuth& auth, Role role, const uint256& key_id, const uint256& message);

/** A secret key of a role: an ML-DSA-65 key, or the operator's BLS24-509 key. */
class CSecretKey
{
    Role m_role;
    //! A lattice key; nothing for the BLS24-509 key
    std::optional<mldsa65::SecretKey> m_key;
    //! The BLS24-509 key; empty for a lattice key
    SecureVector m_bls24_secret;
    std::vector<uint8_t> m_pubkey;
    uint256 m_key_id;
    std::vector<uint8_t, secure_allocator<uint8_t>> m_seed;

    CSecretKey(Role role, Span<const uint8_t> seed);

public:
    /** The key of a 32-byte seed. Nothing for a seed of another size. */
    [[nodiscard]] static std::optional<CSecretKey> FromSeed(Role role, Span<const uint8_t> seed);
    /** A key from 32 fresh random bytes. */
    [[nodiscard]] static CSecretKey Generate(Role role);
    [[nodiscard]] const std::vector<uint8_t, secure_allocator<uint8_t>>& Seed() const { return m_seed; }
    [[nodiscard]] const std::vector<uint8_t>& PubKey() const { return m_pubkey; }

    [[nodiscard]] Role GetRole() const { return m_role; }
    [[nodiscard]] const uint256& GetKeyId() const { return m_key_id; }

    /** Hedged signature over a message. Nothing if signing fails, and for the BLS24-509 key. */
    [[nodiscard]] std::optional<mldsa65::Signature> Sign(const uint256& message) const;
    /** The key with its proof of possession for the anchor. */
    [[nodiscard]] std::optional<CKeyEntry> MakeEntry(const uint256& chain_id, Anchor anchor_type,
                                                     const uint256& anchor) const;
    /** The key with its signature over a message. Nothing for the BLS24-509 key. */
    [[nodiscard]] std::optional<CAuth> MakeAuth(const uint256& message) const;
};

/** A secret key from its seed in hex (64 characters), or nothing. */
[[nodiscard]] std::optional<CSecretKey> SecretKeyFromHex(Role role, std::string_view hex);

} // namespace pqmn

#endif // BITCOIN_PQMN_SIGNING_H
