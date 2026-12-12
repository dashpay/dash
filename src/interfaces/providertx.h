// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_INTERFACES_PROVIDERTX_H
#define BITCOIN_INTERFACES_PROVIDERTX_H

#include <addresstype.h>
#include <bls/bls.h>
#include <consensus/amount.h>
#include <evo/dmn_types.h>
#include <pqmn/keys.h>
#include <pqmn/signing.h>
#include <primitives/transaction.h>
#include <pubkey.h>
#include <uint256.h>
#include <util/translation.h>

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <variant>
#include <vector>

enum class TransactionError;

namespace interfaces {

enum class ProviderTxErrorCode {
    INVALID_PARAMETER,
    INVALID_ADDRESS_OR_KEY,
    FUNDING_ERROR,
    WALLET_ERROR,
    WALLET_UNLOCK_NEEDED,
    INTERNAL_ERROR,
    VERIFY_ERROR,
    CONSENSUS_REJECTED,
    BROADCAST_ERROR,
};

struct ProviderTxError {
    ProviderTxErrorCode code{ProviderTxErrorCode::INTERNAL_ERROR};
    bilingual_str message;
    std::string reject_reason;
    std::optional<TransactionError> transaction_error;
};

template <typename T>
using ProviderTxResult = std::variant<T, ProviderTxError>;

struct ProviderTxSubmission {
    CTransactionRef tx;
    bool submitted{false};
    //! What the transaction leaves as it is that its sender may not have meant to
    std::vector<std::string> warnings{};
};

//! What the key of a collateral signs to let a lattice owner key set its withdrawal address
struct WithdrawalConsent {
    CTxDestination collateral_address;
    std::string sign_message;
    //! SHA-256 of sign_message, for a device that shows a hash of the text it signs
    std::string sign_message_sha256;
};

struct PreparedProviderRegistration {
    CTransactionRef tx;
    CTxDestination collateral_address;
    std::string sign_message;
    //! True only if this prepare call newly locked the collateral. A successful prepare
    //! leaves the lock held; the caller may release this one lock if the flow is discarded.
    bool collateral_lock_acquired{false};
};

//! A point-in-time view of the provider transaction rules. Transaction creation and
//! submission always re-evaluate the active rules and can reject a stale request.
struct ProviderTxCapabilities {
    uint16_t version{0};
    bool extended_addresses{false};
    //! Masternodes may operate without IPv4 (DEPLOYMENT_IPV4_OPTIONAL)
    bool ipv4_optional{false};
};

using ProviderPlatformEndpoints = std::variant<std::monostate, uint16_t, std::vector<std::string>>;

struct ProviderNetInfo {
    std::vector<std::string> core_p2p;
    ProviderPlatformEndpoints platform_p2p;
    ProviderPlatformEndpoints platform_https;
};

struct ProviderPayout {
    static constexpr uint16_t MAX_REWARD{10000};

    CTxDestination destination;
    uint16_t reward{0};
};

struct FundProviderCollateral {
    CTxDestination destination;
};

struct ExistingProviderCollateral {
    COutPoint outpoint;
};

using ProviderCollateral = std::variant<FundProviderCollateral, ExistingProviderCollateral>;

//! A registration that takes over the collateral of a masternode: the masternode and its
//! lattice owner key, which signs for the move
struct ProviderPqMove {
    uint256 pro_tx_hash;
    std::optional<pqmn::CSecretKey> owner_key;
};

struct ProviderRegistrationRequest {
    MnType type{MnType::Regular};
    ProviderCollateral collateral;
    ProviderNetInfo net_info;
    CKeyID owner_key;
    CBLSPublicKey operator_key;
    CKeyID voting_key;
    uint16_t operator_reward{0};
    std::vector<ProviderPayout> payouts;
    //! Whether payouts use the version-3 extended representation, even if there is only one.
    bool uses_extended_payouts{false};
    std::optional<uint160> platform_node_id;
    std::optional<CTxDestination> fee_source;
    bool use_legacy_bls_scheme{false};
    bool submit{true};
    //! Lattice keys to register the masternode with, each with its proof of possession for
    //! this registration
    std::vector<pqmn::CKeyEntry> pq_keys;
    //! Set to spend the collateral of an existing masternode into this registration's own
    //! collateral output
    std::optional<ProviderPqMove> pq_move;
};

struct ProviderUpdateServiceRequest {
    MnType type{MnType::Regular};
    uint256 pro_tx_hash;
    ProviderNetInfo net_info;
    CBLSSecretKey operator_key;
    std::optional<uint160> platform_node_id;
    std::optional<CTxDestination> operator_payout;
    std::optional<CTxDestination> fee_source;
    bool submit{true};
    //! The operator's lattice key, for a masternode that has one
    std::optional<pqmn::CSecretKey> pq_operator_key;
};

struct ProviderUpdateRegistrarRequest {
    uint256 pro_tx_hash;
    std::optional<CBLSPublicKey> operator_key;
    std::optional<CKeyID> voting_key;
    std::optional<std::vector<ProviderPayout>> payouts;
    //! Whether payouts use the version-3 extended representation, even if there is only one.
    bool uses_extended_payouts{false};
    std::optional<CTxDestination> fee_source;
    bool use_legacy_bls_scheme{false};
    bool submit{true};
    //! The owner's lattice key, for a masternode that has one
    std::optional<pqmn::CSecretKey> pq_owner_key;
};

struct ProviderRevokeRequest {
    uint256 pro_tx_hash;
    CBLSSecretKey operator_key;
    uint16_t reason{0};
    std::optional<CTxDestination> fee_source;
    bool submit{true};
    //! The operator's lattice key, for a masternode that has one
    std::optional<pqmn::CSecretKey> pq_operator_key;
};

//! A ProUpPqTx: lattice keys for a masternode and the lock of its collateral
struct ProviderPqUpdateRequest {
    uint256 pro_tx_hash;
    //! Keys to set, each with its proof of possession for this masternode
    std::vector<pqmn::CKeyEntry> keys;
    //! Commit this destination for the collateral
    std::optional<CTxDestination> lock_destination;
    //! The consent of the collateral's key to the withdrawal address (a message signature over
    //! WithdrawalConsent::sign_message).
    std::vector<unsigned char> collateral_sig;
    //! Without collateral_sig, may the wallet sign the consent with the collateral's key if it
    //! has it? Only where whoever asks has shown the seed of the lattice owner key that will
    //! be able to use the address: not for a key that came as a public key from somebody else.
    bool wallet_may_consent{false};
    //! The masternode's lattice owner key. Without it, and without an operator key, the wallet
    //! signs with the ECDSA owner key, which can give the masternode its first lattice owner key.
    std::optional<pqmn::CSecretKey> owner_key;
    //! The operator's BLS key: the operator registers its other keys while it has none
    std::optional<CBLSSecretKey> operator_bls_key;
    std::optional<CTxDestination> fee_source;
    bool submit{true};
};

//! One entry of a shared masternode's collateral share table
struct SharedShareSpec {
    CAmount amount{0};
    CTxDestination refund;
    //! Unset pays this share's owner rewards to its refund destination
    std::optional<CTxDestination> reward;
    CKeyID owner;
};

//! Turns a funding transaction that already holds every participant's inputs and change
//! into an unsigned shared ProRegTx. Needs no wallet: nothing is funded or signed.
struct SharedRegistrationRequest {
    MnType type{MnType::Regular};
    CMutableTransaction funding_tx;
    std::vector<SharedShareSpec> shares;
    ProviderNetInfo net_info;
    //! Required for an EvoNode
    std::optional<uint160> platform_node_id;
    CBLSPublicKey operator_key;
    CKeyID voting_key;
    uint16_t operator_reward{0};
    uint32_t early_period_blocks{0};
    CAmount early_penalty{0};
    //! The operator's lattice key, which a shared registration may carry, and must carry from
    //! the height at which lattice keys are required
    std::vector<pqmn::CKeyEntry> pq_keys;
};

struct PreparedSharedRegistration {
    CTransactionRef tx;
    uint32_t collateral_index{0};
    //! The digest every share owner signs to consent to the registration
    uint256 consent_hash;
    std::optional<std::string> warning;
};

//! A share owner's compact signature over a shared masternode transaction's digest
struct SharedSignature {
    size_t share_index{0};
    std::vector<unsigned char> signature;
};

struct SharedSignRequest {
    CTransactionRef tx;
    //! Sign a registration or dissolution carrying an unsatisfied lock time or a relative lock
    bool allow_time_locks{false};
};

struct SharedSignResult {
    enum class Kind {
        Registration,
        Dissolution,
        RegistrarUpdate,
    };
    Kind kind{Kind::Registration};
    //! One entry per share owner key the wallet holds
    std::vector<SharedSignature> signatures;
    std::optional<std::string> warning;
};

//! Inserts share owner signatures into a shared ProRegTx, a unanimous ProDisTx or a
//! ProUpSharedRegTx. The wallet is used only for a ProUpSharedRegTx, whose fee inputs
//! must be re-signed once the signatures change the payload.
struct SharedCombineRequest {
    CTransactionRef tx;
    std::vector<SharedSignature> signatures;
    bool submit{false};
};

//! A unilateral dissolution, signed by the actor share's owner key
struct SharedDissolveRequest {
    uint256 pro_tx_hash;
    uint16_t actor_index{0};
    CAmount fee{0};
    //! Unset pays the penalty exactly when the early period is still running
    std::optional<bool> pay_penalty;
    bool submit{true};
};

//! An unsigned unanimous dissolution. Needs no wallet: nothing is funded or signed.
struct SharedDissolvePrepareRequest {
    uint256 pro_tx_hash;
    uint16_t actor_index{0};
    CAmount fee{0};
};

//! An unsigned transaction every share owner must sign, with the digest they sign
struct PreparedSharedConsent {
    CTransactionRef tx;
    uint256 sign_hash;
};

struct SharedUpdateShareRequest {
    uint256 pro_tx_hash;
    uint16_t share_index{0};
    CTxDestination reward;
    CTxDestination fee_source;
    bool submit{true};
};

struct SharedRegistrarUpdatePrepareRequest {
    uint256 pro_tx_hash;
    //! Unset keeps the current value
    std::optional<CBLSPublicKey> operator_key;
    std::optional<CKeyID> voting_key;
    CTxDestination fee_source;
};

} // namespace interfaces

#endif // BITCOIN_INTERFACES_PROVIDERTX_H
