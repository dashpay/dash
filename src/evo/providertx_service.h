// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_EVO_PROVIDERTX_SERVICE_H
#define BITCOIN_EVO_PROVIDERTX_SERVICE_H

#include <addresstype.h>
#include <interfaces/providertx.h>
#include <primitives/transaction.h>

#include <optional>
#include <stdint.h>
#include <string>
#include <vector>

class uint256;
enum class MnType : uint16_t;
namespace pqmn {
class CSecretKey;
} // namespace pqmn

namespace Consensus {
struct Params;
} // namespace Consensus

namespace interfaces {
class Wallet;
} // namespace interfaces

namespace node {
struct NodeContext;
} // namespace node

namespace evo::provider {

interfaces::ProviderTxCapabilities GetCapabilities(node::NodeContext& node,
                                                   std::optional<bool> basic_override = std::nullopt);

std::optional<interfaces::ProviderTxError> ValidateNetInfo(const interfaces::ProviderNetInfo& net_info, MnType type,
                                                           uint16_t version, bool ipv4_optional, bool optional,
                                                           const Consensus::Params& params);

std::optional<std::string> FindNetInfoInUse(const node::NodeContext& node, const interfaces::ProviderNetInfo& net_info,
                                            MnType type, uint16_t version, bool ipv4_optional);

interfaces::ProviderTxResult<interfaces::ProviderTxSubmission> Register(
    node::NodeContext& node, interfaces::Wallet& wallet, const interfaces::ProviderRegistrationRequest& request);

interfaces::ProviderTxResult<interfaces::PreparedProviderRegistration> PrepareRegistration(
    node::NodeContext& node, interfaces::Wallet& wallet, const interfaces::ProviderRegistrationRequest& request);

interfaces::ProviderTxResult<interfaces::ProviderTxSubmission> SubmitRegistration(
    node::NodeContext& node, interfaces::Wallet& wallet, const CTransactionRef& tx,
    const std::vector<unsigned char>& collateral_signature);

interfaces::ProviderTxResult<interfaces::ProviderTxSubmission> UpdateService(
    node::NodeContext& node, interfaces::Wallet& wallet, const interfaces::ProviderUpdateServiceRequest& request);

interfaces::ProviderTxResult<interfaces::ProviderTxSubmission> UpdateRegistrar(
    node::NodeContext& node, interfaces::Wallet& wallet, const interfaces::ProviderUpdateRegistrarRequest& request);

interfaces::ProviderTxResult<interfaces::ProviderTxSubmission> Revoke(node::NodeContext& node, interfaces::Wallet& wallet,
                                                                      const interfaces::ProviderRevokeRequest& request);

//! The message the key of a masternode's collateral signs to consent to a withdrawal address, and
//! the address of that key. Refused for a masternode with a lattice owner key other than
//! `owner_key`: that key is the one that will be able to use the consent.
interfaces::ProviderTxResult<interfaces::WithdrawalConsent> GetWithdrawalConsent(
    node::NodeContext& node, const uint256& pro_tx_hash, const CTxDestination& withdrawal_destination,
    const std::optional<pqmn::CSecretKey>& owner_key);
//! Lattice keys and the withdrawal address of a masternode (ProUpPqTx)
interfaces::ProviderTxResult<interfaces::ProviderTxSubmission> UpdatePq(node::NodeContext& node, interfaces::Wallet& wallet,
                                                                        const interfaces::ProviderPqUpdateRequest& request);

interfaces::ProviderTxResult<interfaces::PreparedSharedRegistration> PrepareSharedRegistration(
    node::NodeContext& node, const interfaces::SharedRegistrationRequest& request);

interfaces::ProviderTxResult<interfaces::SharedSignResult> SignShared(node::NodeContext& node, interfaces::Wallet& wallet,
                                                                      const interfaces::SharedSignRequest& request);

//! `wallet` may be null unless the transaction is a ProUpSharedRegTx
interfaces::ProviderTxResult<interfaces::ProviderTxSubmission> CombineShared(
    node::NodeContext& node, interfaces::Wallet* wallet, const interfaces::SharedCombineRequest& request);

interfaces::ProviderTxResult<interfaces::ProviderTxSubmission> DissolveShared(
    node::NodeContext& node, interfaces::Wallet& wallet, const interfaces::SharedDissolveRequest& request);

interfaces::ProviderTxResult<interfaces::PreparedSharedConsent> PrepareSharedDissolution(
    node::NodeContext& node, const interfaces::SharedDissolvePrepareRequest& request);

interfaces::ProviderTxResult<interfaces::ProviderTxSubmission> UpdateShare(
    node::NodeContext& node, interfaces::Wallet& wallet, const interfaces::SharedUpdateShareRequest& request);

interfaces::ProviderTxResult<interfaces::PreparedSharedConsent> PrepareSharedRegistrarUpdate(
    node::NodeContext& node, interfaces::Wallet& wallet, const interfaces::SharedRegistrarUpdatePrepareRequest& request);

} // namespace evo::provider

#endif // BITCOIN_EVO_PROVIDERTX_SERVICE_H
