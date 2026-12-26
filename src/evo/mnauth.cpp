// Copyright (c) 2019-2025 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <evo/mnauth.h>

#include <active/masternode.h>
#include <bls/bls.h>
#include <consensus/params.h>
#include <evo/deterministicmns.h>
#include <llmq/utils.h>
#include <masternode/meta.h>
#include <masternode/sync.h>
#include <pqmn/keys.h>
#include <pqmn/signing.h>

#include <chainparams.h>
#include <common/args.h>
#include <evo/dmnstate.h>
#include <hash.h>
#include <logging.h>
#include <msg_result.h>
#include <net.h>
#include <netaddress.h>
#include <netbase.h>
#include <netmessagemaker.h>
#include <node/protocol_version.h>
#include <protocol.h>
#include <saltedhasher.h>
#include <serialize.h>
#include <span.h>
#include <streams.h>
#include <sync.h>
#include <uint256.h>
#include <util/chaintype.h>
#include <util/time.h>

#include <array>
#include <assert.h>
#include <atomic>
#include <functional>
#include <ios>
#include <memory>
#include <optional>
#include <set>
#include <string>
#include <tuple>
#include <unordered_map>
#include <utility>
#include <vector>

namespace {
//! A MNAUTH for the peer's challenge, and the signature of the operator's lattice key where the
//! masternode's entry names the key this node holds
std::optional<std::pair<CMNAuth, std::vector<uint8_t>>> SignMnAuth(const CNode& peer,
                                                                   const CActiveMasternodeManager& mn_activeman,
                                                                   const Consensus::Params& consensus)
{
    CMNAuth mnauth;
    const uint256 pro_tx_hash{mn_activeman.GetProTxHash()};
    if (pro_tx_hash.IsNull()) {
        return std::nullopt;
    }
    if (peer.IsInboundConn()) {
        // The bind address is not compared and a port forward may land on the listen port instead of the registered one
        const uint16_t local_port{peer.addrBind.GetPort()};
        const uint16_t listen_port{GetListenPort()};
        const uint16_t service_port{mn_activeman.GetService().GetPort()};
        if ((local_port != listen_port && local_port != service_port) || peer.IsConnectedThroughPrivacyNet()) {
            LogPrint(BCLog::NET_NETCONN,
                     "CMNAuth -- Not sending MNAUTH on unexpected local service, listen port=%d, service port=%d, "
                     "connected=%s, network=%s, peer=%d\n",
                     listen_port, service_port, peer.addrBind.ToStringAddrPort(),
                     GetNetworkName(peer.ConnectedThroughNetwork()), peer.GetId());
            return std::nullopt;
        }
    }

    const auto receivedMNAuthChallenge = peer.GetReceivedMNAuthChallenge();
    if (receivedMNAuthChallenge.IsNull()) {
        return std::nullopt;
    }
    // We include fInbound in signHash to forbid interchanging of challenges by a man in the middle (MITM). This way
    // we protect ourselves against MITM in this form:
    //   node1 <- Eve -> node2
    // It does not protect against:
    //   node1 -> Eve -> node2
    // This is ok as we only use MNAUTH as a DoS protection and not for sensitive stuff
    int nOurNodeVersion{PROTOCOL_VERSION};
    if (Params().GetChainType() != ChainType::MAIN && gArgs.IsArgSet("-pushversion")) {
        nOurNodeVersion = gArgs.GetIntArg("-pushversion", PROTOCOL_VERSION);
    }
    const uint256 signHash{::SerializeHash(std::make_tuple(mn_activeman.GetPubKey(), receivedMNAuthChallenge, peer.IsInboundConn(), nOurNodeVersion))};

    mnauth.proRegTxHash = pro_tx_hash;

    // all clients uses basic BLS
    mnauth.sig = mn_activeman.Sign(signHash);

    // The signature of the lattice key follows the message a peer always read, which reads it if
    // the entry asks for it
    auto pq_sig{
        mn_activeman.SignPq(pqmn::MnAuthMessage(pqmn::ChainId(consensus), mnauth.proRegTxHash, signHash))};
    return std::make_pair(std::move(mnauth), std::move(pq_sig));
}

void SendMnAuth(CNode& peer, CConnman& connman, const CMNAuth& mnauth, const std::vector<uint8_t>& pq_sig)
{
    LogPrint(BCLog::NET_NETCONN, "CMNAuth -- Sending MNAUTH, peer=%d\n", peer.GetId());
    if (pq_sig.empty()) {
        connman.PushMessage(&peer, NetMsg::Make(NetMsgType::MNAUTH, mnauth));
    } else {
        connman.PushMessage(&peer, NetMsg::Make(NetMsgType::MNAUTH, mnauth, pq_sig));
    }
}
} // namespace

void CMNAuth::PushMNAUTH(CNode& peer, CConnman& connman, const CActiveMasternodeManager& mn_activeman,
                         const Consensus::Params& consensus)
{
    if (peer.m_mnauth_sent.load()) return;
    const auto signed_mnauth{SignMnAuth(peer, mn_activeman, consensus)};
    if (!signed_mnauth) return;
    const auto& [mnauth, pq_sig]{*signed_mnauth};
    peer.m_mnauth_sent_pq = !pq_sig.empty();
    SendMnAuth(peer, connman, mnauth, pq_sig);
    // Set after the first is queued, so that Reauthenticate cannot queue another ahead of it
    peer.m_mnauth_sent = true;
}

namespace {
enum class LatticeAuth { VERIFIED, FAILED, ABSENT };

//! The lattice signature that follows a MNAUTH of a masternode whose entry names an operator
//! lattice key. ABSENT also when this node does not have the key and cannot judge.
LatticeAuth ReadLatticeAuth(DataStream& vRecv, const CDeterministicMN& dmn, const uint256& sign_hash,
                            CDeterministicMNManager* pq_keys, const Consensus::Params& consensus)
{
    std::vector<uint8_t> pq_sig;
    try {
        vRecv >> LIMITED_VECTOR(pq_sig, *pqmn::RoleSigSize(pqmn::Role::OPERATOR));
    } catch (const std::ios_base::failure&) {
        pq_sig.clear();
    }
    const auto pq_key{pq_sig.empty() || pq_keys == nullptr ? nullptr : pq_keys->GetPqKey(dmn.pdmnState->pq.operatorKeyId)};
    if (pq_key == nullptr) return LatticeAuth::ABSENT;
    return pqmn::Verify(pqmn::Role::OPERATOR, *pq_key,
                        pqmn::MnAuthMessage(pqmn::ChainId(consensus), dmn.proTxHash, sign_hash), pq_sig)
               ? LatticeAuth::VERIFIED
               : LatticeAuth::FAILED;
}

uint256 MnAuthSignHash(const CNode& peer, const CBLSPublicKey& operator_key)
{
    // See comment in PushMNAUTH (fInbound is negated here as we're on the other side of the connection)
    return ::SerializeHash(std::make_tuple(operator_key, peer.GetSentMNAuthChallenge(), !peer.IsInboundConn(), peer.nVersion.load()));
}
} // namespace

void CMNAuth::Reauthenticate(CConnman& connman, const CActiveMasternodeManager& mn_activeman, int tip_height,
                             const Consensus::Params& consensus)
{
    const auto status{mn_activeman.GetPqKeyStatus()};
    if (status.registered.IsNull() || status.Missing() || tip_height < status.reauth_heights[0] ||
        tip_height >= status.required_height) {
        return;
    }
    // Signing takes the active masternode manager's lock, under which that reads the node list
    const CConnman::NodesSnapshot snap{connman, CConnman::FullyConnectedOnly};
    for (CNode* pnode : snap.Nodes()) {
        if (pnode->fDisconnect || !pnode->m_mnauth_sent.load() || pnode->m_mnauth_sent_pq.load()) continue;
        LOCK(pnode->m_mnauth_reauth_mutex);
        auto& reauth{pnode->m_mnauth_reauth};
        // After the key changed, a peer that read the earlier ones would take one with the new key
        // for a forgery until it has the block that changed it, and drops the connection with that block
        if (reauth.first_height == -1) reauth.first_height = status.reauth_heights[0];
        if (reauth.first_height != status.reauth_heights[0] || reauth.sends >= pqmn::MNAUTH_REAUTH_SENDS ||
            tip_height < status.reauth_heights[reauth.sends] || tip_height <= reauth.tip_height) {
            continue;
        }
        const auto signed_mnauth{SignMnAuth(*pnode, mn_activeman, consensus)};
        if (!signed_mnauth || signed_mnauth->second.empty()) continue;
        SendMnAuth(*pnode, connman, signed_mnauth->first, signed_mnauth->second);
        ++reauth.sends;
        reauth.tip_height = tip_height;
    }
}

MessageProcessingResult CMNAuth::AddLatticeSignature(CNode& peer, const CDeterministicMNList& tip_mn_list, DataStream& vRecv,
                                                     CDeterministicMNManager* pq_keys, const Consensus::Params& consensus)
{
    const auto dmn{tip_mn_list.GetMN(peer.GetVerifiedProRegTxHash())};
    if (!dmn || !dmn->pdmnState->pq.HasOperatorKey() ||
        dmn->pdmnState->OperatorKey().GetHash() != peer.GetVerifiedPubKeyHash()) {
        // The sender is a block ahead of this node, or the entry changed again: nothing is
        // verified and nothing is to punish. The list change itself decides about the peer.
        return {};
    }
    const CBLSPublicKey operator_key{dmn->pdmnState->pubKeyOperator.Get()};
    switch (ReadLatticeAuth(vRecv, *dmn, MnAuthSignHash(peer, operator_key), pq_keys, consensus)) {
    case LatticeAuth::VERIFIED:
        LogPrint(BCLog::NET_NETCONN, "CMNAuth::%s -- Masternode %s added the signature of its lattice key, peer=%d\n",
                 __func__, dmn->proTxHash.ToString(), peer.GetId());
        peer.SetVerifiedPqKeyId(dmn->pdmnState->pq.operatorKeyId);
        return {};
    case LatticeAuth::FAILED:
        return MisbehavingError{10, "mnauth lattice signature verification failed"};
    case LatticeAuth::ABSENT:
        break;
    }
    return pq_keys != nullptr && pq_keys->GetPqKey(dmn->pdmnState->pq.operatorKeyId) != nullptr
               ? MisbehavingError{100, "duplicate mnauth"}
               : MessageProcessingResult{};
}

MessageProcessingResult CMNAuth::RepeatLatticeSignature(CNode& peer, const CDeterministicMNList& tip_mn_list,
                                                        DataStream& vRecv, CDeterministicMNManager& pq_keys,
                                                        const Consensus::Params& consensus)
{
    const auto dmn{tip_mn_list.GetMN(peer.GetVerifiedProRegTxHash())};
    if (!dmn || dmn->pdmnState->pq.operatorKeyId != peer.GetVerifiedPqKeyId() ||
        dmn->pdmnState->OperatorKey().GetHash() != peer.GetVerifiedPubKeyHash()) {
        // The entry changed since the peer was authenticated: as in AddLatticeSignature, the
        // list change itself decides about the peer
        return {};
    }
    if (peer.m_mnauth_repeats.load() < pqmn::MNAUTH_REAUTH_SENDS - 1 &&
        ReadLatticeAuth(vRecv, *dmn, MnAuthSignHash(peer, dmn->pdmnState->pubKeyOperator.Get()), &pq_keys, consensus) ==
            LatticeAuth::VERIFIED) {
        ++peer.m_mnauth_repeats;
        LogPrint(BCLog::NET_NETCONN, "CMNAuth::%s -- Masternode %s repeated the signature of its lattice key, peer=%d\n",
                 __func__, dmn->proTxHash.ToString(), peer.GetId());
        return {};
    }
    return MisbehavingError{100, "duplicate mnauth"};
}

MessageProcessingResult CMNAuth::ProcessMessage(CNode& peer, ServiceFlags node_services, CConnman& connman, CMasternodeMetaMan& mn_metaman,
                                                const CActiveMasternodeManager* const mn_activeman, const CMasternodeSync& mn_sync,
                                                const CDeterministicMNList& tip_mn_list, std::string_view msg_type, DataStream& vRecv,
                                                const Consensus::Params& consensus, CDeterministicMNManager* pq_keys)
{
    assert(mn_metaman.IsValid());

    if (msg_type != NetMsgType::MNAUTH || !mn_sync.IsBlockchainSynced()) {
        // we can't verify MNAUTH messages when we don't have the latest MN list
        return {};
    }

    CMNAuth mnauth;
    vRecv >> mnauth;

    // only one MNAUTH allowed, and where lattice keys are in force, more of a masternode that
    // authenticated with its BLS key alone, with which it adds the signature of its lattice key
    if (const uint256 verified{peer.GetVerifiedProRegTxHash()}; !verified.IsNull()) {
        if (verified != mnauth.proRegTxHash || pq_keys == nullptr) {
            return MisbehavingError{100, "duplicate mnauth"};
        }
        if (!peer.GetVerifiedPqKeyId().IsNull()) return RepeatLatticeSignature(peer, tip_mn_list, vRecv, *pq_keys, consensus);
        return AddLatticeSignature(peer, tip_mn_list, vRecv, pq_keys, consensus);
    }

    if ((~node_services) & (NODE_NETWORK | NODE_BLOOM)) {
        // either NODE_NETWORK or NODE_BLOOM bit is missing in node's services
        return MisbehavingError{100, "mnauth from a node with invalid services"};
    }

    if (mnauth.proRegTxHash.IsNull()) {
        return MisbehavingError{100, "empty mnauth proRegTxHash"};
    }

    if (!mnauth.sig.IsValid()) {
        LogPrint(BCLog::NET_NETCONN, "CMNAuth::ProcessMessage -- invalid mnauth for protx=%s with sig=%s\n",
                 mnauth.proRegTxHash.ToString(), mnauth.sig.ToString());
        return MisbehavingError{100, "invalid mnauth signature"};
    }

    const auto dmn = tip_mn_list.GetMN(mnauth.proRegTxHash);
    if (!dmn) {
        // in case node was unlucky and not up to date, just let it be connected as a regular node, which gives it
        // a chance to get up-to-date and thus realize that it's not a MN anymore. We still give it a
        // low DoS score.
        return MisbehavingError{10, "missing mnauth masternode"};
    }

    const CBLSPublicKey pubKey(dmn->pdmnState->pubKeyOperator.Get());
    const uint256 signHash{MnAuthSignHash(peer, pubKey)};
    LogPrint(BCLog::NET_NETCONN, "CMNAuth::%s -- constructed signHash for nVersion %d, peer=%d\n", __func__, peer.nVersion, peer.GetId());

    const pqmn::CMnState& pq{dmn->pdmnState->pq};
    const LatticeAuth lattice_auth{pq.HasOperatorKey() ? ReadLatticeAuth(vRecv, *dmn, signHash, pq_keys, consensus) : LatticeAuth::ABSENT};
    // After a MNAUTH that left the peer unauthenticated without a score (the lattice signature
    // was missing), the BLS signature of another one is verified only behind a lattice
    // signature that verifies, and not for nothing
    if (peer.m_mnauth_unscored.load()) {
        if (lattice_auth == LatticeAuth::FAILED)
            return MisbehavingError{10, "mnauth lattice signature verification failed"};
        if (lattice_auth == LatticeAuth::ABSENT) return MisbehavingError{100, "duplicate mnauth"};
    }

    if (!mnauth.sig.VerifyInsecure(dmn->pdmnState->pubKeyOperator.Get(), signHash)) {
        // Same as above, MN seems to not know its fate yet, so give it a chance to update. If this is a
        // malicious node (DoSing us), it'll get banned soon.
        return MisbehavingError{10, "mnauth signature verification failed"};
    }

    const bool pq_verified{lattice_auth == LatticeAuth::VERIFIED};
    if (pq.HasOperatorKey()) {
        // The operator of this masternode authenticates with both its keys. For a number of
        // blocks after the key is mined its BLS key alone is enough: the owner may have
        // registered the key before the operator's node holds it, and a node may be a block
        // behind (also behind a change of the key: a signature of the key before is then as
        // good as none). A peer that is let in that way is dropped once the key is required
        // (CMNAuth::DropBlsOnlyPeers).
        const bool required{tip_mn_list.GetHeight() >=
                            pqmn::MnAuthRequiredHeight(pq.operatorKeyHeight,
                                                       consensus.pqmn.mnauthGraceBlocks)};
        if (!pq_verified && required) {
            if (lattice_auth == LatticeAuth::FAILED) return MisbehavingError{10, "mnauth lattice signature verification failed"};
            // Its operator has not given the node the key: not authenticated. Nothing to
            // punish, and nothing more to hear on this connection.
            LogPrint(BCLog::NET_NETCONN, "CMNAuth::%s -- mnauth without the lattice signature of the operator of %s, peer=%d\n",
                     __func__, mnauth.proRegTxHash.ToString(), peer.GetId());
            peer.m_mnauth_unscored = true;
            return {};
        }
    }

    if (!peer.IsInboundConn()) {
        mn_metaman.SetLastOutboundSuccess(mnauth.proRegTxHash, GetTime<std::chrono::seconds>().count());
        if (peer.m_masternode_probe_connection) {
            LogPrint(BCLog::NET_NETCONN, "CMNAuth::ProcessMessage -- Masternode probe successful for %s, disconnecting. peer=%d\n",
                     mnauth.proRegTxHash.ToString(), peer.GetId());
            peer.fDisconnect = true;
            return {};
        }
    }

    const uint256 myProTxHash = mn_activeman != nullptr ? mn_activeman->GetProTxHash() : uint256();

    connman.ForEachNode([&](CNode* pnode2) {
        if (peer.fDisconnect) {
            // we've already disconnected the new peer
            return;
        }

        if (pnode2->GetVerifiedProRegTxHash() == mnauth.proRegTxHash) {
            const bool other_pq_verified{!pnode2->GetVerifiedPqKeyId().IsNull()};
            if (pq_verified && !other_pq_verified) {
                // The masternode is here with both its keys, and the older connection has its
                // identity by the BLS key alone: the older one goes
                LogPrint(BCLog::NET_NETCONN,
                         "CMNAuth::ProcessMessage -- Masternode %s authenticated with its lattice key, dropping peer "
                         "%d that did not, peer=%d\n",
                         mnauth.proRegTxHash.ToString(), pnode2->GetId(), peer.GetId());
                pnode2->fDisconnect = true;
                return;
            }
            if (!pq_verified && other_pq_verified) {
                // ... and a connection that has the BLS key alone never takes the place of one
                // that has both
                LogPrint(BCLog::NET_NETCONN,
                         "CMNAuth::ProcessMessage -- Masternode %s is verified with its lattice key as peer %d, "
                         "dropping the connection that came without it, peer=%d\n",
                         mnauth.proRegTxHash.ToString(), pnode2->GetId(), peer.GetId());
                peer.fDisconnect = true;
                return;
            }
            if (mn_activeman != nullptr && !myProTxHash.IsNull()) {
                const auto deterministicOutbound = llmq::utils::DeterministicOutboundConnection(myProTxHash, mnauth.proRegTxHash);
                LogPrint(BCLog::NET_NETCONN, "CMNAuth::ProcessMessage -- Masternode %s has already verified as peer %d, deterministicOutbound=%s. peer=%d\n",
                         mnauth.proRegTxHash.ToString(), pnode2->GetId(), deterministicOutbound.ToString(), peer.GetId());
                if (deterministicOutbound == myProTxHash) {
                    // NOTE: do not drop inbound nodes here, mark them so that
                    // they would be disconnected later in CMasternodeUtils::DoMaintenance
                    if (pnode2->IsInboundConn()) {
                        LogPrint(BCLog::NET_NETCONN, "CMNAuth::ProcessMessage -- marking old inbound for dropping it later, peer=%d\n", pnode2->GetId());
                        pnode2->m_masternode_duplicate_inbound = true;
                    } else if (peer.IsInboundConn()) {
                        LogPrint(BCLog::NET_NETCONN, "CMNAuth::ProcessMessage -- marking new inbound for dropping it later, peer=%d\n", peer.GetId());
                        peer.m_masternode_duplicate_inbound = true;
                    }
                } else {
                    if (!pnode2->IsInboundConn()) {
                        LogPrint(BCLog::NET_NETCONN, "CMNAuth::ProcessMessage -- dropping old outbound, peer=%d\n", pnode2->GetId());
                        pnode2->fDisconnect = true;
                    } else if (!peer.IsInboundConn()) {
                        LogPrint(BCLog::NET_NETCONN, "CMNAuth::ProcessMessage -- dropping new outbound, peer=%d\n", peer.GetId());
                        peer.fDisconnect = true;
                    }
                }
            } else {
                LogPrint(BCLog::NET_NETCONN, "CMNAuth::ProcessMessage -- Masternode %s has already verified as peer %d, dropping new connection. peer=%d\n",
                         mnauth.proRegTxHash.ToString(), pnode2->GetId(), peer.GetId());
                peer.fDisconnect = true;
            }
        }
    });

    if (peer.fDisconnect) {
        return {};
    }

    peer.SetVerifiedPqKeyId(pq_verified ? dmn->pdmnState->pq.operatorKeyId : uint256{});
    if (!connman.TryMarkVerified(peer.GetId(), mnauth.proRegTxHash, dmn->pdmnState->OperatorKey().GetHash())) {
        // At the verified-inbound cap for this identity. Not a misbehavior: a legitimate
        // reconnect racing not-yet-reaped stale legs must not be banned.
        peer.fDisconnect = true;
        return {};
    }

    if (!peer.m_masternode_iqr_connection && connman.IsMasternodeQuorumRelayMember(peer.GetVerifiedProRegTxHash())) {
        // Tell our peer that we're interested in plain LLMQ recovered signatures.
        // Otherwise, the peer would only announce/send messages resulting from QRECSIG,
        // e.g. InstantSend locks or ChainLocks. SPV and regular full nodes should not send
        // this message as they are usually only interested in the higher level messages.
        connman.PushMessage(&peer, NetMsg::Make(NetMsgType::QSENDRECSIGS, true));
        peer.m_masternode_iqr_connection = true;
    }

    LogPrint(BCLog::NET_NETCONN, "CMNAuth::%s -- Valid MNAUTH for %s, peer=%d\n", __func__, mnauth.proRegTxHash.ToString(), peer.GetId());
    return {};
}

void CMNAuth::DropBlsOnlyPeers(CConnman& connman, const CDeterministicMNList& tip_mn_list,
                               const Consensus::Params& consensus)
{
    connman.ForEachNode([&](CNode* pnode) {
        const uint256 pro_tx_hash{pnode->GetVerifiedProRegTxHash()};
        if (pro_tx_hash.IsNull() || pnode->fDisconnect) return;
        const auto dmn{tip_mn_list.GetMN(pro_tx_hash)};
        if (!dmn) return;
        const pqmn::CMnState& pq{dmn->pdmnState->pq};
        // The key the peer authenticated with is compared, not whether it had one: the list
        // may have changed between the check of its signature and its being marked verified
        const uint256 verified_key{pnode->GetVerifiedPqKeyId()};
        const bool other_key{!verified_key.IsNull() && verified_key != pq.operatorKeyId};
        const bool no_key_when_required{verified_key.IsNull() && pq.HasOperatorKey() &&
                                        tip_mn_list.GetHeight() >=
                                            pqmn::MnAuthRequiredHeight(pq.operatorKeyHeight, consensus.pqmn.mnauthGraceBlocks)};
        if (other_key || no_key_when_required) {
            LogPrint(BCLog::NET_NETCONN,
                     "CMNAuth::DropBlsOnlyPeers -- Disconnecting MN %s that authenticated without the lattice key its "
                     "entry names, peer=%d\n",
                     pro_tx_hash.ToString(), pnode->GetId());
            pnode->fDisconnect = true;
        }
    });
}

void CMNAuth::NotifyMasternodeListChanged(bool undo, const CDeterministicMNList& oldMNList, const CDeterministicMNListDiff& diff, CConnman& connman)
{
    // we're only interested in updated/removed MNs. Added MNs are of no interest for us
    if (diff.updatedMNs.empty() && diff.removedMns.empty()) {
        return;
    }

    connman.ForEachNode([&oldMNList, &diff](CNode* pnode) {
        const auto verifiedProRegTxHash = pnode->GetVerifiedProRegTxHash();
        if (verifiedProRegTxHash.IsNull()) {
            return;
        }
        const auto verifiedDmn = oldMNList.GetMN(verifiedProRegTxHash);
        if (!verifiedDmn) {
            return;
        }
        bool doRemove = false;
        if (diff.removedMns.count(verifiedDmn->GetInternalId())) {
            doRemove = true;
        } else if (const auto it = diff.updatedMNs.find(verifiedDmn->GetInternalId()); it != diff.updatedMNs.end()) {
            if ((it->second.fields & CDeterministicMNStateDiff::Field_pubKeyOperator) &&
                it->second.state.OperatorKey().GetHash() != pnode->GetVerifiedPubKeyHash()) {
                doRemove = true;
            }
            // The peer authenticated with the lattice operator key the entry named: with
            // another one in the entry it does so again. A peer that authenticated with its BLS
            // key alone stays, whether the entry gets a key, loses one or gets another: its BLS
            // key is the entry's as before, and dropping every masternode's connections in the
            // block that registers its first key, or when that block is disconnected, stalls
            // its quorums.
            if (const uint256 verified_key{pnode->GetVerifiedPqKeyId()};
                (it->second.fields & CDeterministicMNStateDiff::Field_pq) && !verified_key.IsNull() &&
                it->second.state.pq.operatorKeyId != verified_key) {
                doRemove = true;
            }
        }

        if (doRemove) {
            LogPrint(BCLog::NET_NETCONN, "CMNAuth::NotifyMasternodeListChanged -- Disconnecting MN %s due to key changed/removed, peer=%d\n",
                     verifiedProRegTxHash.ToString(), pnode->GetId());
            pnode->fDisconnect = true;
        }
    });
}
