// Copyright (c) 2019-2025 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <evo/mnauth.h>

#include <active/masternode.h>
#include <bls/bls.h>
#include <bls/bls24_enabled.h>
#include <evo/deterministicmns.h>
#include <llmq/utils.h>
#include <masternode/meta.h>
#include <masternode/sync.h>
#include <pqmn/keys.h>

#include <chainparams.h>
#include <common/args.h>
#include <logging.h>
#include <net.h>
#include <netmessagemaker.h>
#include <util/time.h>

namespace {
//! Whether the masternode's key on BLS24-509 was given to it in the masternode-keys DIP's mnauth grace, which ends
//! where its lattice operator key would be required (pqmn::MnAuthRequiredHeight): `before` is the list that many
//! blocks below the tip
bool Bls24KeyInGrace(const CDeterministicMNList& before, const CDeterministicMN& dmn)
{
    const auto old{before.GetMN(dmn.proTxHash)};
    return !old || old->pdmnState->pq.bls24OperatorKey != dmn.pdmnState->pq.bls24OperatorKey;
}

int MnAuthGrace() { return Params().GetConsensus().pqmn.mnauthGraceBlocks; }
} // namespace

void CMNAuth::PushMNAUTH(CNode& peer, CConnman& connman, const CActiveMasternodeManager& mn_activeman,
                         CDeterministicMNManager& dmnman, OperatorKeyRules key_rules)
{
    CMNAuth mnauth;
    if (mn_activeman.GetProTxHash().IsNull()) {
        return;
    }
    // Until its node holds the key on BLS24-509 its entry was just given, the masternode is known by its key of
    // BLS12-381 for as long as by that key alone after a lattice operator key, and not from the switch
    bool bls12_alone{false};
    if (!mn_activeman.SignsForOperator(key_rules)) {
        if (!key_rules.bls24_signing) {
            const auto me{dmnman.GetListAtChainTip().GetMN(mn_activeman.GetProTxHash())};
            bls12_alone = me && Bls24KeyInGrace(dmnman.GetListBelowChainTip(MnAuthGrace()), *me);
        }
        if (!bls12_alone) {
            LogPrint(BCLog::NET_NETCONN, "CMNAuth::%s -- not sending MNAUTH: the entry's operator key is not this node's, peer=%d\n",
                     __func__, peer.GetId());
            return;
        }
    }

    const auto receivedMNAuthChallenge = peer.GetReceivedMNAuthChallenge();
    if (receivedMNAuthChallenge.IsNull()) {
        return;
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

    mnauth.proRegTxHash = mn_activeman.GetProTxHash();

    // all clients uses basic BLS
    mnauth.sig = mn_activeman.Sign(signHash);
    if (!bls12_alone && key_rules.bls24_active && mn_activeman.HasBls24OperatorKey()) {
        const CBLSPublicKey pubkey{mn_activeman.GetPubKey(/*bls24=*/true)};
        mnauth.sigBls24 = mn_activeman.Sign(::SerializeHash(std::make_tuple(BLSEncoded(pubkey, BLSScheme::Bls24), receivedMNAuthChallenge,
                                                                            peer.IsInboundConn(), nOurNodeVersion)),
                                            /*bls24=*/true);
    }

    LogPrint(BCLog::NET_NETCONN, "CMNAuth::%s -- Sending MNAUTH%s, peer=%d\n", __func__,
             bls12_alone ? " by the key of BLS12-381 alone, in the grace of the entry's key on BLS24-509" : "", peer.GetId());
    // A masternode whose entry names a lattice operator key signs with that key as well. The
    // signature follows the message a peer always read, which reads it if the entry asks for it.
    if (const auto pq_sig{mn_activeman.SignPq(
            pqmn::MnAuthMessage(pqmn::ChainId(Params().GetConsensus()), mnauth.proRegTxHash, signHash))};
        !pq_sig.empty()) {
        connman.PushMessage(&peer, NetMsg::Make(NetMsgType::MNAUTH, mnauth, pq_sig));
        return;
    }
    connman.PushMessage(&peer, NetMsg::Make(NetMsgType::MNAUTH, mnauth));
}

MessageProcessingResult CMNAuth::ProcessMessage(CNode& peer, ServiceFlags node_services, CConnman& connman, CMasternodeMetaMan& mn_metaman,
                                                const CActiveMasternodeManager* const mn_activeman, const CMasternodeSync& mn_sync,
                                                const CDeterministicMNList& tip_mn_list, OperatorKeyRules key_rules, std::string_view msg_type,
                                                DataStream& vRecv, CDeterministicMNManager* pq_keys)
{
    assert(mn_metaman.IsValid());

    if (msg_type != NetMsgType::MNAUTH || !mn_sync.IsBlockchainSynced()) {
        // we can't verify MNAUTH messages when we don't have the latest MN list
        return {};
    }

    // A connection has one MNAUTH. One that names a masternode whose key is on BLS24-509 has a signature that
    // costs fifteen times one of BLS12-381 to verify, and a verification that fails scores a tenth of what ends
    // the connection: after such a message, whatever came of it, the next one is not read.
    if (peer.m_mnauth_named_bls24_key) {
        return MisbehavingError{100, "duplicate mnauth"};
    }

    CMNAuth mnauth;
    vRecv >> mnauth;

    // only one MNAUTH allowed
    if (!peer.GetVerifiedProRegTxHash().IsNull()) {
        return MisbehavingError{100, "duplicate mnauth"};
    }
    // ... also after one that left the peer unauthenticated without a score (the lattice
    // signature was missing): the BLS signature of a second one is not verified for nothing
    if (peer.m_mnauth_unscored.load()) {
        return MisbehavingError{100, "duplicate mnauth"};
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

    // The key the masternode is known by: its key on BLS24-509 if it has registered one, and then no signature
    // of its key of BLS12-381 says anything. Without one it has none once the quorums on that curve sign: it stays
    // connected as any peer
    const CBLSPublicKey* key{dmn->pdmnState->OperatorSigningKey(key_rules)};
    if (key == nullptr) {
        LogPrint(BCLog::NET_NETCONN, "CMNAuth::%s -- masternode %s has no operator key on BLS24-509, peer=%d\n", __func__,
                 mnauth.proRegTxHash.ToString(), peer.GetId());
        return {};
    }
    // In the grace of a key on BLS24-509 the entry was just given, the key of BLS12-381 alone, until the switch
    // (PushMNAUTH)
    const bool bls24_grace{key->IsBls24() && !mnauth.sigBls24.IsValid() && !key_rules.bls24_signing && pq_keys != nullptr &&
                           Bls24KeyInGrace(pq_keys->GetListBelowChainTip(MnAuthGrace()), *dmn)};
    if (bls24_grace) key = &dmn->pdmnState->pubKeyOperator.Get();
    const bool bls24{key->IsBls24()};
    if (bls24) peer.m_mnauth_named_bls24_key = true;
    if (bls24 && !mnauth.sigBls24.IsValid()) {
        // Its node does not hold the key, past the grace or from the switch: not authenticated, and nothing to
        // punish, as without the lattice signature. A node a block behind the end of the grace sends such a one.
        LogPrint(BCLog::NET_NETCONN, "CMNAuth::%s -- mnauth without a signature of the registered key on BLS24-509 of %s, peer=%d\n",
                 __func__, mnauth.proRegTxHash.ToString(), peer.GetId());
        peer.m_mnauth_unscored = true;
        return {};
    }
    const CBLSPublicKey& pubKey{*key};
    // See comment in PushMNAUTH (fInbound is negated here as we're on the other side of the connection)
    const uint256 signHash{bls24 ? ::SerializeHash(std::make_tuple(BLSEncoded(pubKey, BLSScheme::Bls24), peer.GetSentMNAuthChallenge(),
                                                                   !peer.IsInboundConn(), peer.nVersion.load()))
                                 : ::SerializeHash(std::make_tuple(pubKey, peer.GetSentMNAuthChallenge(), !peer.IsInboundConn(), peer.nVersion.load()))};
    LogPrint(BCLog::NET_NETCONN, "CMNAuth::%s -- constructed signHash for nVersion %d, peer=%d\n", __func__, peer.nVersion, peer.GetId());

    if (!(bls24 ? mnauth.sigBls24 : mnauth.sig).VerifyInsecure(pubKey, signHash)) {
        // Same as above, MN seems to not know its fate yet, so give it a chance to update. If this is a
        // malicious node (DoSing us), it'll get banned soon.
        return MisbehavingError{10, "mnauth signature verification failed"};
    }

    bool pq_verified{false};
    if (const pqmn::CMnState& pq{dmn->pdmnState->pq}; pq.HasOperatorKey()) {
        // The operator of this masternode authenticates with both its keys. For a number of
        // blocks after the key is mined its BLS key alone is enough: the owner may have
        // registered the key before the operator's node holds it, and a node may be a block
        // behind (also behind a change of the key: a signature of the key before is then as
        // good as none). A peer that is let in that way is dropped once the key is required
        // (CMNAuth::DropBlsOnlyPeers).
        const bool required{tip_mn_list.GetHeight() >=
                            pqmn::MnAuthRequiredHeight(pq.operatorKeyHeight,
                                                       Params().GetConsensus().pqmn.mnauthGraceBlocks)};
        std::vector<uint8_t> pq_sig;
        try {
            vRecv >> LIMITED_VECTOR(pq_sig, *pqmn::RoleSigSize(pqmn::Role::OPERATOR));
        } catch (const std::ios_base::failure&) {
            pq_sig.clear();
        }
        const auto pq_key{pq_sig.empty() || pq_keys == nullptr ? nullptr : pq_keys->GetPqKey(pq.operatorKeyId)};
        // The lattice key signs the challenge as the key of BLS12-381 does, whichever of the two
        // BLS keys the entry is known by: its holder cannot know which one the receiver's tip asks for
        const uint256 pq_sign_hash{bls24 ? ::SerializeHash(std::make_tuple(dmn->pdmnState->pubKeyOperator.Get(), peer.GetSentMNAuthChallenge(),
                                                                           !peer.IsInboundConn(), peer.nVersion.load()))
                                         : signHash};
        pq_verified = pq_key != nullptr &&
                      pqmn::Verify(pqmn::Role::OPERATOR, *pq_key,
                                   pqmn::MnAuthMessage(pqmn::ChainId(Params().GetConsensus()), mnauth.proRegTxHash, pq_sign_hash),
                                   pq_sig);
        if (!pq_verified && required) {
            if (pq_key != nullptr) return MisbehavingError{10, "mnauth lattice signature verification failed"};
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
            if (pq_verified && !pnode2->m_mnauth_pq_verified.load()) {
                // The masternode is here with both its keys, and the older connection has its
                // identity by the BLS key alone: the older one goes
                LogPrint(BCLog::NET_NETCONN,
                         "CMNAuth::ProcessMessage -- Masternode %s authenticated with its lattice key, dropping peer "
                         "%d that did not, peer=%d\n",
                         mnauth.proRegTxHash.ToString(), pnode2->GetId(), peer.GetId());
                pnode2->fDisconnect = true;
                return;
            }
            if (!pq_verified && pnode2->m_mnauth_pq_verified.load()) {
                // ... and a connection that has the BLS key alone never takes the place of one
                // that has both
                LogPrint(BCLog::NET_NETCONN,
                         "CMNAuth::ProcessMessage -- Masternode %s is verified with its lattice key as peer %d, "
                         "dropping the connection that came without it, peer=%d\n",
                         mnauth.proRegTxHash.ToString(), pnode2->GetId(), peer.GetId());
                peer.fDisconnect = true;
                return;
            }
            // Of two connections that the lattice key does not tell apart, the one by the key on BLS24-509 is kept
            // over one by the key of BLS12-381 in the grace of the other
            if (!bls24_grace && pnode2->m_mnauth_bls24_grace.load()) {
                LogPrint(BCLog::NET_NETCONN,
                         "CMNAuth::ProcessMessage -- Masternode %s authenticated with its key on BLS24-509, dropping peer "
                         "%d that had its key of BLS12-381 alone, peer=%d\n",
                         mnauth.proRegTxHash.ToString(), pnode2->GetId(), peer.GetId());
                pnode2->fDisconnect = true;
                return;
            }
            if (bls24_grace && !pnode2->m_mnauth_bls24_grace.load()) {
                LogPrint(BCLog::NET_NETCONN,
                         "CMNAuth::ProcessMessage -- Masternode %s is verified by its key on BLS24-509 as peer %d, "
                         "dropping the connection that came by its key of BLS12-381, peer=%d\n",
                         mnauth.proRegTxHash.ToString(), pnode2->GetId(), peer.GetId());
                peer.fDisconnect = true;
                return;
            }
            if (mn_activeman != nullptr && !myProTxHash.IsNull()) {
                const auto deterministicOutbound = llmq::utils::DeterministicOutboundConnection(myProTxHash, mnauth.proRegTxHash);
                LogPrint(BCLog::NET_NETCONN, "CMNAuth::ProcessMessage -- Masternode %s has already verified as peer %d, deterministicOutbound=%s. peer=%d\n",
                         mnauth.proRegTxHash.ToString(), pnode2->GetId(), deterministicOutbound.ToString(), peer.GetId());
                if (deterministicOutbound == myProTxHash) {
                    // NOTE: do not drop inbound nodes here, mark them as probes so that
                    // they would be disconnected later in CMasternodeUtils::DoMaintenance
                    if (pnode2->IsInboundConn()) {
                        LogPrint(BCLog::NET_NETCONN, "CMNAuth::ProcessMessage -- marking old inbound for dropping it later, peer=%d\n", pnode2->GetId());
                        pnode2->m_masternode_probe_connection = true;
                    } else if (peer.IsInboundConn()) {
                        LogPrint(BCLog::NET_NETCONN, "CMNAuth::ProcessMessage -- marking new inbound for dropping it later, peer=%d\n", peer.GetId());
                        peer.m_masternode_probe_connection = true;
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

    peer.m_mnauth_pq_verified = pq_verified;
    peer.m_mnauth_bls24_grace = bls24_grace;
    if (!connman.TryMarkVerified(peer.GetId(), mnauth.proRegTxHash,
                                 bls24 ? dmn->pdmnState->pq.Bls24OperatorKeyId()
                                       : dmn->pdmnState->OperatorKey().GetHash())) {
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

void CMNAuth::DropBlsOnlyPeers(CConnman& connman, CDeterministicMNManager& dmnman, const CDeterministicMNList& tip_mn_list,
                               OperatorKeyRules key_rules)
{
    bool in_bls24_grace{false};
    connman.ForEachNode([&](const CNode* pnode) { in_bls24_grace |= pnode->m_mnauth_bls24_grace.load(); });
    if (in_bls24_grace) {
        const CDeterministicMNList before{key_rules.bls24_signing ? CDeterministicMNList{} : dmnman.GetListBelowChainTip(MnAuthGrace())};
        connman.ForEachNode([&](CNode* pnode) {
            if (!pnode->m_mnauth_bls24_grace.load() || pnode->fDisconnect) return;
            const auto dmn{tip_mn_list.GetMN(pnode->GetVerifiedProRegTxHash())};
            const CBLSPublicKey* const key{dmn ? dmn->pdmnState->OperatorSigningKey(key_rules) : nullptr};
            if (key != nullptr && !key->IsBls24()) {
                // Its key of BLS12-381 is the one it is known by (before pqai2, or its key on BLS24-509 cleared)
                pnode->m_mnauth_bls24_grace = false;
                return;
            }
            if (key != nullptr && !key_rules.bls24_signing && Bls24KeyInGrace(before, *dmn)) return;
            LogPrint(BCLog::NET_NETCONN,
                     "CMNAuth::DropBlsOnlyPeers -- Disconnecting MN %s that authenticated by its key of BLS12-381 in the "
                     "grace of its key on BLS24-509, peer=%d\n",
                     pnode->GetVerifiedProRegTxHash().ToString(), pnode->GetId());
            pnode->fDisconnect = true;
        });
    }

    const Consensus::Params& consensus{Params().GetConsensus()};
    if (!consensus.PqmnCanActivate()) return;
    connman.ForEachNode([&](CNode* pnode) {
        const uint256 pro_tx_hash{pnode->GetVerifiedProRegTxHash()};
        if (pro_tx_hash.IsNull() || pnode->m_mnauth_pq_verified.load() || pnode->fDisconnect) return;
        const auto dmn{tip_mn_list.GetMN(pro_tx_hash)};
        if (!dmn || !dmn->pdmnState->pq.HasOperatorKey()) return;
        if (tip_mn_list.GetHeight() >= pqmn::MnAuthRequiredHeight(dmn->pdmnState->pq.operatorKeyHeight,
                                                                   consensus.pqmn.mnauthGraceBlocks)) {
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
            // The key the masternode is known by was set, replaced or cleared. A peer that has the identity by its
            // key of BLS12-381 stays when the masternode is given its first key on BLS24-509: that key is in its
            // grace (DropBlsOnlyPeers)
            if (bls24::Enabled() && (it->second.fields & CDeterministicMNStateDiff::Field_pq) &&
                it->second.state.pq.bls24OperatorKey != verifiedDmn->pdmnState->pq.bls24OperatorKey) {
                if (verifiedDmn->pdmnState->pq.bls24OperatorKey.empty() && !it->second.state.pq.bls24OperatorKey.empty() &&
                    pnode->GetVerifiedPubKeyHash() == verifiedDmn->pdmnState->OperatorKey().GetHash()) {
                    pnode->m_mnauth_bls24_grace = true;
                } else {
                    doRemove = true;
                }
            }
            // The peer authenticated with the lattice operator key the entry named: with
            // another one in the entry it does so again. A peer of an entry that named none
            // stays: its BLS key is the entry's as before, and dropping every masternode's
            // connections in the block that registers its first key stalls its quorums.
            if ((it->second.fields & CDeterministicMNStateDiff::Field_pq) && verifiedDmn->pdmnState->pq.HasOperatorKey() &&
                it->second.state.pq.operatorKeyId != verifiedDmn->pdmnState->pq.operatorKeyId) {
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
