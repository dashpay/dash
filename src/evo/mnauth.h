// Copyright (c) 2019-2025 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_EVO_MNAUTH_H
#define BITCOIN_EVO_MNAUTH_H

#include <bls/bls.h>
#include <msg_result.h>
#include <evo/types.h>
#include <pqmn/keys.h>

#include <protocol.h>
#include <serialize.h>
#include <uint256.h>

#include <string_view>

class CActiveMasternodeManager;
class CBlockIndex;
class CConnman;
class DataStream;
class CDeterministicMNList;
class CDeterministicMNManager;
class CDeterministicMNListDiff;
class CMasternodeMetaMan;
class CMasternodeSync;
class CNode;

enum ServiceFlags : uint64_t;

/**
 * This class handles the p2p message MNAUTH. MNAUTH is sent directly after VERACK and authenticates the sender as a
 * masternode. It is only sent when the sender is actually a masternode.
 *
 * MNAUTH signs a challenge that was previously sent via VERSION. The challenge is signed differently depending on
 * the connection being an inbound or outbound connection, which avoids MITM of this form:
 *   node1 <- Eve -> node2
 * while still allowing:
 *   node1 -> Eve -> node2
 *
 * This is fine as we only use this mechanism for DoS protection. It allows us to keep masternode connections open for
 * a very long time without evicting the connections when inbound connection limits are hit (non-MNs will then be evicted).
 *
 * If we ever want to add transfer of sensitive data, THIS AUTHENTICATION MECHANISM IS NOT ENOUGH!! We'd need to implement
 * proper encryption for these connections first.
 */

class CMNAuth
{
public:
    uint256 proRegTxHash;
    CBLSSignature sig;

    //! The signature of the node's operator key on BLS24-509 over the same challenge, if it was
    //! given one. A masternode that has registered such a key is known by it alone; which of the
    //! two signatures counts is for the receiver to say, by the masternode list at its own tip,
    //! so that the two ends need not agree on whether the registration is mined yet.
    CBLSSignature sigBls24;

    SERIALIZE_METHODS(CMNAuth, obj)
    {
        READWRITE(obj.proRegTxHash, obj.sig);
        bool has_bls24{obj.sigBls24.IsValid()};
        // The lattice signature of the operator may follow (CMNAuth::ProcessMessage reads it)
        if constexpr (decltype(ser_action)::ForRead()) has_bls24 = BLSTailIsBls24(s, pqmn::SigSerSizes(pqmn::Role::OPERATOR));
        if (has_bls24) {
            READWRITE(BLSEncoded(const_cast<CBLSSignature&>(obj.sigBls24), BLSScheme::Bls24));
        }
    }

    //! key_rules: of the block after the sender's tip. Its signature of its key on BLS24-509 is sent once pqai2 is
    //! active, which a node without the curve, or before it, would read as the start of the lattice signature. A
    //! node that does not hold the key on BLS24-509 its entry was given in the last mnauth grace (the lattice
    //! operator key's, pqmn::MnAuthRequiredHeight) signs with its key of BLS12-381 alone, until the switch.
    static void PushMNAUTH(CNode& peer, CConnman& connman, const CActiveMasternodeManager& mn_activeman,
                           CDeterministicMNManager& dmnman, OperatorKeyRules key_rules);

    /**
     * @pre CMasternodeMetaMan's database must be successfully loaded before
     *      attempting to call this function regardless of sync state
     */
    [[nodiscard]] static MessageProcessingResult ProcessMessage(CNode& peer, ServiceFlags node_services, CConnman& connman, CMasternodeMetaMan& mn_metaman,
                                                                const CActiveMasternodeManager* const mn_activeman, const CMasternodeSync& mn_sync,
                                                                const CDeterministicMNList& tip_mn_list, OperatorKeyRules key_rules, std::string_view msg_type,
                                                                DataStream& vRecv, CDeterministicMNManager* pq_keys = nullptr);
    static void NotifyMasternodeListChanged(bool undo, const CDeterministicMNList& oldMNList, const CDeterministicMNListDiff& diff, CConnman& connman);

    /** A verified masternode peer that authenticated with its BLS key alone, while the entry of
     *  its masternode names an operator lattice key (it authenticated before the key was mined,
     *  or in the blocks after it in which the BLS key is still enough), is dropped from the
     *  height at which the key is required (pqmn::MnAuthRequiredHeight), and not before: until
     *  then its quorums keep their connections, however many masternodes registered their keys
     *  together. The masternode connects anew and authenticates with both keys; whoever had its
     *  identity by the BLS key alone does not get it back. So is a peer that has the identity by
     *  its key of BLS12-381 in the grace of its key on BLS24-509, from the end of that grace or
     *  from the switch. Called periodically. */
    static void DropBlsOnlyPeers(CConnman& connman, CDeterministicMNManager& dmnman, const CDeterministicMNList& tip_mn_list,
                                 OperatorKeyRules key_rules);
};


#endif // BITCOIN_EVO_MNAUTH_H
