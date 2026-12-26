// Copyright (c) 2019-2025 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_EVO_MNAUTH_H
#define BITCOIN_EVO_MNAUTH_H

#include <bls/bls.h>
#include <msg_result.h>

#include <serialize.h>
#include <uint256.h>

#include <stdint.h>
#include <string_view>

class CActiveMasternodeManager;
class CConnman;
class DataStream;
class CDeterministicMNList;
class CDeterministicMNManager;
class CDeterministicMNListDiff;
class CMasternodeMetaMan;
class CMasternodeSync;
class CNode;
namespace Consensus {
struct Params;
} // namespace Consensus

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

    SERIALIZE_METHODS(CMNAuth, obj)
    {
        READWRITE(obj.proRegTxHash, obj.sig);
    }

    static void PushMNAUTH(CNode& peer, CConnman& connman, const CActiveMasternodeManager& mn_activeman,
                           const Consensus::Params& consensus);

    /** A masternode whose entry was given its operator lattice key after it authenticated to a
     *  peer with its BLS key alone sends that peer further MNAUTH messages, with both
     *  signatures, on the same connection: one from each of
     *  CActiveMasternodeManager::PqKeyStatus::reauth_heights on, which differ from masternode to
     *  masternode and lie before peers ask for the key, at most one per block, so that a peer
     *  that had not connected the key's block when one arrived reads a later one. So the
     *  connections it had before the key's block outlive the grace. Called periodically. */
    static void Reauthenticate(CConnman& connman, const CActiveMasternodeManager& mn_activeman, int tip_height,
                               const Consensus::Params& consensus);

    /**
     * @param pq_keys where lattice keys are in force (pqai is active at the tip), what has their public keys;
     *                nullptr otherwise
     * @pre CMasternodeMetaMan's database must be successfully loaded before
     *      attempting to call this function regardless of sync state
     */
    [[nodiscard]] static MessageProcessingResult ProcessMessage(CNode& peer, ServiceFlags node_services, CConnman& connman, CMasternodeMetaMan& mn_metaman,
                                                                const CActiveMasternodeManager* const mn_activeman, const CMasternodeSync& mn_sync,
                                                                const CDeterministicMNList& tip_mn_list, std::string_view msg_type, DataStream& vRecv,
                                                                const Consensus::Params& consensus,
                                                                CDeterministicMNManager* pq_keys = nullptr);
    static void NotifyMasternodeListChanged(bool undo, const CDeterministicMNList& oldMNList, const CDeterministicMNListDiff& diff, CConnman& connman);

    /** A verified masternode peer that authenticated with its BLS key alone, while the entry of
     *  its masternode names an operator lattice key (it authenticated before the key was mined,
     *  or in the blocks after it in which the BLS key is still enough), is dropped from the
     *  height at which the key is required (pqmn::MnAuthRequiredHeight), and not before: until
     *  then its quorums keep their connections, however many masternodes registered their keys
     *  together. The masternode connects anew and authenticates with both keys; whoever had its
     *  identity by the BLS key alone does not get it back. Called periodically. */
    static void DropBlsOnlyPeers(CConnman& connman, const CDeterministicMNList& tip_mn_list,
                                 const Consensus::Params& consensus);

private:
    /** A further MNAUTH of a peer that is verified as a masternode by its BLS key alone */
    [[nodiscard]] static MessageProcessingResult AddLatticeSignature(CNode& peer, const CDeterministicMNList& tip_mn_list,
                                                                     DataStream& vRecv, CDeterministicMNManager* pq_keys,
                                                                     const Consensus::Params& consensus);
    /** A further MNAUTH of a peer that is verified with its lattice key: without a score where it
     *  carries the signature of that key again, MNAUTH_REAUTH_SENDS - 1 times on a connection, and
     *  where the entry no longer names the keys the peer was verified with */
    [[nodiscard]] static MessageProcessingResult RepeatLatticeSignature(CNode& peer, const CDeterministicMNList& tip_mn_list,
                                                                        DataStream& vRecv, CDeterministicMNManager& pq_keys,
                                                                        const Consensus::Params& consensus);
};


#endif // BITCOIN_EVO_MNAUTH_H
