// Copyright (c) 2014-2025 The Dash Core developers
// Distributed under the MIT/X11 software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_ACTIVE_MASTERNODE_H
#define BITCOIN_ACTIVE_MASTERNODE_H

#include <memory>
#include <bls/bls.h>


#include <netaddress.h>
#include <evo/types.h>
#include <primitives/transaction.h>
#include <threadsafety.h>
#include <validationinterface.h>

class CConnman;
class CDeterministicMNManager;
namespace pqmn {
class CSecretKey;
} // namespace pqmn

class CActiveMasternodeManager
{
private:
    CConnman& m_connman;
    CDeterministicMNManager& m_dmnman;
    const CBLSPublicKey m_operator_pk;
    const CBLSSecretKey m_operator_sk;
    //! The operator's lattice key (-masternodepqkey). Set once, before the node acts as a masternode.
    std::shared_ptr<const pqmn::CSecretKey> m_pq_operator_key;

private:
    enum class MasternodeState {
        WAITING_FOR_PROTX,
        POSE_BANNED,
        REMOVED,
        OPERATOR_KEY_CHANGED,
        PROTX_IP_CHANGED,
        READY,
        SOME_ERROR,
    };

    mutable SharedMutex cs;
    COutPoint m_outpoint GUARDED_BY(cs);
    CService m_service GUARDED_BY(cs);
    MasternodeState m_state GUARDED_BY(cs){MasternodeState::WAITING_FOR_PROTX};
    std::string m_error GUARDED_BY(cs);
    uint256 m_protx_hash GUARDED_BY(cs);
    //! The operator's key on BLS24-509, if the node was given one. It is what the node acts with in
    //! quorums on that curve.
    CBLSPublicKey m_operator_pk_bls24 GUARDED_BY(cs);
    CBLSSecretKey m_operator_sk_bls24 GUARDED_BY(cs);

public:
    CActiveMasternodeManager() = delete;
    CActiveMasternodeManager(const CActiveMasternodeManager&) = delete;
    CActiveMasternodeManager& operator=(const CActiveMasternodeManager&) = delete;
    explicit CActiveMasternodeManager(CConnman& connman, CDeterministicMNManager& dmnman, const CBLSSecretKey& sk);
    ~CActiveMasternodeManager();

    void UpdatedBlockTip(const CBlockIndex* pindexNew, const CBlockIndex* pindexFork, bool fInitialDownload)
        EXCLUSIVE_LOCKS_REQUIRED(!cs);

    void Init(const CBlockIndex* pindex) EXCLUSIVE_LOCKS_REQUIRED(!cs) { LOCK(cs); InitInternal(pindex); };

    std::string GetStateString() const;
    std::string GetStatus() const;

    static bool IsValidNetAddr(const CService& addrIn);

    template <template <typename> class EncryptedObj, typename Obj>
    [[nodiscard]] bool Decrypt(const EncryptedObj<Obj>& obj, size_t idx, Obj& ret_obj) const
        EXCLUSIVE_LOCKS_REQUIRED(!cs);
    [[nodiscard]] CBLSSignature Sign(const uint256& hash) const EXCLUSIVE_LOCKS_REQUIRED(!cs);
    //! With the operator key of a quorum's curve. Not valid when the node has no key on BLS24-509.
    [[nodiscard]] CBLSSignature Sign(const uint256& hash, bool bls24) const EXCLUSIVE_LOCKS_REQUIRED(!cs);
    void SetBls24OperatorKey(const CBLSSecretKey& sk) EXCLUSIVE_LOCKS_REQUIRED(!cs);
    [[nodiscard]] bool HasBls24OperatorKey() const EXCLUSIVE_LOCKS_REQUIRED(!cs);
    [[nodiscard]] CBLSPublicKey GetPubKey(bool bls24) const EXCLUSIVE_LOCKS_REQUIRED(!cs);
    //! As the operator, where the signature travels as bytes: with the key on BLS24-509 if it is
    //! the one registered for this masternode, else with the key of BLS12-381 in the basic scheme
    [[nodiscard]] std::vector<uint8_t> SignBasic(const uint256& hash, OperatorKeyRules key_rules) const
        EXCLUSIVE_LOCKS_REQUIRED(!cs);
    //! Whether this masternode has a key that signs for its operator (CDeterministicMNState::OperatorSigningKey):
    //! where the quorums on BLS24-509 sign (key_rules) only its registered key on that curve does. Without one
    //! it signs nothing as its operator: no CoinJoin queue, no trigger, no vote
    [[nodiscard]] bool SignsForOperator(OperatorKeyRules key_rules) const EXCLUSIVE_LOCKS_REQUIRED(!cs);

    void SetPqOperatorKey(pqmn::CSecretKey key);
    /** The signature of the operator's lattice key over `message`, if the list at the chain tip
     *  names that key as this masternode's. Empty otherwise: nobody expects a lattice signature
     *  of a masternode whose entry has no such key, and one by another key verifies nowhere. */
    [[nodiscard]] std::vector<uint8_t> SignPq(const uint256& message) const EXCLUSIVE_LOCKS_REQUIRED(!cs);
    /** The operator lattice key this masternode's entry names at the chain tip against the one
     *  the node was started with. A node without the key its entry names authenticates to no
     *  peer once the key is asked for, and then takes part in no DKG. */
    struct PqKeyStatus {
        uint256 registered;      //!< operatorKeyId of the entry, or null
        uint256 configured;      //!< the key of -masternodepqkey, or null
        int required_height{-1}; //!< the height from which peers ask for the key's signature
        [[nodiscard]] bool Missing() const { return !registered.IsNull() && registered != configured; }
        [[nodiscard]] std::string ToString() const;
    };
    [[nodiscard]] PqKeyStatus GetPqKeyStatus() const EXCLUSIVE_LOCKS_REQUIRED(!cs);

    [[nodiscard]] COutPoint GetOutPoint() const { READ_LOCK(cs); return m_outpoint; }
    [[nodiscard]] uint256 GetProTxHash() const { READ_LOCK(cs); return m_protx_hash; }
    [[nodiscard]] CService GetService() const { READ_LOCK(cs); return m_service; }
    [[nodiscard]] CBLSPublicKey GetPubKey() const;

private:
    void InitInternal(const CBlockIndex* pindex) EXCLUSIVE_LOCKS_REQUIRED(cs);
    bool GetLocalAddress(CService& addrRet) EXCLUSIVE_LOCKS_REQUIRED(cs);
};

#endif // BITCOIN_ACTIVE_MASTERNODE_H
