// Copyright (c) 2014-2025 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <active/masternode.h>

#include <bls/bls_ies.h>
#include <chainparams.h>
#include <deploymentstatus.h>
#include <evo/deterministicmns.h>
#include <pqmn/keys.h>
#include <logging.h>
#include <net.h>
#include <netbase.h>
#include <protocol.h>
#include <util/check.h>

namespace {
bool GetLocal(CService& addr, const CNetAddr* paddrPeer)
{
    if (!fListen)
        return false;

    int nBestScore = -1;
    {
        LOCK(g_maplocalhost_mutex);
        int nBestReachability = -1;
        for (const auto& entry : mapLocalHost)
        {
            // For privacy reasons, don't advertise our privacy-network address
            // to other networks and don't advertise our other-network address
            // to privacy networks.
            const Network our_net{entry.first.GetNetwork()};
            const Network peers_net{paddrPeer->GetNetwork()};
            if (our_net != peers_net &&
                (our_net == NET_ONION || our_net == NET_I2P ||
                 peers_net == NET_ONION || peers_net == NET_I2P)) {
                continue;
            }
            int nScore = entry.second.nScore;
            int nReachability = entry.first.GetReachabilityFrom(*paddrPeer);
            if (nReachability > nBestReachability || (nReachability == nBestReachability && nScore > nBestScore))
            {
                addr = CService(entry.first, entry.second.nPort);
                nBestReachability = nReachability;
                nBestScore = nScore;
            }
        }
    }
    return nBestScore >= 0;
}
} // anonymous namespace

CActiveMasternodeManager::CActiveMasternodeManager(CConnman& connman, CDeterministicMNManager& dmnman,
                                                   const CBLSSecretKey& sk) :
    m_connman{connman},
    m_dmnman{dmnman},
    m_operator_pk{sk.GetPublicKey()},
    m_operator_sk{sk}
{
    assert(sk.IsValid()); /* We can assume pk is valid if sk is valid */
    LogPrintf("MASTERNODE:\n  blsPubKeyOperator legacy: %s\n  blsPubKeyOperator basic: %s\n",
              // NOLINTNEXTLINE(bls-legacy-scheme)
              m_operator_pk.ToString(BLSScheme::Legacy), m_operator_pk.ToString(BLSScheme::Basic));
}

CActiveMasternodeManager::~CActiveMasternodeManager() = default;

std::string CActiveMasternodeManager::GetStateString() const
{
    switch (WITH_READ_LOCK(cs, return m_state)) {
    case MasternodeState::WAITING_FOR_PROTX:
        return "WAITING_FOR_PROTX";
    case MasternodeState::POSE_BANNED:
        return "POSE_BANNED";
    case MasternodeState::REMOVED:
        return "REMOVED";
    case MasternodeState::OPERATOR_KEY_CHANGED:
        return "OPERATOR_KEY_CHANGED";
    case MasternodeState::PROTX_IP_CHANGED:
        return "PROTX_IP_CHANGED";
    case MasternodeState::READY:
        return "READY";
    case MasternodeState::SOME_ERROR:
        return "ERROR";
    default:
        return "UNKNOWN";
    }
}

std::string CActiveMasternodeManager::GetStatus() const
{
    READ_LOCK(cs);
    switch (m_state) {
    case MasternodeState::WAITING_FOR_PROTX:
        return "Waiting for ProTx to appear on-chain";
    case MasternodeState::POSE_BANNED:
        return "Masternode was PoSe banned";
    case MasternodeState::REMOVED:
        return "Masternode removed from list";
    case MasternodeState::OPERATOR_KEY_CHANGED:
        return "Operator key changed or revoked";
    case MasternodeState::PROTX_IP_CHANGED:
        return "IP address specified in ProTx changed";
    case MasternodeState::READY:
        return "Ready";
    case MasternodeState::SOME_ERROR:
        return "Error. " + m_error;
    default:
        return "Unknown";
    }
}

void CActiveMasternodeManager::InitInternal(const CBlockIndex* pindex)
{
    AssertLockHeld(cs);

    if (!DeploymentDIP0003Enforced(pindex->nHeight, Params().GetConsensus())) return;

    // Check that our local network configuration is correct
    if (!fListen && Params().RequireRoutableExternalIP()) {
        // listen option is probably overwritten by something else, no good
        m_state = MasternodeState::SOME_ERROR;
        m_error = "Masternode must accept connections from outside. Make sure listen configuration option is not overwritten by some another parameter.";
        LogPrintf("CActiveMasternodeManager::Init -- ERROR: %s\n", m_error);
        return;
    }

    if (!GetLocalAddress(m_service)) {
        m_state = MasternodeState::SOME_ERROR;
        return;
    }

    CDeterministicMNList mnList = m_dmnman.GetListForBlock(pindex);

    auto dmn = mnList.GetMNByOperatorKey(m_operator_pk);
    if (!dmn) {
        // MN not appeared on the chain yet
        return;
    }

    if (!mnList.IsMNValid(dmn->proTxHash)) {
        if (mnList.IsMNPoSeBanned(dmn->proTxHash)) {
            m_state = MasternodeState::POSE_BANNED;
        } else {
            m_state = MasternodeState::REMOVED;
        }
        return;
    }

    LogPrintf("CActiveMasternodeManager::Init -- proTxHash=%s, proTx=%s\n", dmn->proTxHash.ToString(), dmn->ToString());

    if (m_service != dmn->pdmnState->netInfo->GetPrimary()) {
        m_state = MasternodeState::SOME_ERROR;
        m_error = "Local address does not match the address from ProTx";
        LogPrintf("CActiveMasternodeManager::Init -- ERROR: %s\n", m_error);
        return;
    }

    // Check socket connectivity
    LogPrintf("CActiveMasternodeManager::Init -- Checking inbound connection to '%s'\n", m_service.ToStringAddrPort());
    std::unique_ptr<Sock> sock{ConnectDirectly(m_service, /*manual_connection=*/true)};
    bool fConnected{sock && sock->IsSelectable()};
    sock = std::make_unique<Sock>(INVALID_SOCKET);
    if (!fConnected && Params().RequireRoutableExternalIP()) {
        m_state = MasternodeState::SOME_ERROR;
        m_error = "Could not connect to " + m_service.ToStringAddrPort();
        LogPrintf("CActiveMasternodeManager::Init -- ERROR: %s\n", m_error);
        return;
    }

    m_protx_hash = dmn->proTxHash;
    m_outpoint = dmn->collateralOutpoint;
    m_state = MasternodeState::READY;
}

void CActiveMasternodeManager::UpdatedBlockTip(const CBlockIndex* pindexNew, const CBlockIndex* pindexFork, bool fInitialDownload)
{
    if (!DeploymentDIP0003Enforced(pindexNew->nHeight, Params().GetConsensus())) return;

    if (const PqKeyStatus pq_status{GetPqKeyStatus()}; !fInitialDownload && pq_status.Missing()) {
        LogPrintf("WARNING: operator lattice key %s\n", pq_status.ToString());
    }

    const auto [cur_state, cur_protx_hash] = WITH_READ_LOCK(cs, return std::make_pair(m_state, m_protx_hash));
    if (cur_state == MasternodeState::READY) {
        CDeterministicMNList oldMNList;
        CDeterministicMNList newMNList;
        try {
            oldMNList = m_dmnman.GetListForBlock(pindexNew->pprev);
            newMNList = m_dmnman.GetListForBlock(pindexNew);
        } catch (const BlockDataUnavailableError& e) {
            // This callback runs on the scheduler thread, where an uncaught
            // exception terminates the node. Unavailable history is expected
            // while a snapshot's background chainstate is still catching up, so
            // skip this tip update and let the next one retry. Any other
            // exception means local EvoDB/list corruption and must not be
            // hidden, so it deliberately stays unhandled.
            LogPrintf("CActiveMasternodeManager::%s -- masternode list unavailable: %s\n", __func__, e.what());
            return;
        }
        auto reset = [this, pindexNew](MasternodeState state) -> void {
            LOCK(cs);
            m_state = state;
            m_protx_hash = uint256();
            m_outpoint.SetNull();
            // MN might have reappeared in same block with a new ProTx
            InitInternal(pindexNew);
        };

        if (!newMNList.IsMNValid(cur_protx_hash)) {
            // MN disappeared from MN list
            return reset(MasternodeState::REMOVED);
        }

        auto oldDmn = oldMNList.GetMN(cur_protx_hash);
        auto newDmn = newMNList.GetMN(cur_protx_hash);
        if (!oldDmn || !newDmn) {
            return reset(MasternodeState::SOME_ERROR);
        }
        if (newDmn->pdmnState->pubKeyOperator != oldDmn->pdmnState->pubKeyOperator) {
            // MN operator key changed or revoked
            return reset(MasternodeState::OPERATOR_KEY_CHANGED);
        }
        if (newDmn->pdmnState->netInfo->GetPrimary() != oldDmn->pdmnState->netInfo->GetPrimary()) {
            // MN IP changed
            return reset(MasternodeState::PROTX_IP_CHANGED);
        }
    } else {
        // MN might have (re)appeared with a new ProTx or we've found some peers
        // and figured out our local address
        Init(pindexNew);
    }
}

bool CActiveMasternodeManager::GetLocalAddress(CService& addrRet)
{
    AssertLockHeld(cs);
    // First try to find whatever our own local address is known internally.
    // Addresses could be specified via externalip or bind option, discovered via PCP or NAT-PMP
    // or added by TorController. Use some random dummy IPv4 peer to prefer the one
    // reachable via IPv4.
    bool fFoundLocal{false};
    if (auto peerAddr = LookupHost("8.8.8.8", false); peerAddr.has_value()) {
        fFoundLocal = GetLocal(addrRet, &peerAddr.value()) && IsValidNetAddr(addrRet);
    }
    if (!fFoundLocal && !Params().RequireRoutableExternalIP()) {
        if (auto addr = Lookup("127.0.0.1", GetListenPort(), false); addr.has_value()) {
            addrRet = addr.value();
            fFoundLocal = true;
        }
    }
    if (!fFoundLocal) {
        bool empty = true;
        // If we have some peers, let's try to find our local address from one of them
        m_connman.ForEachNodeContinueIf(CConnman::AllNodes, [&](CNode* pnode) {
            empty = false;
            if (pnode->addr.IsIPv4()) {
                if (auto addr = ::GetLocalAddress(*pnode); IsValidNetAddr(addr)) {
                    addrRet = addr;
                    fFoundLocal = true;
                }
            }
            return !fFoundLocal;
        });
        // nothing and no live connections, can't do anything for now
        if (empty) {
            m_error = "Can't detect valid external address. Please consider using the externalip configuration option if problem persists. Make sure to use IPv4 address only.";
            LogPrintf("CActiveMasternodeManager::GetLocalAddress -- ERROR: %s\n", m_error);
            return false;
        }
    }
    return true;
}

bool CActiveMasternodeManager::IsValidNetAddr(const CService& addrIn)
{
    if (!addrIn.IsValid() || !addrIn.IsIPv4()) return false;
    // TODO: regtest is fine with any addresses for now,
    // should probably be a bit smarter if one day we start to implement tests for this
    return !Params().RequireRoutableExternalIP() || (g_reachable_nets.Contains(addrIn) && addrIn.IsRoutable());
}

template <template <typename> class EncryptedObj, typename Obj>
[[nodiscard]] bool CActiveMasternodeManager::Decrypt(const EncryptedObj<Obj>& obj, size_t idx, Obj& ret_obj) const
{
    AssertLockNotHeld(cs);
    // With the key of the curve the object was encrypted on
    READ_LOCK(cs);
    return obj.Decrypt(idx, obj.curve == BLSCurve::Bls24_509 ? m_operator_sk_bls24 : m_operator_sk, ret_obj);
}
template bool CActiveMasternodeManager::Decrypt(const CBLSIESEncryptedObject<CBLSSecretKey>& obj, size_t idx,
                                                CBLSSecretKey& ret_obj) const;
template bool CActiveMasternodeManager::Decrypt(const CBLSIESMultiRecipientObjects<CBLSSecretKey>& obj, size_t idx,
                                                CBLSSecretKey& ret_obj) const;

[[nodiscard]] CBLSSignature CActiveMasternodeManager::Sign(const uint256& hash) const
{
    AssertLockNotHeld(cs);
    return WITH_READ_LOCK(cs, return m_operator_sk.Sign(hash));
}

[[nodiscard]] CBLSSignature CActiveMasternodeManager::Sign(const uint256& hash, bool bls24) const
{
    AssertLockNotHeld(cs);
    READ_LOCK(cs);
    return bls24 ? m_operator_sk_bls24.Sign(hash) : m_operator_sk.Sign(hash);
}

void CActiveMasternodeManager::SetBls24OperatorKey(const CBLSSecretKey& sk)
{
    AssertLockNotHeld(cs);
    if (!Assume(sk.IsValid() && sk.IsBls24())) return;
    LOCK(cs);
    m_operator_sk_bls24 = sk;
    m_operator_pk_bls24 = sk.GetPublicKey();
    LogPrintf("MASTERNODE:\n  blsPubKeyOperator bls24: %s\n", m_operator_pk_bls24.ToString());
}

bool CActiveMasternodeManager::HasBls24OperatorKey() const
{
    AssertLockNotHeld(cs);
    READ_LOCK(cs);
    return m_operator_sk_bls24.IsValid();
}

CBLSPublicKey CActiveMasternodeManager::GetPubKey(bool bls24) const
{
    AssertLockNotHeld(cs);
    READ_LOCK(cs);
    return bls24 ? m_operator_pk_bls24 : m_operator_pk;
}

bool CActiveMasternodeManager::SignsForOperator(OperatorKeyRules key_rules) const
{
    AssertLockNotHeld(cs);
    const auto me{m_dmnman.GetListAtChainTip().GetMN(GetProTxHash())};
    if (!me) return !key_rules.bls24_signing;
    const CBLSPublicKey* const key{me->pdmnState->OperatorSigningKey(key_rules)};
    if (key == nullptr) return false;
    return !key->IsBls24() || (HasBls24OperatorKey() && *key == GetPubKey(/*bls24=*/true));
}

void CActiveMasternodeManager::SetPqOperatorKey(pqmn::CSecretKey key)
{
    LogPrintf("MASTERNODE:\n  lattice operator key id: %s\n", key.GetKeyId().ToString());
    m_pq_operator_key = std::make_shared<const pqmn::CSecretKey>(std::move(key));
}

CActiveMasternodeManager::PqKeyStatus CActiveMasternodeManager::GetPqKeyStatus() const
{
    AssertLockNotHeld(cs);
    PqKeyStatus status;
    if (m_pq_operator_key) status.configured = m_pq_operator_key->GetKeyId();
    const uint256 pro_tx_hash{GetProTxHash()};
    if (pro_tx_hash.IsNull()) return status;
    if (const auto dmn{m_dmnman.GetListAtChainTip().GetMN(pro_tx_hash)}; dmn && dmn->pdmnState->pq.HasOperatorKey()) {
        status.registered = dmn->pdmnState->pq.operatorKeyId;
        status.required_height = pqmn::MnAuthRequiredHeight(dmn->pdmnState->pq.operatorKeyHeight,
                                                            Params().GetConsensus().pqmn.mnauthGraceBlocks);
    }
    return status;
}

std::string CActiveMasternodeManager::PqKeyStatus::ToString() const
{
    if (registered.IsNull()) return configured.IsNull() ? "none" : "configured, not registered";
    if (registered == configured) return "ok";
    return strprintf("%s: this masternode is registered with the operator lattice key %s; start the node with that "
                     "key's seed (-masternodepqkey) before block %d, from which its peers do not authenticate it "
                     "without, and it takes part in no quorum",
                     configured.IsNull() ? "MISSING" : "MISMATCH", registered.ToString(), required_height);
}

std::vector<uint8_t> CActiveMasternodeManager::SignPq(const uint256& message) const
{
    AssertLockNotHeld(cs);
    if (!m_pq_operator_key) return {};
    const uint256 pro_tx_hash{GetProTxHash()};
    if (pro_tx_hash.IsNull()) return {};
    const auto dmn{m_dmnman.GetListAtChainTip().GetMN(pro_tx_hash)};
    if (!dmn || dmn->pdmnState->pq.operatorKeyId != m_pq_operator_key->GetKeyId()) return {};
    std::vector<uint8_t> sig;
    if (!m_pq_operator_key->Sign(message, sig)) return {};
    return sig;
}

[[nodiscard]] std::vector<uint8_t> CActiveMasternodeManager::SignBasic(const uint256& hash, OperatorKeyRules key_rules) const
{
    AssertLockNotHeld(cs);
    // A masternode that has registered an operator key on BLS24-509 is known by that key once pqai2 is active
    if (key_rules.bls24_active && HasBls24OperatorKey()) {
        const auto me{m_dmnman.GetListAtChainTip().GetMN(GetProTxHash())};
        const CBLSPublicKey pubkey{GetPubKey(/*bls24=*/true)};
        if (me && me->pdmnState->HasBls24OperatorKey() && me->pdmnState->Bls24OperatorKey() == pubkey) {
            return Sign(hash, /*bls24=*/true).ToByteVector(BLSScheme::Bls24);
        }
    }
    auto sig = Sign(hash);
    assert(sig.IsValid());
    return sig.ToByteVector();
}

// We need to pass a copy as opposed to a const ref because BLSEncoded
// does not accept a const ref in its construction args
[[nodiscard]] CBLSPublicKey CActiveMasternodeManager::GetPubKey() const
{
    READ_LOCK(cs);
    return m_operator_pk;
}
