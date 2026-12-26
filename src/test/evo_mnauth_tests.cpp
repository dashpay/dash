// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <bls/bls.h>
#include <chainparams.h>
#include <evo/deterministicmns.h>
#include <evo/dmn_types.h>
#include <evo/dmnstate.h>
#include <evo/evochainstate.h>
#include <evo/mnauth.h>
#include <evo/netinfo.h>
#include <key.h>
#include <masternode/meta.h>
#include <masternode/sync.h>
#include <msg_result.h>
#include <net.h>
#include <node/connection_types.h>
#include <node/eviction.h>
#include <pqmn/keys.h>
#include <primitives/transaction.h>
#include <protocol.h>
#include <pubkey.h>
#include <streams.h>
#include <test/util/net.h>
#include <test/util/setup_common.h>
#include <uint256.h>
#include <validation.h>

#include <boost/test/unit_test.hpp>

#include <memory>
#include <optional>
#include <stddef.h>
#include <string>

static_assert(MAX_VERIFIED_INBOUND_PER_PROTX >= 2,
              "cap must tolerate a reconnect racing a not-yet-reaped socket");

BOOST_FIXTURE_TEST_SUITE(evo_mnauth_tests, BasicTestingSetup)

namespace {

//! Ownership passes to ConnmanTestMsg, which deletes the nodes in ClearTestNodes().
CNode& AddNode(ConnmanTestMsg& connman, NodeId id, ConnectionType conn_type)
{
    auto* node = new CNode{id,
                           /*sock=*/nullptr,
                           CAddress{},
                           /*nKeyedNetGroupIn=*/0,
                           /*nLocalHostNonceIn=*/0,
                           CAddress{},
                           /*addrNameIn=*/"",
                           conn_type,
                           /*inbound_onion=*/false};
    connman.AddTestNode(*node);
    return *node;
}

} // namespace

/**
 * CConnman::TryMarkVerified is the sole gate to verified-masternode status, which exempts an
 * inbound peer from the inbound connection limit and protects it from eviction. It must refuse the
 * grant once MAX_VERIFIED_INBOUND_PER_PROTX verified inbound connections already carry the same
 * proRegTxHash, else one operator key could stack limit-exempt, eviction-immune slots without end.
 */
BOOST_AUTO_TEST_CASE(verified_inbound_capped_per_protx)
{
    auto connman = std::make_unique<ConnmanTestMsg>(0x1337, 0x1337, *m_node.addrman, *m_node.netgroupman, Params());

    const uint256 attacker{1};
    const uint256 other{2};
    const uint256 pubkey_hash{3};
    NodeId id{0};

    // An unknown peer id cannot be granted anything.
    BOOST_CHECK(!connman->TryMarkVerified(/*id=*/1337, attacker, pubkey_hash));

    // Inbound legs sharing one identity accumulate against that identity's budget; grants below
    // the cap succeed, the first grant beyond it is refused and leaves the peer unmarked.
    CNode* first_leg{nullptr};
    for (size_t i = 0; i < MAX_VERIFIED_INBOUND_PER_PROTX; ++i) {
        CNode& node = AddNode(*connman, id++, ConnectionType::INBOUND);
        if (i == 0) first_leg = &node;
        BOOST_CHECK(connman->TryMarkVerified(node.GetId(), attacker, pubkey_hash));
        BOOST_CHECK_EQUAL(node.GetVerifiedProRegTxHash(), attacker);
        BOOST_CHECK_EQUAL(node.GetVerifiedPubKeyHash(), pubkey_hash);
    }
    CNode& refused = AddNode(*connman, id++, ConnectionType::INBOUND);
    BOOST_CHECK(!connman->TryMarkVerified(refused.GetId(), attacker, pubkey_hash));
    BOOST_CHECK(refused.GetVerifiedProRegTxHash().IsNull());
    BOOST_CHECK(refused.GetVerifiedPubKeyHash().IsNull());

    // The budget is per identity, and unverified inbound legs such as `refused` do not consume it:
    // they already count against nInbound and remain ordinary eviction candidates.
    CNode& other_node = AddNode(*connman, id++, ConnectionType::INBOUND);
    BOOST_CHECK(connman->TryMarkVerified(other_node.GetId(), other, pubkey_hash));

    // Outbound legs are not part of the resource being bounded: neither the limit exemption nor
    // eviction protection applies to them, so they are granted beyond the cap.
    CNode& outbound = AddNode(*connman, id++, ConnectionType::OUTBOUND_FULL_RELAY);
    BOOST_CHECK(connman->TryMarkVerified(outbound.GetId(), attacker, pubkey_hash));

    // A verified leg already flagged for disconnect no longer holds its slot, so a reconnect
    // racing a stale socket is accepted as soon as the stale leg is being torn down.
    first_leg->fDisconnect = true;
    BOOST_CHECK(connman->TryMarkVerified(refused.GetId(), attacker, pubkey_hash));
    BOOST_CHECK_EQUAL(refused.GetVerifiedProRegTxHash(), attacker);

    connman->ClearTestNodes();
}

/**
 * A further MNAUTH of a peer that was authenticated with the operator's lattice key, once the list
 * no longer names that key, the BLS key or the masternode (the list changed while the message was
 * on its way, or before the connection was closed for the change): the list change decides about
 * the peer, and the message is not scored. Where the list names them, one without the lattice
 * signature is scored as before.
 */
BOOST_FIXTURE_TEST_CASE(repeat_after_the_list_changed_is_not_scored, TestingSetup)
{
    BOOST_REQUIRE(m_node.mn_metaman->LoadCache(/*load_cache=*/false));
    m_node.mn_sync->SwitchToNextAsset();
    BOOST_REQUIRE(m_node.mn_sync->IsBlockchainSynced());
    auto connman = std::make_unique<ConnmanTestMsg>(0x1337, 0x1337, *m_node.addrman, *m_node.netgroupman, Params());

    CKey owner_key;
    owner_key.MakeNewKey(/*fCompressed=*/true);
    CBLSSecretKey operator_key, other_operator_key;
    operator_key.MakeNewKey();
    other_operator_key.MakeNewKey();
    const uint256 pro_tx_hash{uint256::ONE};
    const uint256 verified_key{uint256::TWO};
    const uint256 other_key{uint256{3}};

    auto list_naming = [&](const CBLSSecretKey& bls_key, const uint256& lattice_key) {
        auto state = std::make_shared<CDeterministicMNState>();
        state->netInfo = NetInfoInterface::MakeNetInfo(state->nVersion);
        state->keyIDOwner = owner_key.GetPubKey().GetID();
        state->keyIDVoting = state->keyIDOwner;
        state->pubKeyOperator.Set(bls_key.GetPublicKey());
        state->pq.operatorKeyId = lattice_key;
        state->pq.operatorKeyHeight = 1;
        auto dmn = std::make_shared<CDeterministicMN>(/*_internalId=*/0, MnType::Regular);
        dmn->proTxHash = pro_tx_hash;
        dmn->collateralOutpoint = COutPoint{Txid::FromUint256(uint256::ONE), 0};
        dmn->pdmnState = state;
        CDeterministicMNList list{uint256::ONE, /*_height=*/2, /*_totalRegisteredCount=*/1};
        list.AddMN(dmn);
        return list;
    };
    const CDeterministicMNList verified_list{list_naming(operator_key, verified_key)};

    CNode& peer = AddNode(*connman, /*id=*/0, ConnectionType::INBOUND);
    BOOST_REQUIRE(connman->TryMarkVerified(peer.GetId(), pro_tx_hash,
                                           verified_list.GetMN(pro_tx_hash)->pdmnState->OperatorKey().GetHash()));
    peer.SetVerifiedPqKeyId(verified_key);

    auto further_mnauth = [&](const CDeterministicMNList& list) {
        CMNAuth mnauth;
        mnauth.proRegTxHash = pro_tx_hash;
        mnauth.sig = operator_key.Sign(uint256::ONE);
        DataStream stream{};
        stream << mnauth;
        return CMNAuth::ProcessMessage(peer, ServiceFlags(NODE_NETWORK | NODE_BLOOM), *connman, *m_node.mn_metaman,
                                       /*mn_activeman=*/nullptr, *m_node.mn_sync, list, NetMsgType::MNAUTH, stream,
                                       m_node.chainman->GetConsensus(), m_node.chainman->ActiveEvo().dmnman.get());
    };

    BOOST_CHECK(!further_mnauth(list_naming(operator_key, other_key)).m_error);
    BOOST_CHECK(!further_mnauth(list_naming(other_operator_key, verified_key)).m_error);
    BOOST_CHECK(!further_mnauth(CDeterministicMNList{uint256::ONE, /*_height=*/2, /*_totalRegisteredCount=*/1}).m_error);

    const auto result{further_mnauth(verified_list)};
    BOOST_REQUIRE(result.m_error);
    BOOST_CHECK_EQUAL(result.m_error->score, 100);

    connman->ClearTestNodes();
}

BOOST_AUTO_TEST_SUITE_END()
