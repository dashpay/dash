// Copyright (c) 2025 The Dash Core developers
// Distributed under the MIT/X11 software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <active/masternode.h>
#include <addresstype.h>
#include <bls/bls.h>
#include <coinjoin/coinjoin.h>
#include <coinjoin/common.h>
#include <coinjoin/options.h>
#include <coinjoin/server.h>
#include <coins.h>
#include <compat/compat.h>
#include <consensus/amount.h>
#include <evo/evochainstate.h>
#include <key.h>
#include <masternode/sync.h>
#include <net.h>
#include <net_processing.h>
#include <netaddress.h>
#include <node/connection_types.h>
#include <node/eviction.h>
#include <node/protocol_version.h>
#include <policy/policy.h>
#include <primitives/block.h>
#include <primitives/transaction.h>
#include <protocol.h>
#include <protocol_ser_params.h>
#include <random.h>
#include <script/interpreter.h>
#include <script/script.h>
#include <script/sign.h>
#include <script/signingprovider.h>
#include <script/solver.h>
#include <serialize.h>
#include <span.h>
#include <streams.h>
#include <sync.h>
#include <test/util/net.h>
#include <test/util/random.h>
#include <test/util/setup_common.h>
#include <tinyformat.h>
#include <txmempool.h>
#include <uint256.h>
#include <util/check.h>
#include <validation.h>

#include <boost/test/unit_test.hpp>

#include <algorithm>
#include <array>
#include <atomic>
#include <cstdint>
#include <deque>
#include <initializer_list>
#include <ios>
#include <iterator>
#include <map>
#include <memory>
#include <ranges>
#include <stddef.h>
#include <string>
#include <utility>
#include <vector>

class CDeterministicMNManager;
class CMasternodeMetaMan;
namespace llmq {
class CInstantSendManager;
} // namespace llmq

BOOST_FIXTURE_TEST_SUITE(coinjoin_inouts_tests, TestingSetup)

static CBLSSecretKey MakeSecretKey()
{
    CBLSSecretKey sk;
    sk.MakeNewKey();
    return sk;
}

static CScript P2PKHScript(uint8_t tag = 0x01)
{
    // OP_DUP OP_HASH160 <20-byte-tag> OP_EQUALVERIFY OP_CHECKSIG
    std::vector<unsigned char> hash(20, tag);
    return CScript{} << OP_DUP << OP_HASH160 << hash << OP_EQUALVERIFY << OP_CHECKSIG;
}

BOOST_AUTO_TEST_CASE(broadcasttx_isvalidstructure_good_and_bad)
{
    // Good: equal vin/vout sizes, vin count >= min participants, <= max*entry_size, P2PKH outputs with standard denominations
    CCoinJoinBroadcastTx good;
    {
        CMutableTransaction mtx;
        // Use min pool participants (e.g. 3). Build 3 inputs and 3 denominated outputs
        const int participants = std::max(3, CoinJoin::GetMinPoolParticipants());
        for (int i = 0; i < participants; ++i) {
            CTxIn in;
            in.prevout = COutPoint(Txid::FromUint256(uint256::ONE), static_cast<uint32_t>(i));
            mtx.vin.push_back(in);
            // Pick the smallest denomination
            CTxOut out{CoinJoin::GetSmallestDenomination(), P2PKHScript(static_cast<uint8_t>(i))};
            mtx.vout.push_back(out);
        }
        good.tx = MakeTransactionRef(mtx);
        good.m_protxHash = uint256::ONE; // at least one of (outpoint, protxhash) must be set
    }
    BOOST_CHECK(good.IsValidStructure());

    // Bad: both identifiers null
    CCoinJoinBroadcastTx bad_ids = good;
    bad_ids.m_protxHash = uint256{};
    bad_ids.masternodeOutpoint.SetNull();
    BOOST_CHECK(!bad_ids.IsValidStructure());

    // Bad: vin/vout size mismatch that no mix of entries produces
    CCoinJoinBroadcastTx bad_sizes = good;
    {
        CMutableTransaction mtx(*good.tx);
        mtx.vout.pop_back();
        bad_sizes.tx = MakeTransactionRef(mtx);
    }
    BOOST_CHECK(!bad_sizes.IsValidStructure());

    // Bad: non-P2PKH output
    CCoinJoinBroadcastTx bad_script = good;
    {
        CMutableTransaction mtx(*good.tx);
        mtx.vout[0].scriptPubKey = CScript() << OP_RETURN << std::vector<unsigned char>{'x'};
        bad_script.tx = MakeTransactionRef(mtx);
    }
    BOOST_CHECK(!bad_script.IsValidStructure());

    // Bad: non-denominated amount
    CCoinJoinBroadcastTx bad_amount = good;
    {
        CMutableTransaction mtx(*good.tx);
        mtx.vout[0].nValue = 42; // not a valid denom
        bad_amount.tx = MakeTransactionRef(mtx);
    }
    BOOST_CHECK(!bad_amount.IsValidStructure());
}

BOOST_AUTO_TEST_CASE(entry_addscriptsig_matches_and_rejects)
{
    // Build an entry with two distinct inputs so we can check both the match
    // and the isolation (only the matching input mutates).
    const COutPoint op0(Txid::FromUint256(uint256::ONE), 0);
    const COutPoint op1(Txid::FromUint256(uint256::ONE), 1);
    const uint32_t seq0 = 0xfffffffeU;
    const uint32_t seq1 = 0xfffffffdU;

    auto make_dsin = [](const COutPoint& op, uint32_t seq) {
        CTxIn in(op);
        in.nSequence = seq;
        return CTxDSIn(in, P2PKHScript(0x10), /*nRounds=*/0);
    };

    std::vector<CTxDSIn> dsins{make_dsin(op0, seq0), make_dsin(op1, seq1)};
    CCoinJoinEntry entry(dsins, /*vecTxOut=*/{}, CTransaction{CMutableTransaction{}});

    // The scriptSig we expect to be copied across on a successful match.
    const CScript scriptSig0 = CScript() << std::vector<unsigned char>{0xde, 0xad} << std::vector<unsigned char>{0xbe, 0xef};

    // Matching prevout + matching sequence -> copies scriptSig, sets fHasSig.
    {
        CTxIn signed_in(op0, scriptSig0, seq0);
        BOOST_CHECK(entry.AddScriptSig(signed_in));
        BOOST_CHECK(entry.vecTxDSIn[0].fHasSig);
        BOOST_CHECK(entry.vecTxDSIn[0].scriptSig == scriptSig0);
        // Other input is untouched.
        BOOST_CHECK(!entry.vecTxDSIn[1].fHasSig);
        BOOST_CHECK(entry.vecTxDSIn[1].scriptSig.empty());
    }

    // Duplicate signature for the already-signed input -> rejected, no overwrite.
    {
        const CScript scriptSig_other = CScript() << std::vector<unsigned char>{0x01};
        CTxIn dup_in(op0, scriptSig_other, seq0);
        BOOST_CHECK(!entry.AddScriptSig(dup_in));
        // Still holds the original signature.
        BOOST_CHECK(entry.vecTxDSIn[0].scriptSig == scriptSig0);
        BOOST_CHECK(entry.vecTxDSIn[0].fHasSig);
    }

    // Wrong prevout (sequence matches an existing input) -> rejected.
    {
        const COutPoint op_wrong(Txid::FromUint256(uint256S("ff")), 9);
        CTxIn wrong_in(op_wrong, scriptSig0, seq1);
        BOOST_CHECK(!entry.AddScriptSig(wrong_in));
        BOOST_CHECK(!entry.vecTxDSIn[1].fHasSig);
        BOOST_CHECK(entry.vecTxDSIn[1].scriptSig.empty());
    }

    // Right prevout but wrong sequence -> rejected (guards against malleated nSequence).
    {
        CTxIn badseq_in(op1, scriptSig0, /*nSequenceIn=*/seq1 ^ 0xffU);
        BOOST_CHECK(!entry.AddScriptSig(badseq_in));
        BOOST_CHECK(!entry.vecTxDSIn[1].fHasSig);
        BOOST_CHECK(entry.vecTxDSIn[1].scriptSig.empty());
    }

    // Correct prevout + correct sequence on the second input -> succeeds, doesn't disturb the first.
    {
        const CScript scriptSig1 = CScript() << std::vector<unsigned char>{0xca, 0xfe};
        CTxIn signed_in(op1, scriptSig1, seq1);
        BOOST_CHECK(entry.AddScriptSig(signed_in));
        BOOST_CHECK(entry.vecTxDSIn[1].fHasSig);
        BOOST_CHECK(entry.vecTxDSIn[1].scriptSig == scriptSig1);
        // First input unchanged.
        BOOST_CHECK(entry.vecTxDSIn[0].scriptSig == scriptSig0);
    }
}

// Test-only subclass exposing the minimal seams needed to put the server into a session state
// without standing up a full DKG-backed signing session.
class TestableCoinJoinServer : public CCoinJoinServer
{
public:
    using CCoinJoinServer::AddEntry;
    using CCoinJoinServer::CCoinJoinServer;
    using CCoinJoinServer::CreateFinalTransaction;

    // A live session always carries a non-zero id, and AddEntry rejects entries that don't
    // belong to one, so seed an id along with the state.
    void EnterSigningState() { nSessionID = 1; nState = POOL_STATE_SIGNING; }
    void EnterAcceptingEntriesState(int denom = 0) { nSessionID = 1; nSessionDenom = denom; nState = POOL_STATE_ACCEPTING_ENTRIES; }

    CMutableTransaction FinalTransaction() const EXCLUSIVE_LOCKS_REQUIRED(!cs_coinjoin)
    {
        LOCK(cs_coinjoin);
        return finalMutableTransaction;
    }

    void SeedParticipant(const CService& addr) EXCLUSIVE_LOCKS_REQUIRED(!cs_coinjoin)
    {
        CCoinJoinEntry entry;
        entry.addr = addr;
        LOCK(cs_coinjoin);
        vecEntries.push_back(std::move(entry));
    }

    void SeedSessionCollateral(const CMutableTransaction& txCollateral, CoinJoin::MixShape shape)
        EXCLUSIVE_LOCKS_REQUIRED(!cs_coinjoin)
    {
        LOCK(cs_coinjoin);
        m_mapDeclaredShapes.emplace(txCollateral.GetHash(), shape);
        m_session_collaterals.Add(txCollateral);
    }

    void SeedEntry(CCoinJoinEntry entry) EXCLUSIVE_LOCKS_REQUIRED(!cs_coinjoin)
    {
        LOCK(cs_coinjoin);
        vecEntries.push_back(std::move(entry));
    }
};

static std::unique_ptr<CNode> MakePeer(NodeId id, uint32_t ipv4)
{
    in_addr peer_in_addr{};
    peer_in_addr.s_addr = htonl(ipv4);
    auto peer = std::make_unique<CNode>(id,
                                        /*sock=*/nullptr,
                                        /*addrIn=*/CAddress{CService{peer_in_addr, 8333}, NODE_NETWORK},
                                        /*nKeyedNetGroupIn=*/0,
                                        /*nLocalHostNonceIn=*/0,
                                        /*addrBindIn=*/CAddress{},
                                        /*addrNameIn=*/std::string{},
                                        /*conn_type_in=*/ConnectionType::INBOUND,
                                        /*inbound_onion=*/false);
    peer->nVersion = PROTOCOL_VERSION;
    peer->SetCommonVersion(PROTOCOL_VERSION);
    return peer;
}

BOOST_AUTO_TEST_CASE(server_signing_timeout_charges_each_offender_once)
{
    struct DeterministicRandom {
        const bool previous{g_mock_deterministic_tests};
        DeterministicRandom() { g_mock_deterministic_tests = true; }
        ~DeterministicRandom() { g_mock_deterministic_tests = previous; }
    } deterministic_random;
    BOOST_REQUIRE_LE(GetRand<int>(100), 33);

    auto& connman{static_cast<ConnmanTestMsg&>(*Assert(m_node.connman))};
    CActiveMasternodeManager mn_activeman(connman, *m_node.chainman->ActiveEvo().dmnman, MakeSecretKey());
    CKey key;
    key.MakeNewKey(true);
    FillableSigningProvider provider;
    BOOST_REQUIRE(provider.AddKey(key));
    const CScript previous_script{GetScriptForDestination(PKHash(key.GetPubKey()))};

    // One missing signature, several missing signatures from the same participant,
    // no offenders, and every participant offending.
    uint32_t collateral_index{0};
    const std::array<std::pair<int, int>, 4> scenarios{{{1, 1}, {3, 1}, {0, 0}, {3, 3}}};
    for (const auto& [unsigned_inputs, offenders] : scenarios) {
        TestableCoinJoinServer server(m_node.peerman.get(), *Assert(m_node.chainman), connman,
                                      *m_node.chainman->ActiveEvo().dmnman, *Assert(m_node.dstxman), *Assert(m_node.mn_metaman),
                                      *Assert(m_node.mempool), mn_activeman, *Assert(m_node.mn_sync), *Assert(m_node.isman));
        std::vector<uint256> collaterals;
        for (int participant{0}; participant < 3; ++participant) {
            const uint32_t index{collateral_index++};
            const COutPoint collateral_input{Txid::FromUint256(uint256::TWO), index};
            {
                LOCK(cs_main);
                m_node.chainman->ActiveChainstate().CoinsTip().AddCoin(
                    collateral_input, Coin{CTxOut{COIN / 10, previous_script}, 0, false}, false);
            }
            CMutableTransaction collateral;
            collateral.vin.emplace_back(collateral_input);
            collateral.vout.emplace_back(COIN / 10 - CoinJoin::GetCollateralAmount(), P2PKHScript());
            SignatureData empty;
            BOOST_REQUIRE(SignSignature(provider, previous_script, collateral, 0, COIN / 10, SIGHASH_ALL, empty));
            collaterals.push_back(collateral.GetHash());
            server.SeedSessionCollateral(collateral, CoinJoin::MixShape::STANDARD);

            CCoinJoinEntry entry;
            entry.txCollateral = MakeTransactionRef(collateral);
            for (int input{0}; input < 3; ++input) {
                CTxDSIn txin{CTxIn{COutPoint{Txid::FromUint256(uint256::ONE), index * 3 + static_cast<uint32_t>(input)}}, previous_script, 0};
                txin.fHasSig = participant >= offenders || input >= unsigned_inputs;
                entry.vecTxDSIn.push_back(txin);
                entry.vecTxOut.emplace_back(CoinJoin::GetSmallestDenomination(), P2PKHScript(static_cast<uint8_t>(input + 1)));
            }
            server.SeedEntry(std::move(entry));
        }
        server.EnterSigningState();
        BOOST_REQUIRE(server.HasTimedOut());
        server.CheckTimeout();
        for (size_t participant{0}; participant < collaterals.size(); ++participant) {
            BOOST_CHECK_EQUAL(m_node.mempool->exists(collaterals[participant]), offenders == 1 && participant == 0);
        }
        BOOST_CHECK_EQUAL(server.GetState(), int{offenders == 0 ? POOL_STATE_SIGNING : POOL_STATE_IDLE});
    }
}

BOOST_AUTO_TEST_CASE(server_signfinaltx_completes_with_legacy_and_full_signatures)
{
    m_node.mn_sync->SwitchToNextAsset();
    BOOST_REQUIRE(m_node.mn_sync->IsBlockchainSynced());
    auto& connman{static_cast<ConnmanTestMsg&>(*Assert(m_node.connman))};
    CActiveMasternodeManager mn_activeman(connman, *m_node.chainman->ActiveEvo().dmnman, MakeSecretKey());
    TestableCoinJoinServer server(m_node.peerman.get(), *Assert(m_node.chainman), connman,
                                  *m_node.chainman->ActiveEvo().dmnman, *Assert(m_node.dstxman), *Assert(m_node.mn_metaman),
                                  *Assert(m_node.mempool), mn_activeman, *Assert(m_node.mn_sync), *Assert(m_node.isman));
    struct PeerCleanup {
        ConnmanTestMsg& connman;
        ~PeerCleanup() { connman.ClearTestNodes(); }
    } cleanup{connman};
    FillableSigningProvider provider;
    const CAmount amount{CoinJoin::GetSmallestDenomination()};
    const int participants{std::max(3, CoinJoin::GetMinPoolParticipants())};
    std::vector<CNode*> peers;
    std::vector<CScript> previous_scripts;
    std::vector<CCoinJoinEntry> entries;

    for (int i{0}; i < participants; ++i) {
        auto peer = MakePeer(i + 100, 0x0a000010 + i);
        peer->fSuccessfullyConnected = true;
        peers.push_back(peer.get());
        connman.AddTestNode(*peer.release());
        CKey key;
        key.MakeNewKey(true);
        BOOST_REQUIRE(provider.AddKey(key));
        const CScript previous_script{GetScriptForDestination(PKHash(key.GetPubKey()))};
        previous_scripts.push_back(previous_script);
        const COutPoint input{Txid::FromUint256(uint256::ONE), static_cast<uint32_t>(100 + participants - i)};
        const COutPoint collateral_input{Txid::FromUint256(uint256::TWO), static_cast<uint32_t>(100 + i)};
        {
            LOCK(cs_main);
            auto& coins{m_node.chainman->ActiveChainstate().CoinsTip()};
            coins.AddCoin(input, Coin{CTxOut{amount, previous_script}, 0, false}, false);
            coins.AddCoin(collateral_input, Coin{CTxOut{COIN / 10, previous_script}, 0, false}, false);
        }
        CMutableTransaction collateral;
        collateral.vin.emplace_back(collateral_input);
        collateral.vout.emplace_back(COIN / 10 - CoinJoin::GetCollateralAmount(), P2PKHScript(100 + i));
        SignatureData empty;
        BOOST_REQUIRE(SignSignature(provider, previous_script, collateral, 0, COIN / 10, SIGHASH_ALL, empty));
        server.SeedSessionCollateral(collateral, CoinJoin::MixShape::STANDARD);
        // Descending output order requires verification against the canonical BIP69 transaction.
        CCoinJoinEntry original{{CTxDSIn{CTxIn{input}, previous_script, 0}},
                               {CTxOut{amount, P2PKHScript(participants - i)}}, CTransaction{collateral}};
        DataStream wire{};
        wire << original;
        CCoinJoinEntry entry;
        wire >> entry;
        BOOST_REQUIRE(entry.vecTxDSIn[0].prevPubKey.empty());
        entry.addr = peers[i == participants - 1 ? 0 : i]->addr;
        entries.push_back(std::move(entry));
    }
    server.EnterAcceptingEntriesState(CoinJoin::AmountToDenomination(amount));
    for (const auto& entry : entries) {
        PoolMessage message{MSG_NOERR};
        BOOST_REQUIRE(server.AddEntry(entry, message));
    }
    server.CreateFinalTransaction(/*session_id=*/1, /*charge_fees=*/false);
    BOOST_REQUIRE_EQUAL(server.GetState(), int{POOL_STATE_SIGNING});
    CMutableTransaction final{server.FinalTransaction()};
    BOOST_REQUIRE(final.vout.front().scriptPubKey == P2PKHScript(1));

    const auto input_index = [&final](const COutPoint& prevout) {
        return std::distance(final.vin.begin(), std::ranges::find(final.vin, prevout, &CTxIn::prevout));
    };
    std::vector<CTxIn> signed_inputs;
    for (int i{0}; i < participants; ++i) {
        const auto index{input_index(entries[i].vecTxDSIn[0].prevout)};
        SignatureData empty;
        BOOST_REQUIRE(SignSignature(provider, previous_scripts[i], final, index, amount,
                                    SIGHASH_ALL | (i == 0 ? SIGHASH_ANYONECANPAY : 0), empty));
        signed_inputs.push_back(final.vin[index]);
    }
    const auto rejected = [](CNode& peer) {
        LOCK(peer.cs_vSend);
        for (const auto& msg : peer.vSendMsg) {
            if (msg.m_type != NetMsgType::DSSTATUSUPDATE) continue;
            DataStream wire{msg.data};
            CCoinJoinStatusUpdate status;
            wire >> status;
            if (status.nStatusUpdate == STATUS_REJECTED) return true;
        }
        return false;
    };
    const auto submit = [&server, &peers, participants](int participant, const CTxIn& input) {
        for (auto* peer : peers) {
            LOCK(peer->cs_vSend);
            peer->vSendMsg.clear();
        }
        DataStream wire{};
        wire << std::vector<CTxIn>{input};
        server.ProcessMessage(*peers[participant == participants - 1 ? 0 : participant], NetMsgType::DSSIGNFINALTX, wire);
    };
    const auto check_rejected = [&](int participant, const CTxIn& input) {
        const auto before{server.FinalTransaction()};
        submit(participant, input);
        BOOST_CHECK(rejected(*peers[participant == participants - 1 ? 0 : participant]));
        BOOST_CHECK(server.FinalTransaction().GetHash() == before.GetHash());
        BOOST_CHECK_EQUAL(server.GetState(), int{POOL_STATE_SIGNING});
    };

    // An admitted connection cannot sign an input belonging to another connection.
    check_rejected(1, signed_inputs[0]);
    CMutableTransaction modified_proposal{final};
    modified_proposal.vout.front().scriptPubKey = P2PKHScript(0xff);
    const auto first_index{input_index(signed_inputs[0].prevout)};
    constexpr int legacy_mode{SIGHASH_ALL | SIGHASH_ANYONECANPAY};
    SignatureData empty;
    BOOST_REQUIRE(SignSignature(provider, previous_scripts[0], modified_proposal, first_index, amount, legacy_mode, empty));
    BOOST_REQUIRE(VerifyScript(modified_proposal.vin[first_index].scriptSig, previous_scripts[0],
                               STANDARD_SCRIPT_VERIFY_FLAGS,
                               MutableTransactionSignatureChecker(&modified_proposal, first_index, amount,
                                                                  MissingDataBehavior::ASSERT_FAIL)));
    check_rejected(0, modified_proposal.vin[first_index]);
    // A signature that only passes consensus rules would keep the final transaction out of the mempool.
    CTxIn padded{signed_inputs[0]};
    padded.scriptSig.insert(padded.scriptSig.begin(), OP_1);
    BOOST_REQUIRE(VerifyScript(padded.scriptSig, previous_scripts[0], SCRIPT_VERIFY_P2SH,
                               MutableTransactionSignatureChecker(&final, first_index, amount,
                                                                  MissingDataBehavior::ASSERT_FAIL)));
    check_rejected(0, padded);

    submit(0, signed_inputs[0]);
    BOOST_CHECK(!rejected(*peers[0]));
    // Multiple entries on this connection can receive the same final proposal again.
    submit(0, signed_inputs[0]);
    BOOST_CHECK(!rejected(*peers[0]));
    CTxIn invalid_retry{signed_inputs[0]};
    invalid_retry.scriptSig.clear();
    check_rejected(0, invalid_retry);
    for (int i{1}; i < participants; ++i) {
        submit(i, signed_inputs[i]);
        BOOST_CHECK(!rejected(*peers[i == participants - 1 ? 0 : i]));
    }
    BOOST_CHECK(m_node.mempool->exists(final.GetHash()));
    BOOST_CHECK_EQUAL(server.GetState(), int{POOL_STATE_IDLE});
}

BOOST_AUTO_TEST_CASE(server_signfinaltx_nonparticipant_cannot_abort_session)
{
    BOOST_REQUIRE(m_node.mn_sync);
    m_node.mn_sync->SwitchToNextAsset();
    BOOST_REQUIRE(m_node.mn_sync->IsBlockchainSynced());

    CActiveMasternodeManager mn_activeman(*Assert(m_node.connman), *m_node.chainman->ActiveEvo().dmnman, MakeSecretKey());
    TestableCoinJoinServer server(m_node.peerman.get(), *Assert(m_node.chainman), *Assert(m_node.connman),
                                  *m_node.chainman->ActiveEvo().dmnman, *Assert(m_node.dstxman), *Assert(m_node.mn_metaman),
                                  *Assert(m_node.mempool), mn_activeman, *Assert(m_node.mn_sync),
                                  *Assert(m_node.isman));

    // Seed an active signing session with one participant. That participant's
    // addr is deliberately not registered with connman -- a session-wide
    // RelayStatus(REJECTED) would therefore see nDisconnected == vecEntries.size()
    // and reset the pool state to POOL_STATE_IDLE via SetNull().
    auto participant = MakePeer(/*id=*/7, /*ipv4=*/0x0a000001);
    server.SeedParticipant(participant->addr);
    server.EnterSigningState();
    BOOST_REQUIRE_EQUAL(server.GetState(), int{POOL_STATE_SIGNING});

    auto nonparticipant = MakePeer(/*id=*/42, /*ipv4=*/0x01020304);
    BOOST_REQUIRE(!(nonparticipant->addr == participant->addr));

    const size_t max_txins{CoinJoin::GetMaxPoolInputOutputCount()};
    DataStream stream{};
    WriteCompactSize(stream, max_txins + 1);

    BOOST_CHECK_NO_THROW(server.ProcessMessage(*nonparticipant, NetMsgType::DSSIGNFINALTX, stream));

    // The non-participant must be rejected without touching session-wide state:
    // the stream body must not have been read past the compact-size prefix, and
    // the pool must still be in POOL_STATE_SIGNING with its entry intact.
    BOOST_CHECK_EQUAL(stream.size(), GetSizeOfCompactSize(max_txins + 1));
    BOOST_CHECK_EQUAL(server.GetState(), int{POOL_STATE_SIGNING});
    BOOST_CHECK_EQUAL(server.GetEntriesCount(), 1);
}

BOOST_AUTO_TEST_CASE(server_signfinaltx_participant_oversized_count_is_rejected_locally)
{
    BOOST_REQUIRE(m_node.mn_sync);
    m_node.mn_sync->SwitchToNextAsset();
    BOOST_REQUIRE(m_node.mn_sync->IsBlockchainSynced());

    CActiveMasternodeManager mn_activeman(*Assert(m_node.connman), *m_node.chainman->ActiveEvo().dmnman, MakeSecretKey());
    TestableCoinJoinServer server(m_node.peerman.get(), *Assert(m_node.chainman), *Assert(m_node.connman),
                                  *m_node.chainman->ActiveEvo().dmnman, *Assert(m_node.dstxman), *Assert(m_node.mn_metaman),
                                  *Assert(m_node.mempool), mn_activeman, *Assert(m_node.mn_sync),
                                  *Assert(m_node.isman));

    // Same setup, but this time the oversized DSSIGNFINALTX comes from the
    // session participant itself. It must still be rejected without materializing
    // the txin vector and without collapsing the session for everyone else.
    auto participant = MakePeer(/*id=*/7, /*ipv4=*/0x0a000001);
    server.SeedParticipant(participant->addr);
    server.EnterSigningState();

    const size_t max_txins{CoinJoin::GetMaxPoolInputOutputCount()};
    DataStream stream{};
    WriteCompactSize(stream, max_txins + 1);

    BOOST_CHECK_NO_THROW(server.ProcessMessage(*participant, NetMsgType::DSSIGNFINALTX, stream));
    BOOST_CHECK_EQUAL(stream.size(), 0U);
    BOOST_CHECK_EQUAL(server.GetState(), int{POOL_STATE_SIGNING});
    BOOST_CHECK_EQUAL(server.GetEntriesCount(), 1);

    // A count beyond the generic CompactSize cap is a malformed message, not a
    // CoinJoin-level violation: it throws the standard deserialization error out
    // to net processing. No txin is materialized and the session is left intact,
    // so honest participants are unaffected.
    DataStream huge_stream{};
    WriteCompactSize(huge_stream, uint64_t{MAX_SIZE} + 1);

    BOOST_CHECK_THROW(server.ProcessMessage(*participant, NetMsgType::DSSIGNFINALTX, huge_stream),
                      std::ios_base::failure);
    BOOST_CHECK_EQUAL(server.GetState(), int{POOL_STATE_SIGNING});
    BOOST_CHECK_EQUAL(server.GetEntriesCount(), 1);
}

//! Re-export the protected static validation helper so it can be called
//! directly, without standing up a CCoinJoinServer.
struct InOutsChecker : CCoinJoinBaseSession
{
    using CCoinJoinBaseSession::IsValidInOuts;
};

BOOST_AUTO_TEST_CASE(relative_input_locks_rejected_at_admission_not_final_validation)
{
    Chainstate& chainstate{Assert(m_node.chainman)->ActiveChainstate()};
    const auto& isman{*Assert(m_node.isman)};
    const auto& mempool{*Assert(m_node.mempool)};
    const CAmount amount{CoinJoin::GetSmallestDenomination()};
    const int session_denom{CoinJoin::AmountToDenomination(amount)};
    std::vector<CTxIn> vin;
    std::vector<CTxOut> vout;
    for (uint32_t i{0}; i < 3; ++i) {
        const COutPoint outpoint{Txid::FromUint256(uint256::ONE), i};
        vin.emplace_back(outpoint);
        vout.emplace_back(amount, P2PKHScript(i + 1));
        LOCK(cs_main);
        chainstate.CoinsTip().AddCoin(outpoint, Coin{CTxOut{amount, P2PKHScript(i + 10)}, 0, false}, false);
    }

    for (const bool final_tx : {false, true}) {
        for (const uint32_t sequence : {0U, 1U, 0xffffU, 0x80000000U, 0xfffffffdU, 0xfffffffeU, CTxIn::SEQUENCE_FINAL}) {
            vin.front().nSequence = sequence;
            PoolMessage message{MSG_NOERR};
            bool consume_collateral{true};
            const bool accepted{InOutsChecker::IsValidInOuts(chainstate, isman, mempool, vin, vout, session_denom,
                                                             /*fAllowRebalanceShapes=*/true, message,
                                                             &consume_collateral, final_tx)};
            const bool relative_lock{(sequence & CTxIn::SEQUENCE_LOCKTIME_DISABLE_FLAG) == 0};
            BOOST_CHECK_EQUAL(accepted, final_tx || !relative_lock);
            BOOST_CHECK_EQUAL(message, accepted ? MSG_NOERR : ERR_INVALID_INPUT);
            BOOST_CHECK_EQUAL(consume_collateral, !final_tx && relative_lock);
        }
    }
}

BOOST_AUTO_TEST_CASE(relative_input_locks_preserve_malformed_input_penalties)
{
    Chainstate& chainstate{Assert(m_node.chainman)->ActiveChainstate()};
    const auto& isman{*Assert(m_node.isman)};
    const auto& mempool{*Assert(m_node.mempool)};
    const CAmount amount{CoinJoin::GetSmallestDenomination()};
    const int denom{CoinJoin::AmountToDenomination(amount)};
    std::vector<CTxIn> vin;
    std::vector<CTxOut> vout;
    for (uint32_t i{0}; i < 3; ++i) {
        const COutPoint outpoint{Txid::FromUint256(uint256::ONE), i};
        vin.emplace_back(outpoint);
        vout.emplace_back(amount, P2PKHScript(i + 1));
        LOCK(cs_main);
        chainstate.CoinsTip().AddCoin(outpoint, Coin{CTxOut{amount, P2PKHScript(i + 10)}, 0, false}, false);
    }
    for (const bool final_tx : {false, true}) {
        for (const size_t null_index : {size_t{0}, size_t{1}}) {
            auto malformed{vin};
            malformed.front().nSequence = 1;
            malformed[null_index].prevout.SetNull();
            PoolMessage message{MSG_NOERR};
            bool consume_collateral{false};
            BOOST_CHECK(!InOutsChecker::IsValidInOuts(chainstate, isman, mempool, malformed, vout, denom,
                                                      /*fAllowRebalanceShapes=*/true, message, &consume_collateral,
                                                      final_tx));
            BOOST_CHECK_EQUAL(message, ERR_INVALID_INPUT);
            BOOST_CHECK(consume_collateral);
        }
    }
}

BOOST_AUTO_TEST_CASE(validation_uses_session_denom_snapshot)
{
    Chainstate& chainstate{Assert(m_node.chainman)->ActiveChainstate()};
    const auto& isman{*Assert(m_node.isman)};
    const auto& mempool{*Assert(m_node.mempool)};

    const int session_denom{CoinJoin::AmountToDenomination(CoinJoin::GetSmallestDenomination())};
    const std::vector<CTxIn> vin{CTxIn{COutPoint{Txid::FromUint256(uint256::ONE), 0}}};
    const std::vector<CTxOut> vout{CTxOut{CoinJoin::GetSmallestDenomination(), P2PKHScript()}};
    PoolMessage message{MSG_NOERR};
    bool consume_collateral{false};

    // Outputs matching the captured denomination pass the denom check and fail
    // only later on the unknown input.
    BOOST_CHECK(!InOutsChecker::IsValidInOuts(chainstate, isman, mempool, vin, vout, session_denom,
                                              /*fAllowRebalanceShapes=*/false, message, &consume_collateral));
    BOOST_CHECK_EQUAL(message, ERR_MISSING_TX);
    BOOST_CHECK(!consume_collateral);

    // A mismatched captured denomination is rejected up front and flags the
    // entry's collateral for consumption.
    const int other_denom{CoinJoin::AmountToDenomination(CoinJoin::GetStandardDenominations().front())};
    BOOST_REQUIRE(other_denom != session_denom);
    BOOST_CHECK(!InOutsChecker::IsValidInOuts(chainstate, isman, mempool, vin, vout, other_denom,
                                              /*fAllowRebalanceShapes=*/false, message, &consume_collateral));
    BOOST_CHECK_EQUAL(message, ERR_DENOM);
    BOOST_CHECK(consume_collateral);
}

BOOST_AUTO_TEST_CASE(server_addentry_binds_entries_to_accepted_collaterals)
{
    CActiveMasternodeManager mn_activeman(*Assert(m_node.connman), *m_node.chainman->ActiveEvo().dmnman, MakeSecretKey());
    TestableCoinJoinServer server(m_node.peerman.get(), *Assert(m_node.chainman), *Assert(m_node.connman),
                                  *m_node.chainman->ActiveEvo().dmnman, *Assert(m_node.dstxman), *Assert(m_node.mn_metaman),
                                  *Assert(m_node.mempool), mn_activeman, *Assert(m_node.mn_sync),
                                  *Assert(m_node.isman));

    auto make_collateral = [](uint8_t tag) {
        CMutableTransaction tx;
        tx.vin.emplace_back(COutPoint(Txid::FromUint256(uint256::ONE), tag));
        tx.vout.emplace_back(COIN / 10, P2PKHScript(tag));
        return tx;
    };
    // Distinct mixing inputs per entry so none of the checks below trip the duplicate-txin path.
    auto make_entry = [](const CMutableTransaction& txCollateral, uint8_t tag) {
        std::vector<CTxDSIn> dsins{CTxDSIn(CTxIn(COutPoint(Txid::FromUint256(uint256S("aa")), tag)), P2PKHScript(tag), /*nRounds=*/0)};
        std::vector<CTxOut> outs{CTxOut(COIN / 1000 + 1, P2PKHScript(tag))};
        return CCoinJoinEntry(dsins, outs, CTransaction(txCollateral));
    };

    const CMutableTransaction collateral_a = make_collateral(1);
    const CMutableTransaction collateral_b = make_collateral(2);
    const CMutableTransaction collateral_unadmitted = make_collateral(3);

    server.SeedSessionCollateral(collateral_a, CoinJoin::MixShape::STANDARD);
    server.SeedSessionCollateral(collateral_b, CoinJoin::MixShape::STANDARD);
    server.EnterAcceptingEntriesState();

    // A collateral that never went through dsa acceptance cannot submit an entry, even
    // though the session still has free slots.
    PoolMessage msg{MSG_NOERR};
    BOOST_CHECK(!server.AddEntry(make_entry(collateral_unadmitted, 0x10), msg));
    BOOST_CHECK_EQUAL(msg, ERR_SESSION);
    BOOST_CHECK_EQUAL(server.GetEntriesCount(), 0);

    // An accepted collateral covers exactly one entry: a second entry reusing the
    // collateral of an existing entry is rejected.
    server.SeedEntry(make_entry(collateral_a, 0x11));
    msg = MSG_NOERR;
    BOOST_CHECK(!server.AddEntry(make_entry(collateral_a, 0x12), msg));
    BOOST_CHECK_EQUAL(msg, ERR_ALREADY_HAVE);
    BOOST_CHECK_EQUAL(server.GetEntriesCount(), 1);

    // An accepted, unused collateral passes both checks and proceeds to collateral
    // validation (which fails here because the fake collateral has no UTXO backing).
    msg = MSG_NOERR;
    BOOST_CHECK(!server.AddEntry(make_entry(collateral_b, 0x13), msg));
    BOOST_CHECK_EQUAL(msg, ERR_INVALID_COLLATERAL);
    BOOST_CHECK_EQUAL(server.GetEntriesCount(), 1);
}

BOOST_AUTO_TEST_CASE(server_addentry_rejects_entries_once_the_session_finalized)
{
    CActiveMasternodeManager mn_activeman(*Assert(m_node.connman), *m_node.chainman->ActiveEvo().dmnman, MakeSecretKey());
    TestableCoinJoinServer server(m_node.peerman.get(), *Assert(m_node.chainman), *Assert(m_node.connman),
                                  *m_node.chainman->ActiveEvo().dmnman, *Assert(m_node.dstxman), *Assert(m_node.mn_metaman),
                                  *Assert(m_node.mempool), mn_activeman, *Assert(m_node.mn_sync),
                                  *Assert(m_node.isman));

    CMutableTransaction txCollateral;
    txCollateral.vin.emplace_back(COutPoint(Txid::FromUint256(uint256::ONE), 1));
    txCollateral.vout.emplace_back(COIN / 10, P2PKHScript(1));

    std::vector<CTxDSIn> dsins{CTxDSIn(CTxIn(COutPoint(Txid::FromUint256(uint256S("aa")), 1)), P2PKHScript(1), /*nRounds=*/0)};
    std::vector<CTxOut> outs{CTxOut(COIN / 1000 + 1, P2PKHScript(1))};
    const CCoinJoinEntry entry(dsins, outs, CTransaction(txCollateral));

    server.SeedSessionCollateral(txCollateral, CoinJoin::MixShape::STANDARD);

    // The scheduler thread can finalize a timed-out session while a straggler's entry is still
    // being validated. Its collateral is still committed and it still has no entry, so the
    // membership and duplicate checks alone would let it in - after the final transaction was
    // already built without it, leaving inputs nobody can sign.
    server.EnterSigningState();

    PoolMessage msg{MSG_NOERR};
    BOOST_CHECK(!server.AddEntry(entry, msg));
    BOOST_CHECK_EQUAL(msg, ERR_SESSION);
    BOOST_CHECK_EQUAL(server.GetEntriesCount(), 0);
}

BOOST_AUTO_TEST_CASE(server_finalization_rechecks_live_side_coverage)
{
    CActiveMasternodeManager mn_activeman(*Assert(m_node.connman), *m_node.chainman->ActiveEvo().dmnman, MakeSecretKey());
    TestableCoinJoinServer server(m_node.peerman.get(), *Assert(m_node.chainman), *Assert(m_node.connman),
                                  *m_node.chainman->ActiveEvo().dmnman, *Assert(m_node.dstxman), *Assert(m_node.mn_metaman),
                                  *Assert(m_node.mempool), mn_activeman, *Assert(m_node.mn_sync),
                                  *Assert(m_node.isman));

    const auto make_entry = [](CoinJoin::MixShape shape, uint32_t tag) {
        const size_t input_count{shape == CoinJoin::MixShape::PROMOTION ? size_t{CoinJoin::PROMOTION_RATIO} : 1};
        const size_t output_count{shape == CoinJoin::MixShape::DEMOTION ? size_t{CoinJoin::PROMOTION_RATIO} : 1};
        std::vector<CTxDSIn> inputs;
        std::vector<CTxOut> outputs;
        for (size_t i{0}; i < input_count; ++i) {
            inputs.emplace_back(CTxIn{COutPoint{Txid::FromUint256(uint256::ONE), tag + static_cast<uint32_t>(i)}}, P2PKHScript(), 0);
        }
        for (size_t i{0}; i < output_count; ++i) {
            outputs.emplace_back(CoinJoin::GetSmallestDenomination(), P2PKHScript(static_cast<uint8_t>(tag + i)));
        }
        return CCoinJoinEntry{inputs, outputs, CTransaction{CMutableTransaction{}}};
    };

    server.SeedEntry(make_entry(CoinJoin::MixShape::DEMOTION, 0));
    server.SeedEntry(make_entry(CoinJoin::MixShape::DEMOTION, 10));
    server.SeedEntry(make_entry(CoinJoin::MixShape::DEMOTION, 20));
    server.SeedEntry(make_entry(CoinJoin::MixShape::PROMOTION, 30));
    server.EnterAcceptingEntriesState();

    // A timeout snapshot could have observed only the three demotions as covered (0/3), then
    // this first promotion could commit before finalization took the lock. Finalization must use
    // the live 1/3 side counts and refuse to build the uncovered transaction, staying out of
    // POOL_STATE_SIGNING; the still-timed-out session is then reset by the scheduler's
    // regular CheckTimeout() pass instead of leaking a lone promoter on-chain.
    server.CreateFinalTransaction(/*session_id=*/1, /*charge_fees=*/true);
    BOOST_CHECK_EQUAL(server.GetState(), int{POOL_STATE_ACCEPTING_ENTRIES});
    BOOST_CHECK_EQUAL(server.GetEntriesCount(), 4);
}

BOOST_AUTO_TEST_CASE(server_timeout_resets_only_sessions_that_cannot_advance)
{
    // The final collateral, entry or signature can arrive after the scheduler's own CheckPool()
    // snapshot. A timed-out session that can still advance must be left for the next tick
    // instead of being discarded, and one that cannot must still be reset.
    const size_t min{static_cast<size_t>(CoinJoin::GetMinPoolParticipants())};
    const CoinJoin::MixSideCounts covered{.inputs = static_cast<int>(min), .outputs = static_cast<int>(min)};
    // One promoter and min - 1 demoters: the promoter would hold the only session-denom input
    const CoinJoin::MixSideCounts lone_promoter{.inputs = 1, .outputs = static_cast<int>(min) - 1};
    struct Case {
        std::string name;
        CoinJoinSessionProgress session;
        bool reset;
    };
    const std::vector<Case> cases{
        {"not timed out",
         {.state = POOL_STATE_SIGNING, .timed_out = false, .entries = min, .collaterals = min, .sides = covered},
         false},
        {"ready queue", {.state = POOL_STATE_QUEUE, .timed_out = true, .queue_ready = true, .collaterals = min}, false},
        {"queue not ready", {.state = POOL_STATE_QUEUE, .timed_out = true, .collaterals = min - 1}, true},
        {"every entry in, a side uncovered",
         {.state = POOL_STATE_ACCEPTING_ENTRIES, .timed_out = true, .entries = min, .collaterals = min,
          .sides = lone_promoter},
         false},
        {"enough covered entries, one straggler",
         {.state = POOL_STATE_ACCEPTING_ENTRIES, .timed_out = true, .entries = min, .collaterals = min + 1,
          .sides = covered},
         false},
        {"too few entries",
         {.state = POOL_STATE_ACCEPTING_ENTRIES, .timed_out = true, .entries = min - 1, .collaterals = min,
          .sides = covered},
         true},
        {"enough entries, a side uncovered, one straggler",
         {.state = POOL_STATE_ACCEPTING_ENTRIES, .timed_out = true, .entries = min, .collaterals = min + 1,
          .sides = lone_promoter},
         true},
        {"every input signed",
         {.state = POOL_STATE_SIGNING, .timed_out = true, .entries = min, .collaterals = min,
          .sides = covered, .signatures_complete = true},
         false},
        {"a signature missing",
         {.state = POOL_STATE_SIGNING, .timed_out = true, .entries = min, .collaterals = min, .sides = covered},
         true},
    };
    for (const auto& [name, session, reset] : cases) {
        BOOST_TEST_CONTEXT(name)
        {
            BOOST_CHECK_EQUAL(ShouldResetTimedOutSession(session), reset);
        }
    }
}

BOOST_AUTO_TEST_CASE(entry_deserializes_vectors_through_wire_cap)
{
    const size_t wire_cap{CoinJoin::GetMaxPoolInputOutputCount()};
    BOOST_REQUIRE_GT(wire_cap, COINJOIN_ENTRY_MAX_SIZE);

    for (const size_t count : {size_t{0}, COINJOIN_ENTRY_MAX_SIZE, COINJOIN_ENTRY_MAX_SIZE + 1, wire_cap}) {
        BOOST_TEST_CONTEXT("count=" << count)
        {
            CCoinJoinEntry entry;
            entry.vecTxDSIn.resize(count);
            entry.vecTxOut.resize(count);

            DataStream stream{};
            stream << entry;

            CCoinJoinEntry roundtripped;
            BOOST_CHECK_NO_THROW(stream >> roundtripped);
            BOOST_CHECK_EQUAL(roundtripped.vecTxDSIn.size(), count);
            BOOST_CHECK_EQUAL(roundtripped.vecTxOut.size(), count);
        }
    }
}

BOOST_AUTO_TEST_CASE(entry_rejects_inputs_above_wire_cap_before_materializing)
{
    const size_t wire_cap{CoinJoin::GetMaxPoolInputOutputCount()};
    DataStream stream{};
    WriteCompactSize(stream, wire_cap + 1);

    CCoinJoinEntry entry;
    BOOST_CHECK_THROW(stream >> entry, std::ios_base::failure);
    BOOST_CHECK(entry.vecTxDSIn.empty());
}

BOOST_AUTO_TEST_CASE(entry_rejects_outputs_above_wire_cap_before_materializing)
{
    const size_t wire_cap{CoinJoin::GetMaxPoolInputOutputCount()};
    DataStream stream{};
    WriteCompactSize(stream, 0);
    stream << MakeTransactionRef(CMutableTransaction{});
    WriteCompactSize(stream, wire_cap + 1);

    CCoinJoinEntry entry;
    BOOST_CHECK_THROW(stream >> entry, std::ios_base::failure);
    BOOST_CHECK(entry.vecTxOut.empty());
}

// Helper to create a denominated CTxIn with a specific denomination value
static CTxIn MakeDenomInput(uint8_t index)
{
    CTxIn in;
    in.prevout = COutPoint(Txid::FromUint256(uint256::ONE), index);
    return in;
}

// Helper to create a denominated CTxOut
static CTxOut MakeDenomOutput(CAmount nAmount, uint8_t tag = 0x01)
{
    return CTxOut{nAmount, P2PKHScript(tag)};
}

BOOST_AUTO_TEST_CASE(validate_promotion_demotion_entries)
{
    // One keeper for the size, adjacency, and "no larger source" branches.
    // ValidatePromotionEntry / ValidateDemotionEntry return on the first failure.
    const int nSmallerDenom = 1 << 2; // 0.1 DASH
    const int nLargerDenom = 1 << 1;  // 1.0 DASH
    const CAmount nLargerAmount = CoinJoin::DenominationToAmount(nLargerDenom);
    const CAmount nSmallerAmount = CoinJoin::DenominationToAmount(nSmallerDenom);

    auto inputs = [](int count) {
        std::vector<CTxIn> vin;
        vin.reserve(count);
        for (int i = 0; i < count; ++i) {
            vin.push_back(MakeDenomInput(static_cast<uint8_t>(i)));
        }
        return vin;
    };
    auto outputs = [](int count, CAmount amount) {
        std::vector<CTxOut> vout;
        vout.reserve(count);
        for (int i = 0; i < count; ++i) {
            vout.push_back(MakeDenomOutput(amount, static_cast<uint8_t>(i)));
        }
        return vout;
    };

    const auto promo_in = inputs(CoinJoin::PROMOTION_RATIO);
    const auto promo_out = outputs(1, nLargerAmount);
    PoolMessage msg = MSG_NOERR;
    BOOST_CHECK(CoinJoin::ValidatePromotionEntry(promo_in, promo_out, nSmallerDenom, msg));

    msg = MSG_NOERR;
    BOOST_CHECK(!CoinJoin::ValidatePromotionEntry(inputs(CoinJoin::PROMOTION_RATIO - 1), promo_out, nSmallerDenom, msg));

    msg = MSG_NOERR;
    BOOST_CHECK(!CoinJoin::ValidatePromotionEntry(promo_in, outputs(2, nLargerAmount), nSmallerDenom, msg));

    // Output amount is not the adjacent larger denomination.
    msg = MSG_NOERR;
    BOOST_CHECK(!CoinJoin::ValidatePromotionEntry(promo_in, outputs(1, CoinJoin::DenominationToAmount(1 << 3)), nSmallerDenom, msg));

    // Nothing promotes out of 10 DASH.
    msg = MSG_NOERR;
    BOOST_CHECK(!CoinJoin::ValidatePromotionEntry(promo_in, promo_out, /*nSessionDenom=*/1 << 0, msg));
    BOOST_CHECK(msg == ERR_DENOM);

    const auto demo_in = inputs(1);
    const auto demo_out = outputs(CoinJoin::PROMOTION_RATIO, nSmallerAmount);
    msg = MSG_NOERR;
    BOOST_CHECK(CoinJoin::ValidateDemotionEntry(demo_in, demo_out, nSmallerDenom, msg));

    msg = MSG_NOERR;
    BOOST_CHECK(!CoinJoin::ValidateDemotionEntry(inputs(2), demo_out, nSmallerDenom, msg));

    msg = MSG_NOERR;
    BOOST_CHECK(!CoinJoin::ValidateDemotionEntry(demo_in, outputs(CoinJoin::PROMOTION_RATIO - 1, nSmallerAmount), nSmallerDenom, msg));

    // Nothing demotes into 10 DASH.
    msg = MSG_NOERR;
    BOOST_CHECK_EQUAL(CoinJoin::GetLargerAdjacentDenom(1 << 0), 0);
    BOOST_CHECK(!CoinJoin::ValidateDemotionEntry(demo_in, outputs(CoinJoin::PROMOTION_RATIO, CoinJoin::DenominationToAmount(1 << 0)), 1 << 0, msg));
    BOOST_CHECK(msg == ERR_DENOM);
}

BOOST_AUTO_TEST_CASE(denomination_adjacency_checks)
{
    // Test AreAdjacentDenominations function
    // Denomination indices: 0=10.0, 1=1.0, 2=0.1, 3=0.01, 4=0.001

    // Adjacent pairs should return true
    BOOST_CHECK(CoinJoin::AreAdjacentDenominations(1 << 0, 1 << 1));  // 10.0 and 1.0
    BOOST_CHECK(CoinJoin::AreAdjacentDenominations(1 << 1, 1 << 2));  // 1.0 and 0.1
    BOOST_CHECK(CoinJoin::AreAdjacentDenominations(1 << 2, 1 << 3));  // 0.1 and 0.01
    BOOST_CHECK(CoinJoin::AreAdjacentDenominations(1 << 3, 1 << 4));  // 0.01 and 0.001

    // Non-adjacent pairs should return false
    BOOST_CHECK(!CoinJoin::AreAdjacentDenominations(1 << 0, 1 << 2)); // 10.0 and 0.1 (skip 1.0)
    BOOST_CHECK(!CoinJoin::AreAdjacentDenominations(1 << 1, 1 << 3)); // 1.0 and 0.01 (skip 0.1)
    BOOST_CHECK(!CoinJoin::AreAdjacentDenominations(1 << 0, 1 << 4)); // 10.0 and 0.001

    // Same denomination is not adjacent to itself
    BOOST_CHECK(!CoinJoin::AreAdjacentDenominations(1 << 2, 1 << 2));

    // Invalid denominations
    BOOST_CHECK(!CoinJoin::AreAdjacentDenominations(0, 1 << 1));
    BOOST_CHECK(!CoinJoin::AreAdjacentDenominations(1 << 1, 0));
    BOOST_CHECK(!CoinJoin::AreAdjacentDenominations(999, 1 << 1));
}

BOOST_AUTO_TEST_CASE(get_adjacent_denomination_helpers)
{
    // Test GetLargerAdjacentDenom and GetSmallerAdjacentDenom
    // Indices: 0=10.0, 1=1.0, 2=0.1, 3=0.01, 4=0.001

    // GetLargerAdjacentDenom
    BOOST_CHECK_EQUAL(CoinJoin::GetLargerAdjacentDenom(1 << 1), 1 << 0);  // 1.0 → 10.0
    BOOST_CHECK_EQUAL(CoinJoin::GetLargerAdjacentDenom(1 << 2), 1 << 1);  // 0.1 → 1.0
    BOOST_CHECK_EQUAL(CoinJoin::GetLargerAdjacentDenom(1 << 3), 1 << 2);  // 0.01 → 0.1
    BOOST_CHECK_EQUAL(CoinJoin::GetLargerAdjacentDenom(1 << 4), 1 << 3);  // 0.001 → 0.01
    BOOST_CHECK_EQUAL(CoinJoin::GetLargerAdjacentDenom(1 << 0), 0);       // 10.0 has no larger
    BOOST_CHECK_EQUAL(CoinJoin::GetLargerAdjacentDenom(0), 0);            // Invalid denominations
    BOOST_CHECK_EQUAL(CoinJoin::GetLargerAdjacentDenom(999), 0);          // Invalid denominations

    // GetSmallerAdjacentDenom
    BOOST_CHECK_EQUAL(CoinJoin::GetSmallerAdjacentDenom(1 << 0), 1 << 1); // 10.0 → 1.0
    BOOST_CHECK_EQUAL(CoinJoin::GetSmallerAdjacentDenom(1 << 1), 1 << 2); // 1.0 → 0.1
    BOOST_CHECK_EQUAL(CoinJoin::GetSmallerAdjacentDenom(1 << 2), 1 << 3); // 0.1 → 0.01
    BOOST_CHECK_EQUAL(CoinJoin::GetSmallerAdjacentDenom(1 << 3), 1 << 4); // 0.01 → 0.001
    BOOST_CHECK_EQUAL(CoinJoin::GetSmallerAdjacentDenom(1 << 4), 0);      // 0.001 has no smaller
    BOOST_CHECK_EQUAL(CoinJoin::GetSmallerAdjacentDenom(0), 0);           // Invalid denominations
    BOOST_CHECK_EQUAL(CoinJoin::GetSmallerAdjacentDenom(999), 0);         // Invalid denominations
}

BOOST_AUTO_TEST_CASE(isvalidstructure_demotion_structure)
{
    // Demotion: 1 input of larger denom -> 10 outputs of smaller denom
    CCoinJoinBroadcastTx demo;
    {
        CMutableTransaction mtx;
        const CAmount nSmallerAmount = CoinJoin::DenominationToAmount(1 << 2); // 0.1 DASH

        // 1 input
        CTxIn in;
        in.prevout = COutPoint(Txid::FromUint256(uint256::ONE), 0);
        mtx.vin.push_back(in);

        // 10 outputs of smaller denom
        for (int i = 0; i < CoinJoin::PROMOTION_RATIO; ++i) {
            CTxOut out{nSmallerAmount, P2PKHScript(static_cast<uint8_t>(i))};
            mtx.vout.push_back(out);
        }

        demo.tx = MakeTransactionRef(mtx);
        demo.m_protxHash = uint256::ONE;
    }

    // A single-entry demotion DSTX has just 1 input - below GetMinPoolParticipants()
    BOOST_CHECK(!demo.IsValidStructure());

    // An unbalanced tx with a non-denominated output
    CCoinJoinBroadcastTx garbage;
    {
        CMutableTransaction mtx;
        for (int i = 0; i < CoinJoin::PROMOTION_RATIO; ++i) {
            CTxIn in;
            in.prevout = COutPoint(Txid::FromUint256(uint256::ONE), static_cast<uint32_t>(i));
            mtx.vin.push_back(in);
        }
        CTxOut out{1234567, P2PKHScript(0x01)}; // not a denomination
        mtx.vout.push_back(out);
        garbage.tx = MakeTransactionRef(mtx);
        garbage.m_protxHash = uint256::ONE;
    }
    BOOST_CHECK(!garbage.IsValidStructure());
}

BOOST_AUTO_TEST_CASE(validate_final_tx_composition)
{
    constexpr size_t R = CoinJoin::PROMOTION_RATIO;

    // Standard-only session: N inputs, N outputs, no larger-denom in/outs
    BOOST_CHECK(CoinJoin::ValidateFinalTxComposition(5, 5, 0, 0));

    // 3 standard + 1 promotion: 3 + 10 inputs, 3 + 1 outputs (1 at larger denom)
    BOOST_CHECK(CoinJoin::ValidateFinalTxComposition(3 + R, 3 + 1, 0, 1));

    // 3 standard + 1 demotion: 3 + 1 inputs (1 at larger denom), 3 + 10 outputs
    BOOST_CHECK(CoinJoin::ValidateFinalTxComposition(3 + 1, 3 + R, 1, 0));

    // 3 standard + 1 promotion + 1 demotion
    BOOST_CHECK(CoinJoin::ValidateFinalTxComposition(3 + R + 1, 3 + 1 + R, 1, 1));

    // Promotion-only shape is composable (the side-coverage invariant - each side of the
    // session denom occupied by nobody or at least two participants - is enforced by the
    // server in IsSessionReady/CheckPool, not by the composition check)
    BOOST_CHECK(CoinJoin::ValidateFinalTxComposition(R, 1, 0, 1));

    // Not enough session-denom inputs to back the promotion output
    BOOST_CHECK(!CoinJoin::ValidateFinalTxComposition(R - 1, 1, 0, 1));

    // Not enough session-denom outputs to back the demotion input
    BOOST_CHECK(!CoinJoin::ValidateFinalTxComposition(1, R - 1, 1, 0));

    // Larger-denom counts exceeding the totals are inconsistent
    BOOST_CHECK(!CoinJoin::ValidateFinalTxComposition(5, 5, 6, 0));
    BOOST_CHECK(!CoinJoin::ValidateFinalTxComposition(5, 5, 0, 6));

    // Two promotions with only one ratio's worth of session inputs
    BOOST_CHECK(!CoinJoin::ValidateFinalTxComposition(R, 2, 0, 2));
}

BOOST_AUTO_TEST_CASE(promotion_demotion_value_preservation)
{
    // Verify that 10 smaller = 1 larger (value is preserved exactly)
    // CoinJoin denominations are designed so that 10 * smaller == larger
    // e.g., 10 * (0.1 DASH + 100 sat) = 1.0 DASH + 1000 sat

    const CAmount nSmallerAmount = CoinJoin::DenominationToAmount(1 << 2); // 0.1 DASH
    const CAmount nLargerAmount = CoinJoin::DenominationToAmount(1 << 1);  // 1.0 DASH

    // Value must match EXACTLY for promotion/demotion to preserve value
    BOOST_CHECK_EQUAL(nSmallerAmount * CoinJoin::PROMOTION_RATIO, nLargerAmount);

    // Verify for all adjacent denomination pairs
    for (int i = 0; i < 4; ++i) {
        const int nLargerDenom = 1 << i;
        const int nSmallerDenom = 1 << (i + 1);
        const CAmount nLarger = CoinJoin::DenominationToAmount(nLargerDenom);
        const CAmount nSmaller = CoinJoin::DenominationToAmount(nSmallerDenom);

        BOOST_CHECK(nLarger > nSmaller);
        // The denominations are designed so 10 * smaller == larger exactly
        BOOST_CHECK_EQUAL(nSmaller * CoinJoin::PROMOTION_RATIO, nLarger);
    }
}

BOOST_AUTO_TEST_CASE(validate_entry_session_denom_consistency)
{
    // Test that promotion/demotion validation enforces session denomination consistency
    // For promotion: inputs must be session denom (smaller), output must be larger adjacent
    // For demotion: input must be larger adjacent, outputs must be session denom (smaller)

    const int nSessionDenom = 1 << 2;  // 0.1 DASH (session denom)
    const int nLargerDenom = CoinJoin::GetLargerAdjacentDenom(nSessionDenom);

    BOOST_CHECK(nLargerDenom != 0);
    BOOST_CHECK_EQUAL(nLargerDenom, 1 << 1);  // 1.0 DASH

    // Create a valid promotion entry structure
    std::vector<CTxIn> promoVin;
    std::vector<CTxOut> promoVout;
    promoVin.reserve(CoinJoin::PROMOTION_RATIO);
    for (int i = 0; i < CoinJoin::PROMOTION_RATIO; ++i) {
        promoVin.push_back(MakeDenomInput(static_cast<uint8_t>(i)));
    }
    promoVout.push_back(MakeDenomOutput(CoinJoin::DenominationToAmount(nLargerDenom)));

    PoolMessage msg = MSG_NOERR;
    BOOST_CHECK(CoinJoin::ValidatePromotionEntry(promoVin, promoVout, nSessionDenom, msg));

    // Test with wrong session denom (largest denom can't promote)
    const int nLargestDenom = 1 << 0;  // 10 DASH
    msg = MSG_NOERR;
    BOOST_CHECK(!CoinJoin::ValidatePromotionEntry(promoVin, promoVout, nLargestDenom, msg));
    BOOST_CHECK(msg == ERR_DENOM);  // No larger adjacent for 10 DASH

    // Create a valid demotion entry structure
    std::vector<CTxIn> demoVin;
    std::vector<CTxOut> demoVout;
    demoVin.push_back(MakeDenomInput(0));
    demoVout.reserve(CoinJoin::PROMOTION_RATIO);
    for (int i = 0; i < CoinJoin::PROMOTION_RATIO; ++i) {
        demoVout.push_back(MakeDenomOutput(CoinJoin::DenominationToAmount(nSessionDenom), static_cast<uint8_t>(i)));
    }

    msg = MSG_NOERR;
    BOOST_CHECK(CoinJoin::ValidateDemotionEntry(demoVin, demoVout, nSessionDenom, msg));
}

BOOST_AUTO_TEST_CASE(isvalidstructure_postv24_count_relations)
{
    const size_t nMaxInOuts = static_cast<size_t>(CoinJoin::GetMaxPoolParticipants()) * CoinJoin::PROMOTION_RATIO;
    const size_t nPreV24Cap = static_cast<size_t>(CoinJoin::GetMaxPoolParticipants()) * COINJOIN_ENTRY_MAX_SIZE;

    auto valid_post_v24 = [](size_t nIn, size_t nOut) {
        CMutableTransaction mtx;
        for (size_t i = 0; i < nIn; ++i) {
            mtx.vin.emplace_back(COutPoint(Txid::FromUint256(uint256::ONE), static_cast<uint32_t>(i)));
        }
        for (size_t i = 0; i < nOut; ++i) {
            mtx.vout.emplace_back(CoinJoin::GetSmallestDenomination(), P2PKHScript(static_cast<uint8_t>(i % 256)));
        }
        CCoinJoinBroadcastTx dstx;
        dstx.tx = MakeTransactionRef(mtx);
        dstx.m_protxHash = uint256::ONE;
        return dstx.IsValidStructure();
    };

    // Shapes a session can actually produce: p promotions and d demotions over standard entries
    BOOST_CHECK(valid_post_v24(100, 10));                        // 10 promotions
    BOOST_CHECK(valid_post_v24(10, 100));                        // 10 demotions
    BOOST_CHECK(valid_post_v24(19, 10));                         // 1 promotion + 9 standard 1:1
    BOOST_CHECK(valid_post_v24(nMaxInOuts, nMaxInOuts / 10));    // promotions at the cap
    BOOST_CHECK(valid_post_v24(nMaxInOuts / 10, nMaxInOuts));    // demotions at the cap

    // Neither side may exceed PROMOTION_RATIO times the other, even when the difference between
    // them is a legal multiple of PROMOTION_RATIO - 1 (36 and 36 here)
    BOOST_CHECK(!valid_post_v24(39, 3));
    BOOST_CHECK(!valid_post_v24(3, 39));

    // Every promotion adds PROMOTION_RATIO - 1 more inputs than outputs and every demotion the
    // mirror, so a difference that is not a multiple of that step is not composable from entries
    BOOST_CHECK(!valid_post_v24(4, 3));
    BOOST_CHECK(!valid_post_v24(199, 20));

    // Either side over its own cap, with ratio and step both satisfied
    BOOST_CHECK(!valid_post_v24(nMaxInOuts + 10, nMaxInOuts / 10 + 1));
    BOOST_CHECK(!valid_post_v24(nMaxInOuts / 10 + 1, nMaxInOuts + 10));
    BOOST_CHECK(!valid_post_v24(nMaxInOuts + 1, nMaxInOuts + 1));

    // No outputs at all: the denominated-output check above passes vacuously, so the count
    // relation is what has to reject it
    BOOST_CHECK(!valid_post_v24(3, 0));

    // A balanced transaction above the pre-V24 cap is composable post-V24 and must stay valid:
    // every entry of a rebalance session may carry PROMOTION_RATIO coins, so one promotion, one
    // demotion and GetMaxPoolParticipants() - 2 standard entries at that size come to
    // nMaxInOuts - (PROMOTION_RATIO - 1) on both sides. It exceeds the count peers below
    // COINJOIN_REBALANCE_VERSION accept, which is why CanAnnounceDstxTo withholds it from them
    // rather than IsValidStructure rejecting it.
    const size_t nMaxBalanced = nMaxInOuts - (CoinJoin::PROMOTION_RATIO - 1);
    BOOST_REQUIRE(nMaxBalanced > nPreV24Cap);
    BOOST_CHECK(valid_post_v24(nMaxBalanced, nMaxBalanced));
}

// ============================================================================
// Tests for the ShouldPromoteDenoms/ShouldDemoteDenoms decision logic that
// CCoinJoinClientManager::ShouldPromote/ShouldDemote dispatch to
// ============================================================================

namespace {

// Adapters over the live decision functions; both adapters treat every coin as
// fully mixed so the count-based cases below isolate the threshold logic
// (the fully-mixed gates have their own tests)
bool TestShouldPromote(int smallerCount, int largerCount, int goal, bool largerIsLargest = false)
{
    return CoinJoin::ShouldPromoteDenoms(smallerCount, largerCount, /*nSmallerFullyMixedCount=*/smallerCount,
                                         largerIsLargest, goal);
}

bool TestShouldDemote(int largerCount, int smallerCount, int goal, bool largerIsLargest = false)
{
    return CoinJoin::ShouldDemoteDenoms(largerCount, smallerCount, /*nLargerFullyMixedCount=*/largerCount,
                                        largerIsLargest, goal);
}

} // anonymous namespace

BOOST_AUTO_TEST_CASE(should_promote_requires_fully_mixed_coins)
{
    // The thresholds say promote (a surplus of smaller coins), but fewer than
    // PROMOTION_RATIO fully-mixed coins must block the promotion
    const int goal = DEFAULT_COINJOIN_DENOMS_GOAL;
    const int surplus = CoinJoin::GetRebalanceSurplusCount(goal);
    BOOST_CHECK(CoinJoin::ShouldPromoteDenoms(surplus, 0, CoinJoin::PROMOTION_RATIO, false, goal));
    BOOST_CHECK(!CoinJoin::ShouldPromoteDenoms(surplus, 0, CoinJoin::PROMOTION_RATIO - 1, false, goal));
    BOOST_CHECK(!CoinJoin::ShouldPromoteDenoms(surplus, 0, 0, false, goal));
}

BOOST_AUTO_TEST_CASE(should_demote_requires_fully_mixed_coin)
{
    // The thresholds say demote (no smaller coins left), but without a fully-mixed
    // coin of the larger denomination the demotion must be blocked
    const int goal = DEFAULT_COINJOIN_DENOMS_GOAL;
    BOOST_CHECK(CoinJoin::ShouldDemoteDenoms(100, 0, /*nLargerFullyMixedCount=*/1, false, goal));
    BOOST_CHECK(!CoinJoin::ShouldDemoteDenoms(100, 0, /*nLargerFullyMixedCount=*/0, false, goal));
}

BOOST_AUTO_TEST_CASE(rebalance_thresholds)
{
    BOOST_CHECK_EQUAL(CoinJoin::GetRebalanceRefillCount(DEFAULT_COINJOIN_DENOMS_GOAL), 40);
    BOOST_CHECK_EQUAL(CoinJoin::GetRebalanceHealthyCount(DEFAULT_COINJOIN_DENOMS_GOAL), 25);
    BOOST_CHECK_EQUAL(CoinJoin::GetRebalanceSurplusCount(DEFAULT_COINJOIN_DENOMS_GOAL), 60);
    // The refill count never drops below the critical count, so the smallest goal still keeps a
    // payment digit's worth of every denomination
    BOOST_CHECK_EQUAL(CoinJoin::GetRebalanceRefillCount(MIN_COINJOIN_DENOMS_GOAL), CoinJoin::REBALANCE_CRITICAL_COUNT);
    // Nor does it grow past a few payments' worth of coins with a high goal
    BOOST_CHECK_EQUAL(CoinJoin::GetRebalanceRefillCount(1000), CoinJoin::REBALANCE_MAX_REFILL_COUNT);
    BOOST_CHECK_EQUAL(CoinJoin::GetRebalanceHealthyCount(1000), CoinJoin::REBALANCE_MAX_REFILL_COUNT);
    BOOST_CHECK_EQUAL(CoinJoin::GetRebalanceSurplusCount(1000), 1010);
    // A promotion always leaves at least the goal behind
    BOOST_CHECK_EQUAL(CoinJoin::GetRebalanceSurplusCount(MIN_COINJOIN_DENOMS_GOAL), MIN_COINJOIN_DENOMS_GOAL + CoinJoin::PROMOTION_RATIO);
}

BOOST_AUTO_TEST_CASE(conversion_remixed_only_below_target)
{
    // A conversion of a 1-DASH coin, or of ten 0.1-DASH coins into one, takes 1.00001 DASH of
    // fully-mixed value; its outputs are only mixed again if that leaves the wallet below target
    const int nOneDash{1 << 1};
    const CAmount nOneDashAmount{CoinJoin::DenominationToAmount(nOneDash)};
    BOOST_CHECK(CoinJoin::IsConversionRemixed(COIN, nOneDash));
    BOOST_CHECK(CoinJoin::IsConversionRemixed(0, nOneDash));
    BOOST_CHECK(CoinJoin::IsConversionRemixed(-nOneDashAmount + 1, nOneDash));
    BOOST_CHECK(!CoinJoin::IsConversionRemixed(-nOneDashAmount, nOneDash));
    BOOST_CHECK(!CoinJoin::IsConversionRemixed(-20 * COIN, nOneDash));
}

BOOST_AUTO_TEST_CASE(denom_rebalance_decision)
{
    const int goal = DEFAULT_COINJOIN_DENOMS_GOAL;
    const int surplus = CoinJoin::GetRebalanceSurplusCount(goal);

    // A nearly empty denomination is refilled from any larger coin, however few are left
    BOOST_CHECK(TestShouldDemote(1, CoinJoin::REBALANCE_CRITICAL_COUNT - 1, goal));
    BOOST_CHECK(!TestShouldDemote(1, CoinJoin::REBALANCE_CRITICAL_COUNT, goal));

    // Below the refill count only a well-stocked larger denomination gives up a coin
    BOOST_CHECK(TestShouldDemote(goal / 2 + 1, 39, goal));
    BOOST_CHECK(!TestShouldDemote(goal / 2, 39, goal));
    BOOST_CHECK(!TestShouldDemote(goal / 2 + 1, 40, goal));

    // The largest denomination holds the remainder of the balance, so it refills the next one
    // down however few coins it has
    BOOST_CHECK(TestShouldDemote(1, 39, goal, /*largerIsLargest=*/true));
    BOOST_CHECK(!TestShouldDemote(1, 40, goal, /*largerIsLargest=*/true));

    // A high goal keeps the refill count: the largest denomination is not split while the next
    // one down has plenty, and a larger denomination above the refill count still refills
    BOOST_CHECK(!TestShouldDemote(20, 300, 1000, /*largerIsLargest=*/true));
    BOOST_CHECK(TestShouldDemote(300, 39, 1000));

    // Promotion happens only out of a surplus, never because the larger denomination is short
    BOOST_CHECK(!TestShouldPromote(surplus - 1, 0, goal));
    BOOST_CHECK(TestShouldPromote(surplus, 0, goal));
    BOOST_CHECK(TestShouldPromote(surplus, surplus - 1, goal));
    BOOST_CHECK(!TestShouldPromote(surplus, surplus, goal));
    BOOST_CHECK(TestShouldPromote(surplus, 5 * surplus, goal, /*largerIsLargest=*/true));
    BOOST_CHECK(!TestShouldPromote(surplus - 1, 0, goal, /*largerIsLargest=*/true));
}

BOOST_AUTO_TEST_CASE(rebalance_never_immediately_reverses)
{
    // A conversion must never leave the wallet in a state where the opposite conversion fires,
    // otherwise the wallet keeps paying for 10:1 and 1:10 conversions that undo each other.
    // Counts above the surplus are included so both promotion bounds are covered as well.
    const int ratio = CoinJoin::PROMOTION_RATIO;
    for (int goal = MIN_COINJOIN_DENOMS_GOAL; goal <= 200; ++goal) {
        const int max_count = CoinJoin::GetRebalanceSurplusCount(goal) + 2 * ratio;
        for (bool largest : {false, true}) {
            for (int smaller = 0; smaller <= max_count; ++smaller) {
                for (int larger = 0; larger <= max_count; ++larger) {
                    if (TestShouldPromote(smaller, larger, goal, largest) &&
                        TestShouldDemote(larger + 1, smaller - ratio, goal, largest)) {
                        BOOST_ERROR(strprintf("goal %d: promoting %d/%d is undone by a demotion", goal, smaller, larger));
                    }
                    if (TestShouldDemote(larger, smaller, goal, largest) &&
                        TestShouldPromote(smaller + ratio, larger - 1, goal, largest)) {
                        BOOST_ERROR(strprintf("goal %d: demoting %d/%d is undone by a promotion", goal, larger, smaller));
                    }
                }
            }
        }
    }
}

// Build an entry of a given shape; only the input/output counts matter for classification
static CCoinJoinEntry MakeEntry(size_t nInputs, size_t nOutputs)
{
    CCoinJoinEntry entry;
    entry.vecTxDSIn.resize(nInputs);
    entry.vecTxOut.resize(nOutputs);
    return entry;
}

BOOST_AUTO_TEST_CASE(entry_mix_shape_classification)
{
    using CoinJoin::MixShape;
    constexpr size_t R = CoinJoin::PROMOTION_RATIO;

    // Standard entries mix at the session denomination on both sides
    BOOST_CHECK(MakeEntry(3, 3).GetMixShape() == MixShape::STANDARD);
    BOOST_CHECK(MakeEntry(1, 1).GetMixShape() == MixShape::STANDARD);
    BOOST_CHECK(MakeEntry(9, 9).GetMixShape() == MixShape::STANDARD);
    BOOST_CHECK(MakeEntry(3, 3).IsStandardMixingEntry());

    BOOST_CHECK(MakeEntry(R, 1).GetMixShape() == MixShape::PROMOTION);
    BOOST_CHECK(MakeEntry(1, R).GetMixShape() == MixShape::DEMOTION);
    BOOST_CHECK(!MakeEntry(R, 1).IsStandardMixingEntry());
    BOOST_CHECK(!MakeEntry(1, R).IsStandardMixingEntry());

    // An empty entry occupies neither side - it must not pass as a standard mixer, or it
    // could take a participant slot while providing no cover at all
    BOOST_CHECK(MakeEntry(0, 0).GetMixShape() == MixShape::UNKNOWN);
    BOOST_CHECK(!MakeEntry(0, 0).IsStandardMixingEntry());
    BOOST_CHECK(MakeEntry(R, 0).GetMixShape() == MixShape::UNKNOWN);
    BOOST_CHECK(MakeEntry(0, R).GetMixShape() == MixShape::UNKNOWN);

    // Ratios that are neither balanced nor a valid promotion/demotion
    BOOST_CHECK(MakeEntry(9, 1).GetMixShape() == MixShape::UNKNOWN);
    BOOST_CHECK(MakeEntry(1, 9).GetMixShape() == MixShape::UNKNOWN);
    BOOST_CHECK(MakeEntry(R + 1, 1).GetMixShape() == MixShape::UNKNOWN);
    BOOST_CHECK(MakeEntry(R, 2).GetMixShape() == MixShape::UNKNOWN);
}

BOOST_AUTO_TEST_CASE(mix_side_counts_invariant)
{
    using CoinJoin::MixShape;
    using CoinJoin::MixSideCounts;

    // Each side of the session denomination must be occupied by nobody or by at least two
    // participants; exactly one is the only forbidden count. Standard entries occupy both
    // sides, promotions only the input side, demotions only the output side.
    const auto sides = [](std::initializer_list<MixShape> shapes) {
        MixSideCounts counts;
        for (const auto shape : shapes) counts.Add(shape);
        return counts;
    };

    // Allowed compositions
    BOOST_CHECK(sides({MixShape::STANDARD, MixShape::STANDARD, MixShape::STANDARD}).IsCovered());
    BOOST_CHECK(sides({MixShape::STANDARD, MixShape::STANDARD, MixShape::PROMOTION}).IsCovered());
    BOOST_CHECK(sides({MixShape::STANDARD, MixShape::STANDARD, MixShape::DEMOTION}).IsCovered());
    // Rebalancers can cover each other without any 1:1 mixer present
    BOOST_CHECK(sides({MixShape::PROMOTION, MixShape::PROMOTION}).IsCovered());
    BOOST_CHECK(sides({MixShape::DEMOTION, MixShape::DEMOTION}).IsCovered());
    BOOST_CHECK(sides({MixShape::PROMOTION, MixShape::PROMOTION, MixShape::DEMOTION, MixShape::DEMOTION}).IsCovered());
    // An empty session is trivially covered
    BOOST_CHECK(sides({}).IsCovered());

    // Forbidden: the lone promoter is the only participant with session-denom inputs, so its
    // ten inputs would be identifiable as a group on-chain
    BOOST_CHECK(!sides({MixShape::PROMOTION}).IsCovered());
    BOOST_CHECK(!sides({MixShape::PROMOTION, MixShape::DEMOTION, MixShape::DEMOTION}).IsCovered());
    // Mirror image: the lone demoter is the only one receiving session-denom outputs
    BOOST_CHECK(!sides({MixShape::DEMOTION}).IsCovered());
    BOOST_CHECK(!sides({MixShape::DEMOTION, MixShape::PROMOTION, MixShape::PROMOTION}).IsCovered());
    // A single standard mixer alone is uncovered on both sides
    BOOST_CHECK(!sides({MixShape::STANDARD}).IsCovered());
    // One standard mixer plus one promoter leaves the output side with a lone occupant
    BOOST_CHECK(!sides({MixShape::STANDARD, MixShape::PROMOTION}).IsCovered());

    // Entries that occupy no side never count toward coverage
    const auto unknown_only = sides({MixShape::UNKNOWN, MixShape::UNKNOWN});
    BOOST_CHECK_EQUAL(unknown_only.inputs, 0);
    BOOST_CHECK_EQUAL(unknown_only.outputs, 0);
}

BOOST_AUTO_TEST_CASE(dsa_rebalance_flag_version_gated_serialization)
{
    // The dsa flags field is only serialized between peers at or above
    // COINJOIN_REBALANCE_VERSION; the wire format for older peers must be unchanged
    CMutableTransaction txCollateral;
    txCollateral.vin.emplace_back(COutPoint(Txid::FromUint256(uint256::ONE), 0));
    txCollateral.vout.emplace_back(CoinJoin::GetCollateralAmount(), P2PKHScript(0x01));

    const CCoinJoinAccept dsaPlain(1 << 2, txCollateral);
    const CCoinJoinAccept dsaPromotion(1 << 2, txCollateral, CCoinJoinAccept::FLAG_PROMOTION);
    const CCoinJoinAccept dsaDemotion(1 << 2, txCollateral, CCoinJoinAccept::FLAG_DEMOTION);

    BOOST_CHECK(!dsaPlain.IsRebalance());
    BOOST_CHECK(dsaPromotion.IsPromotion() && !dsaPromotion.IsDemotion() && dsaPromotion.IsRebalance());
    BOOST_CHECK(dsaDemotion.IsDemotion() && !dsaDemotion.IsPromotion() && dsaDemotion.IsRebalance());

    // A participant mixes in exactly one direction
    BOOST_CHECK(dsaPlain.HasValidFlags());
    BOOST_CHECK(dsaPromotion.HasValidFlags());
    BOOST_CHECK(dsaDemotion.HasValidFlags());
    const CCoinJoinAccept dsaBoth(1 << 2, txCollateral,
                                  CCoinJoinAccept::FLAG_PROMOTION | CCoinJoinAccept::FLAG_DEMOTION);
    BOOST_CHECK(!dsaBoth.HasValidFlags());

    const auto old_peer{ProtocolSerParams::Network(COINJOIN_REBALANCE_VERSION - 1)};
    const auto new_peer{ProtocolSerParams::Network(COINJOIN_REBALANCE_VERSION)};

    // Old-version stream: the flags are silently dropped and the encoding matches a
    // flag-less dsa byte for byte
    {
        DataStream ssPlain;
        ssPlain << old_peer(dsaPlain);
        DataStream ssRebalance;
        ssRebalance << old_peer(dsaPromotion);
        BOOST_CHECK(std::equal(ssPlain.begin(), ssPlain.end(), ssRebalance.begin(), ssRebalance.end()));

        CCoinJoinAccept dsaDecoded;
        ssRebalance >> old_peer(dsaDecoded);
        BOOST_CHECK_EQUAL(dsaDecoded.nDenom, dsaPromotion.nDenom);
        BOOST_CHECK(!dsaDecoded.IsRebalance());
    }

    // New-version stream: each direction round-trips distinctly
    for (const auto& dsa : {dsaPromotion, dsaDemotion}) {
        DataStream ss;
        ss << new_peer(dsa);
        CCoinJoinAccept dsaDecoded;
        ss >> new_peer(dsaDecoded);
        BOOST_CHECK_EQUAL(dsaDecoded.nDenom, dsa.nDenom);
        BOOST_CHECK_EQUAL(dsaDecoded.IsPromotion(), dsa.IsPromotion());
        BOOST_CHECK_EQUAL(dsaDecoded.IsDemotion(), dsa.IsDemotion());
    }

    // New-version encoding is exactly one byte longer than the legacy encoding
    {
        DataStream ssOld;
        ssOld << old_peer(dsaPlain);
        DataStream ssNew;
        ssNew << new_peer(dsaPlain);
        BOOST_CHECK_EQUAL(ssNew.size(), ssOld.size() + 1);
    }
}

BOOST_AUTO_TEST_CASE(honest_session_always_covers_both_sides)
{
    using CoinJoin::MixShape;
    using CoinJoin::MixSideCounts;

    // Whatever mix of rebalancers joins, a session holding the minimum number of 1:1 mixers
    // covers both sides, so the invariant never rejects an ordinary session
    const int nMin = CoinJoin::GetMinPoolParticipants();
    BOOST_CHECK(nMin >= 2);

    for (int nPromoters = 0; nPromoters <= CoinJoin::GetMaxPoolParticipants() - nMin; ++nPromoters) {
        MixSideCounts counts;
        for (int i = 0; i < nMin; ++i) counts.Add(MixShape::STANDARD);
        for (int i = 0; i < nPromoters; ++i) counts.Add(MixShape::PROMOTION);
        BOOST_CHECK(counts.IsCovered());
    }
}

BOOST_FIXTURE_TEST_CASE(collateral_has_one_input_and_one_output, TestChain100Setup)
{
    FillableSigningProvider provider;
    BOOST_REQUIRE(provider.AddKey(coinbaseKey));
    const CScript p2pkh{GetScriptForDestination(PKHash(coinbaseKey.GetPubKey()))};
    // The first coinbase output is mature at this height, one more block matures the second
    CreateAndProcessBlock({}, GetScriptForRawPubKey(coinbaseKey.GetPubKey()));

    // Each one pays the collateral fee from mature coinbase outputs and passes every other check
    const auto make_collateral = [&](size_t inputs, size_t outputs) {
        CMutableTransaction tx;
        CAmount value_in{0};
        for (size_t i = 0; i < inputs; ++i) {
            tx.vin.emplace_back(COutPoint{m_coinbase_txns[i]->GetHash(), 0});
            value_in += m_coinbase_txns[i]->vout[0].nValue;
        }
        const CAmount value_out{value_in - CoinJoin::GetCollateralAmount()};
        for (size_t i = 0; i < outputs; ++i) {
            tx.vout.emplace_back(i == 0 ? value_out - static_cast<CAmount>(outputs - 1) * COIN : COIN, p2pkh);
        }
        for (size_t i = 0; i < inputs; ++i) {
            SignatureData sigdata;
            BOOST_REQUIRE(SignSignature(provider, *m_coinbase_txns[i], tx, i, SIGHASH_ALL, sigdata));
        }
        return CTransaction{tx};
    };
    const auto is_valid = [&](const CTransaction& tx) {
        return CoinJoin::IsCollateralValid(*m_node.chainman, *m_node.isman, *m_node.mempool, tx);
    };

    BOOST_CHECK(is_valid(make_collateral(1, 1)));
    BOOST_CHECK(!is_valid(make_collateral(2, 1)));
    BOOST_CHECK(!is_valid(make_collateral(1, 2)));
}
BOOST_AUTO_TEST_SUITE_END()
