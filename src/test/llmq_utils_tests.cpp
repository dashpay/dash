// Copyright (c) 2025 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <test/util/bls.h>
#include <test/util/llmq_tests.h>
#include <test/util/masternode.h>
#include <test/util/setup_common.h>

#include <addresstype.h>
#include <arith_uint256.h>
#include <bls/bls.h>
#include <bls/bls_worker.h>
#include <bls/scheme.h>
#include <chain.h>
#include <chainparams.h>
#include <checkqueue.h>
#include <coins.h>
#include <consensus/amount.h>
#include <consensus/merkle.h>
#include <consensus/params.h>
#include <dbwrapper.h>
#include <evo/cbtx.h>
#include <evo/deterministicmns.h>
#include <evo/dmn_types.h>
#include <evo/dmnstate.h>
#include <evo/evochainstate.h>
#include <evo/evodb.h>
#include <evo/netinfo.h>
#include <evo/providertx.h>
#include <evo/specialtx.h>
#include <evo/types.h>
#include <gsl/pointers.h>
#include <hash.h>
#include <key.h>
#include <llmq/commitment.h>
#include <llmq/context.h>
#include <llmq/net_signing.h>
#include <llmq/params.h>
#include <llmq/quorums.h>
#include <llmq/signhash.h>
#include <llmq/signing.h>
#include <llmq/signing_shares.h>
#include <llmq/snapshot.h>
#include <llmq/types.h>
#include <llmq/utils.h>
#include <messagesigner.h>
#include <net_types.h>
#include <node/blockstorage.h>
#include <node/miner.h>
#include <pow.h>
#include <pqmn/keys.h>
#include <pqmn/signing.h>
#include <primitives/block.h>
#include <primitives/transaction.h>
#include <pubkey.h>
#include <random.h>
#include <script/script.h>
#include <script/solver.h>
#include <serialize.h>
#include <span.h>
#include <streams.h>
#include <sync.h>
#include <tinyformat.h>
#include <uint256.h>
#include <util/check.h>
#include <util/fs.h>
#include <util/helpers.h>
#include <util/signalinterrupt.h>
#include <util/strencodings.h>
#include <util/time.h>
#include <util/vector.h>
#include <validation.h>
#include <warnings.h>

#include <boost/test/unit_test.hpp>

#include <algorithm>
#include <array>
#include <atomic>
#include <deque>
#include <functional>
#include <initializer_list>
#include <ios>
#include <limits>
#include <map>
#include <memory>
#include <optional>
#include <ranges>
#include <set>
#include <stdint.h>
#include <stdlib.h>
#include <tuple>
#include <utility>
#include <variant>
#include <vector>

using namespace llmq;
using namespace llmq::testutils;

BOOST_FIXTURE_TEST_SUITE(llmq_utils_tests, BasicTestingSetup)

BOOST_FIXTURE_TEST_CASE(platform_recovered_sigs_preserve_each_message, TestingSetup)
{
    auto& sigman = *m_node.llmq_ctx->sigman;
    const auto type = Params().GetConsensus().llmqTypePlatform;
    const auto id = GetTestQuorumHash(1);
    const auto quorum = GetTestQuorumHash(2);
    CBLSSecretKey key;
    key.MakeNewKey();
    const auto make_sig = [&](uint32_t message) {
        const auto msg = GetTestQuorumHash(message);
        return std::make_shared<const CRecoveredSig>(type, quorum, id, msg,
                                                     key.Sign(SignHash(type, quorum, id, msg).Get()));
    };
    const auto current = make_sig(4);
    const auto earlier = make_sig(3);
    BOOST_CHECK(sigman.ProcessRecoveredSig(current));
    BOOST_CHECK(!sigman.HasRecoveredSigForSigning(type, id, earlier->getMsgHash()));
    BOOST_CHECK(sigman.ProcessRecoveredSig(earlier));
    BOOST_CHECK(!sigman.ProcessRecoveredSig(current));
    for (const auto& sig : {current, earlier}) {
        CRecoveredSig stored;
        BOOST_REQUIRE(sigman.GetRecoveredSig(type, id, sig->getMsgHash(), stored));
        BOOST_CHECK(stored.GetHash() == sig->GetHash());
        BOOST_CHECK(sigman.HasRecoveredSigForSigning(type, id, sig->getMsgHash()));
    }
}

BOOST_AUTO_TEST_CASE(platform_recovered_sigs_persistence_and_expiry)
{
    const auto type = Params().GetConsensus().llmqTypePlatform;
    const auto id = GetTestQuorumHash(1);
    const auto quorum = GetTestQuorumHash(2);
    CBLSSecretKey key;
    key.MakeNewKey();
    const auto make_sig = [&](uint32_t message) {
        const auto msg = GetTestQuorumHash(message);
        return CRecoveredSig(type, quorum, id, msg, key.Sign(SignHash(type, quorum, id, msg).Get()));
    };
    const auto first = make_sig(3);
    const auto second = make_sig(4);
    const auto path = m_args.GetDataDirBase() / "platform_sigs";
    const int64_t now = GetTime();
    {
        CRecoveredSigsDb db(Params().GetConsensus().llmqTypePlatform, {.path = path, .wipe = true});
        SetMockTime(now);
        db.WriteRecoveredSig(first);
        SetMockTime(now + 100);
        db.WriteRecoveredSig(second);
    }
    {
        CRecoveredSigsDb db(Params().GetConsensus().llmqTypePlatform, {.path = path});
        for (const auto* sig : {&first, &second}) {
            CRecoveredSig stored;
            BOOST_REQUIRE(db.GetRecoveredSig(type, id, sig->getMsgHash(), stored));
            BOOST_CHECK(stored.GetHash() == sig->GetHash());
            BOOST_REQUIRE(db.GetRecoveredSigByHash(sig->GetHash(), stored));
            BOOST_CHECK(stored.GetHash() == sig->GetHash());
            BOOST_CHECK(db.HasRecoveredSigForHash(sig->GetHash()));
            BOOST_CHECK(db.HasRecoveredSigForSession(sig->buildSignHash().Get()));
        }
        SetMockTime(now + 151);
        db.CleanupOldRecoveredSigs(100);
        CRecoveredSig stored;
        BOOST_CHECK(!db.GetRecoveredSig(type, id, first.getMsgHash(), stored));
        BOOST_CHECK(!db.GetRecoveredSigByHash(first.GetHash(), stored));
        BOOST_CHECK(!db.HasRecoveredSig(type, id, first.getMsgHash()));
        BOOST_CHECK(!db.HasRecoveredSigForHash(first.GetHash()));
        BOOST_CHECK(!db.HasRecoveredSigForSession(first.buildSignHash().Get()));
        BOOST_REQUIRE(db.GetRecoveredSig(type, id, second.getMsgHash(), stored));
        BOOST_CHECK(stored.GetHash() == second.GetHash());
        SetMockTime(now + 201);
        db.CleanupOldRecoveredSigs(100);
        BOOST_CHECK(!db.GetRecoveredSig(type, id, second.getMsgHash(), stored));
        BOOST_CHECK(!db.HasRecoveredSigForHash(second.GetHash()));
        BOOST_CHECK(!db.HasRecoveredSigForSession(second.buildSignHash().Get()));
    }
    SetMockTime(0);
}

BOOST_AUTO_TEST_CASE(truncated_recovered_sig_markers_expire_after_reopen)
{
    const auto type = Params().GetConsensus().llmqTypeChainLocks;
    const auto id = GetTestQuorumHash(1);
    const auto quorum = GetTestQuorumHash(2);
    const auto msg = GetTestQuorumHash(3);
    CBLSSecretKey key;
    key.MakeNewKey();
    const CRecoveredSig sig{type, quorum, id, msg, key.Sign(SignHash{type, quorum, id, msg}.Get())};
    const auto path = m_args.GetDataDirBase() / "truncated_sigs";
    const auto now = GetTime();
    SetMockTime(now);
    {
        CRecoveredSigsDb db(Params().GetConsensus().llmqTypePlatform, {.path = path, .wipe = true});
        db.WriteRecoveredSig(sig);
        db.TruncateRecoveredSig(type, id);
        BOOST_CHECK(!db.HasRecoveredSigForId(type, id));
        BOOST_CHECK(db.HasRecoveredSigForHash(sig.GetHash()));
        BOOST_CHECK(db.HasRecoveredSigForSession(sig.buildSignHash().Get()));
    }
    {
        auto legacy_reader = util::MakeDbWrapper({.path = path / "llmq" / "recsigdb"});
        std::pair<Consensus::LLMQType, uint256> owner;
        BOOST_REQUIRE(legacy_reader->Read(std::make_pair(std::string("rs_h"), sig.GetHash()), owner));
        BOOST_CHECK(owner == std::make_pair(type, id));
        BOOST_CHECK(legacy_reader->Exists(std::make_pair(std::string("rs_s"), sig.buildSignHash().Get())));
    }
    {
        CRecoveredSigsDb db(Params().GetConsensus().llmqTypePlatform, {.path = path});
        BOOST_CHECK(db.HasRecoveredSigForHash(sig.GetHash()));
        BOOST_CHECK(db.HasRecoveredSigForSession(sig.buildSignHash().Get()));
        SetMockTime(now + 99);
        db.CleanupOldRecoveredSigs(100);
        BOOST_CHECK(db.HasRecoveredSigForHash(sig.GetHash()));
        BOOST_CHECK(db.HasRecoveredSigForSession(sig.buildSignHash().Get()));
        SetMockTime(now + 101);
        db.CleanupOldRecoveredSigs(100);
        BOOST_CHECK(!db.HasRecoveredSigForHash(sig.GetHash()));
        BOOST_CHECK(!db.HasRecoveredSigForSession(sig.buildSignHash().Get()));
    }
    {
        CRecoveredSigsDb db(Params().GetConsensus().llmqTypePlatform, {.path = path});
        BOOST_CHECK(!db.HasRecoveredSigForHash(sig.GetHash()));
        BOOST_CHECK(!db.HasRecoveredSigForSession(sig.buildSignHash().Get()));
    }
    SetMockTime(0);
}

BOOST_AUTO_TEST_CASE(recovered_sig_reinsertion_survives_stale_expiry)
{
    const auto type = Params().GetConsensus().llmqTypeChainLocks;
    const auto id = GetTestQuorumHash(1);
    const auto quorum = GetTestQuorumHash(2);
    CBLSSecretKey key;
    key.MakeNewKey();
    const auto make_sig = [&](uint32_t message) {
        const auto msg = GetTestQuorumHash(message);
        return CRecoveredSig{type, quorum, id, msg, key.Sign(SignHash{type, quorum, id, msg}.Get())};
    };
    const auto now = GetTime();
    for (const bool same_message : {false, true}) {
        const auto first = make_sig(3);
        const auto second = make_sig(same_message ? 3 : 4);
        const auto path = m_args.GetDataDirBase() / (same_message ? "refreshed_sigs" : "reinserted_sigs");
        {
            CRecoveredSigsDb db(Params().GetConsensus().llmqTypePlatform, {.path = path, .wipe = true});
            SetMockTime(now);
            db.WriteRecoveredSig(first);
            db.TruncateRecoveredSig(type, id);
            SetMockTime(now + 60);
            db.WriteRecoveredSig(second);
        }
        {
            CRecoveredSigsDb db(Params().GetConsensus().llmqTypePlatform, {.path = path});
            SetMockTime(now + 101);
            db.CleanupOldRecoveredSigs(100);
            CRecoveredSig stored;
            BOOST_REQUIRE(db.GetRecoveredSigById(type, id, stored));
            BOOST_CHECK(stored.GetHash() == second.GetHash());
            BOOST_CHECK(db.HasRecoveredSigForHash(second.GetHash()));
            BOOST_CHECK(db.HasRecoveredSigForSession(second.buildSignHash().Get()));
            if (!same_message) {
                BOOST_CHECK(!db.HasRecoveredSigForHash(first.GetHash()));
                BOOST_CHECK(!db.HasRecoveredSigForSession(first.buildSignHash().Get()));
            }
            SetMockTime(now + 161);
            db.CleanupOldRecoveredSigs(100);
            BOOST_CHECK(!db.HasRecoveredSigForId(type, id));
            BOOST_CHECK(!db.HasRecoveredSigForHash(second.GetHash()));
            BOOST_CHECK(!db.HasRecoveredSigForSession(second.buildSignHash().Get()));
        }
    }
    SetMockTime(0);
}

BOOST_AUTO_TEST_CASE(legacy_recovered_sig_markers_migrate_with_bounded_grace)
{
    const auto type = Params().GetConsensus().llmqTypeChainLocks;
    const auto path = m_args.GetDataDirBase() / "legacy_markers";
    const auto db_path = path / "llmq" / "recsigdb";
    const auto now = GetTime();
    // Serialized legacy index records can outlive both the signature and its old rs_t entry.
    {
        auto legacy = util::MakeDbWrapper({.path = db_path, .wipe = true});
        CDBBatch batch{*legacy};
        for (uint32_t i = 1; i <= 3; ++i) {
            const auto hash = GetTestQuorumHash(i);
            batch.Write(std::make_pair(std::string("rs_h"), hash), std::make_pair(type, hash));
            batch.Write(std::make_pair(std::string("rs_s"), hash), uint8_t{1});
        }
        BOOST_REQUIRE(legacy->WriteBatch(batch));
    }
    {
        CRecoveredSigsDb db(Params().GetConsensus().llmqTypePlatform, {.path = path});
        SetMockTime(now);
        db.CleanupOldRecoveredSigs(100);
        for (uint32_t i = 1; i <= 3; ++i) {
            BOOST_CHECK(db.HasRecoveredSigForHash(GetTestQuorumHash(i)));
            BOOST_CHECK(db.HasRecoveredSigForSession(GetTestQuorumHash(i)));
        }
        SetMockTime(now + 101);
        db.CleanupOldRecoveredSigs(100);
        for (uint32_t i = 1; i <= 3; ++i) {
            BOOST_CHECK(!db.HasRecoveredSigForHash(GetTestQuorumHash(i)));
            BOOST_CHECK(!db.HasRecoveredSigForSession(GetTestQuorumHash(i)));
        }
    }
    // A later legacy writer must be adopted again, even after an earlier sweep completed.
    const auto later = GetTestQuorumHash(2000);
    {
        auto legacy = util::MakeDbWrapper({.path = db_path});
        legacy->Write(std::make_pair(std::string("rs_h"), later), std::make_pair(type, later));
        legacy->Write(std::make_pair(std::string("rs_s"), later), uint8_t{1});
    }
    {
        CRecoveredSigsDb db(Params().GetConsensus().llmqTypePlatform, {.path = path});
        SetMockTime(now + 300);
        db.CleanupOldRecoveredSigs(100);
        BOOST_CHECK(db.HasRecoveredSigForHash(later));
        BOOST_CHECK(db.HasRecoveredSigForSession(later));
        SetMockTime(now + 401);
        db.CleanupOldRecoveredSigs(100);
        BOOST_CHECK(!db.HasRecoveredSigForHash(later));
        BOOST_CHECK(!db.HasRecoveredSigForSession(later));
    }
    SetMockTime(0);
}

static CSigSesAnn MakeSigSesAnn(uint32_t session_id, uint32_t nonce, Consensus::LLMQType llmq_type = Consensus::LLMQType::LLMQ_50_60)
{
    return CSigSesAnn{session_id, llmq_type, GetTestQuorumHash(1), GetTestQuorumHash(2), GetTestQuorumHash(nonce)};
}

static CSigShare MakeSigShare(uint32_t nonce, Consensus::LLMQType llmq_type = Consensus::LLMQType::LLMQ_50_60)
{
    CSigShare sig_share{llmq_type, GetTestQuorumHash(1), GetTestQuorumHash(2), GetTestQuorumHash(nonce), 1, CBLSLazySignature{}};
    sig_share.UpdateKey();
    return sig_share;
}

BOOST_AUTO_TEST_CASE(sig_ses_ann_respects_session_limit_but_allows_refresh)
{
    CSigSharesNodeState node_state;

    const CSigSesAnn ann1{MakeSigSesAnn(1, 1)};
    const CSigSesAnn ann2{MakeSigSesAnn(2, 2)};
    const CSigSesAnn ann3{MakeSigSesAnn(3, 3)};
    constexpr size_t max_sessions{2};

    BOOST_CHECK(node_state.CanCreateSessionFromAnn(ann1, max_sessions));
    node_state.GetOrCreateSessionFromAnn(ann1);
    BOOST_CHECK_EQUAL(node_state.GetSessionCount(), 1U);
    BOOST_CHECK_EQUAL(node_state.GetAnnouncementSessionCount(Consensus::LLMQType::LLMQ_50_60), 1U);

    BOOST_CHECK(node_state.CanCreateSessionFromAnn(ann2, max_sessions));
    node_state.GetOrCreateSessionFromAnn(ann2);
    BOOST_CHECK_EQUAL(node_state.GetSessionCount(), max_sessions);
    BOOST_CHECK_EQUAL(node_state.GetAnnouncementSessionCount(Consensus::LLMQType::LLMQ_50_60), max_sessions);

    BOOST_CHECK(!node_state.CanCreateSessionFromAnn(ann3, max_sessions));

    const CSigSesAnn ann1_refresh{4, Consensus::LLMQType::LLMQ_50_60, ann1.getQuorumHash(), ann1.getId(), ann1.getMsgHash()};
    BOOST_CHECK(node_state.CanCreateSessionFromAnn(ann1_refresh, max_sessions));
    node_state.GetOrCreateSessionFromAnn(ann1_refresh);
    BOOST_CHECK_EQUAL(node_state.GetSessionCount(), max_sessions);
    BOOST_CHECK_EQUAL(node_state.GetAnnouncementSessionCount(Consensus::LLMQType::LLMQ_50_60), max_sessions);
}

BOOST_AUTO_TEST_CASE(sig_ses_ann_limit_ignores_send_only_sessions)
{
    CSigSharesNodeState node_state;

    constexpr size_t max_sessions{1};
    const CSigShare sig_share{MakeSigShare(1)};
    const CSigSesAnn ann{MakeSigSesAnn(1, 2)};

    node_state.GetOrCreateSessionFromShare(sig_share);
    BOOST_CHECK_EQUAL(node_state.GetSessionCount(Consensus::LLMQType::LLMQ_50_60), 1U);
    BOOST_CHECK_EQUAL(node_state.GetAnnouncementSessionCount(Consensus::LLMQType::LLMQ_50_60), 0U);

    BOOST_CHECK(node_state.CanCreateSessionFromAnn(ann, max_sessions));
    node_state.GetOrCreateSessionFromAnn(ann);
    BOOST_CHECK_EQUAL(node_state.GetSessionCount(Consensus::LLMQType::LLMQ_50_60), 2U);
    BOOST_CHECK_EQUAL(node_state.GetAnnouncementSessionCount(Consensus::LLMQType::LLMQ_50_60), 1U);
}

BOOST_AUTO_TEST_CASE(sig_ses_ann_limit_is_per_llmq_type)
{
    CSigSharesNodeState node_state;

    constexpr size_t max_sessions{1};
    const CSigSesAnn ann1{MakeSigSesAnn(1, 1)};
    const CSigSesAnn ann2{MakeSigSesAnn(2, 2)};
    const CSigSesAnn other_type_ann{MakeSigSesAnn(3, 3, Consensus::LLMQType::LLMQ_400_60)};

    BOOST_CHECK(node_state.CanCreateSessionFromAnn(ann1, max_sessions));
    node_state.GetOrCreateSessionFromAnn(ann1);
    BOOST_CHECK_EQUAL(node_state.GetSessionCount(), 1U);
    BOOST_CHECK_EQUAL(node_state.GetSessionCount(Consensus::LLMQType::LLMQ_50_60), 1U);

    BOOST_CHECK(!node_state.CanCreateSessionFromAnn(ann2, max_sessions));
    BOOST_CHECK(node_state.CanCreateSessionFromAnn(other_type_ann, max_sessions));
    node_state.GetOrCreateSessionFromAnn(other_type_ann);
    BOOST_CHECK_EQUAL(node_state.GetSessionCount(), 2U);
    BOOST_CHECK_EQUAL(node_state.GetSessionCount(Consensus::LLMQType::LLMQ_400_60), 1U);
}

BOOST_AUTO_TEST_CASE(sig_share_map_size_tracks_mutations)
{
    SigShareMap<CSigShare> sig_share_map;
    const CSigShare sig_share1{MakeSigShare(1)};
    const CSigShare sig_share2{MakeSigShare(2)};

    BOOST_CHECK(sig_share_map.Add(sig_share1.GetKey(), sig_share1));
    BOOST_CHECK(!sig_share_map.Add(sig_share1.GetKey(), sig_share1));
    BOOST_CHECK(sig_share_map.Add(sig_share2.GetKey(), sig_share2));
    BOOST_CHECK_EQUAL(sig_share_map.Size(), 2U);

    sig_share_map.Erase(sig_share1.GetKey());
    sig_share_map.Erase(sig_share1.GetKey());
    BOOST_CHECK_EQUAL(sig_share_map.Size(), 1U);

    sig_share_map.EraseAllForSignHash(sig_share2.GetSignHash());
    sig_share_map.EraseAllForSignHash(sig_share2.GetSignHash());
    BOOST_CHECK_EQUAL(sig_share_map.Size(), 0U);
    BOOST_CHECK(sig_share_map.Empty());

    BOOST_CHECK(sig_share_map.Add(sig_share1.GetKey(), sig_share1));
    BOOST_CHECK(sig_share_map.Add(sig_share2.GetKey(), sig_share2));
    sig_share_map.EraseIf([&](const SigShareKey& k, const CSigShare&) { return k == sig_share1.GetKey(); });
    BOOST_CHECK_EQUAL(sig_share_map.Size(), 1U);

    sig_share_map.Clear();
    BOOST_CHECK_EQUAL(sig_share_map.Size(), 0U);
}

BOOST_AUTO_TEST_CASE(sig_share_map_bucket_erase_updates_size)
{
    SigShareMap<CSigShare> sig_share_map;
    const auto sign_hash = MakeSigShare(1).GetSignHash();

    for (uint16_t member = 0; member < 5; ++member) {
        CSigShare s{Consensus::LLMQType::LLMQ_50_60, GetTestQuorumHash(1), GetTestQuorumHash(2), GetTestQuorumHash(1),
                    member, CBLSLazySignature{}};
        s.UpdateKey();
        BOOST_CHECK_EQUAL(s.GetSignHash(), sign_hash);
        BOOST_CHECK(sig_share_map.Add(s.GetKey(), s));
    }
    BOOST_CHECK_EQUAL(sig_share_map.Size(), 5U);

    sig_share_map.EraseAllForSignHash(sign_hash);
    BOOST_CHECK(sig_share_map.Empty());
}

BOOST_AUTO_TEST_CASE(pending_sig_shares_session_removal_updates_count)
{
    CSigSharesNodeState node_state;
    const CSigShare sig_share1{MakeSigShare(1)};
    const CSigShare sig_share2{MakeSigShare(2)};

    BOOST_CHECK(node_state.pendingIncomingSigShares.Add(sig_share1.GetKey(), sig_share1));
    BOOST_CHECK(node_state.pendingIncomingSigShares.Add(sig_share2.GetKey(), sig_share2));
    BOOST_CHECK_EQUAL(node_state.pendingIncomingSigShares.Size(), 2U);

    node_state.RemoveSession(sig_share1.GetSignHash());
    BOOST_CHECK_EQUAL(node_state.pendingIncomingSigShares.Size(), 1U);
    BOOST_CHECK(!node_state.pendingIncomingSigShares.Has(sig_share1.GetKey()));
    BOOST_CHECK(node_state.pendingIncomingSigShares.Has(sig_share2.GetKey()));

    // Removing the same session twice, or a session with no pending shares, is a no-op.
    node_state.RemoveSession(sig_share1.GetSignHash());
    node_state.RemoveSession(MakeSigShare(3).GetSignHash());
    BOOST_CHECK_EQUAL(node_state.pendingIncomingSigShares.Size(), 1U);
}

BOOST_AUTO_TEST_CASE(signing_session_activity_refreshes_on_new_shares_and_re_signs)
{
    SigningSessionTable table;
    const uint256 sign_hash{MakeSigShare(1).GetSignHash()};

    table.OnReSigned(sign_hash, 100);
    BOOST_CHECK(table.CollectTimedOut(1000, 60).empty());
    BOOST_CHECK(table.SignHashes().empty());

    table.OnAnnounced(sign_hash, 100);
    table.OnAnnounced(sign_hash, 150);
    BOOST_CHECK(table.CollectTimedOut(159, 60).empty());
    BOOST_CHECK(table.CollectTimedOut(160, 60) == std::vector{sign_hash});

    table.OnShareAdded(sign_hash, 150);
    BOOST_CHECK(table.CollectTimedOut(160, 60).empty());
    BOOST_CHECK(table.CollectTimedOut(210, 60) == std::vector{sign_hash});

    table.OnReSigned(sign_hash, 200);
    BOOST_CHECK(table.CollectTimedOut(259, 60).empty());
    BOOST_CHECK(table.CollectTimedOut(260, 60) == std::vector{sign_hash});

    table.Erase(sign_hash);
    BOOST_CHECK(table.CollectTimedOut(260, 60).empty());
}

BOOST_AUTO_TEST_CASE(own_sig_share_is_not_kept_for_a_finished_session)
{
    SigningSessionTable table;
    const CSigShare sig_share{MakeSigShare(1)};
    const uint256 sign_hash{sig_share.GetSignHash()};

    BOOST_CHECK(!table.SetOwnShare(sign_hash, CSignedSession{sig_share, nullptr}));
    BOOST_CHECK(table.OwnShares().empty());

    table.OnShareAdded(sign_hash, 100);
    BOOST_CHECK(table.SetOwnShare(sign_hash, CSignedSession{sig_share, nullptr}));
    BOOST_REQUIRE(!table.OwnShares().empty());

    // Signing again restarts the push.
    table.OwnShares().front().attempt = 3;
    BOOST_CHECK(table.SetOwnShare(sign_hash, CSignedSession{sig_share, nullptr}));
    BOOST_CHECK_EQUAL(table.OwnShares().front().attempt, 0);

    table.Erase(sign_hash);
    BOOST_CHECK(table.OwnShares().empty());
    BOOST_CHECK(!table.SetOwnShare(sign_hash, CSignedSession{sig_share, nullptr}));
}

BOOST_AUTO_TEST_CASE(sig_share_batch_verifier_judges_each_sender_by_its_own_share)
{
    const CSigShare sig_share{MakeSigShare(1)};

    CBLSSecretKey sk_share;
    sk_share.MakeNewKey();
    const CBLSPublicKey pk_share{sk_share.GetPublicKey()};
    const CBLSSignature valid_sig{sk_share.Sign(sig_share.GetSignHash())};

    CBLSSecretKey sk_forger;
    sk_forger.MakeNewKey();
    const CBLSSignature forged_sig{sk_forger.Sign(sig_share.GetSignHash())};

    // Two wrong shares whose errors cancel out: (valid + forged) + (valid - forged) == 2 * valid
    CBLSSignature plus_error_sig{valid_sig};
    plus_error_sig.AggregateInsecure(forged_sig);
    CBLSSignature minus_error_sig{valid_sig};
    minus_error_sig.SubInsecure(forged_sig);

    constexpr NodeId honest{1};
    constexpr NodeId attacker{2};
    constexpr NodeId other_honest{3};
    constexpr NodeId other_attacker{4};

    struct Push {
        NodeId from;
        CBLSSignature sig;
    };
    const std::vector<std::pair<std::vector<Push>, std::set<NodeId>>> cases{
        // Honest share first: the forged copy of the same key must still be checked, not shadowed.
        {{{honest, valid_sig}, {attacker, forged_sig}}, {attacker}},
        // Forged share first: the honest sender must be judged by its own share, not the attacker's.
        {{{attacker, forged_sig}, {honest, valid_sig}}, {attacker}},
        // The same valid share relayed by two peers is not misbehavior.
        {{{honest, valid_sig}, {other_honest, valid_sig}}, {}},
        // Complementary errors from two peers must not pass as one valid aggregate.
        {{{attacker, plus_error_sig}, {other_attacker, minus_error_sig}}, {attacker, other_attacker}},
    };

    for (const auto& [pushes, expected_bad_sources] : cases) {
        SigShareBatchVerifier verifier(/*_secureVerification=*/false, /*_perMessageFallback=*/true);
        for (const auto& push : pushes) {
            PushSigShareToBatchVerifier(verifier, push.from, sig_share, push.sig, pk_share);
        }
        verifier.Verify();
        BOOST_CHECK(verifier.badSources == expected_bad_sources);
    }
}

BOOST_AUTO_TEST_CASE(bls_check_runs_under_the_scheme_it_was_given)
{
    // ConnectBlock builds commitment checks with the block's scheme, and
    // CCheckQueue runs them on other threads.
    CCheckQueue<utils::BlsCheck> queue{/*batch_size=*/1, /*worker_threads_num=*/2};
    const uint256 msg_hash{GetRandHash()};
    std::vector<CBLSSecretKey> sks(3);
    std::vector<CBLSPublicKey> pks;
    for (auto& sk : sks) {
        sk.MakeNewKey();
        pks.push_back(sk.GetPublicKey());
    }
    for (const BLSScheme signed_scheme : {BLSScheme::Legacy, BLSScheme::Basic}) {
        const BLSScheme other_scheme{signed_scheme == BLSScheme::Legacy ? BLSScheme::Basic : BLSScheme::Legacy};
        std::vector<CBLSSignature> sigs;
        sigs.reserve(sks.size());
        for (const auto& sk : sks) {
            sigs.push_back(SignBLS(sk, msg_hash, signed_scheme));
        }
        const CBLSSignature members_sig{AggregateSecureBLS(sigs, pks, msg_hash, signed_scheme)};
        const auto build = [&](BLSScheme scheme) {
            std::vector<utils::BlsCheck> checks;
            checks.emplace_back(sigs[0], std::vector<CBLSPublicKey>{pks[0]}, msg_hash, "quorum sig", scheme);
            checks.emplace_back(members_sig, pks, msg_hash, "members sig", scheme);
            return checks;
        };
        const auto run = [&](std::vector<utils::BlsCheck> checks) {
            CCheckQueueControl<utils::BlsCheck> control{&queue};
            control.Add(std::move(checks));
            return control.Wait();
        };
        BOOST_CHECK(run(build(signed_scheme)));
        // One at a time, so neither check's rejection masks the other's
        for (const auto& check : build(other_scheme)) {
            BOOST_CHECK(!run({check}));
        }
    }
}

BOOST_AUTO_TEST_CASE(batched_sig_shares_rejects_oversized_inner_vector)
{
    DataStream stream{};
    stream << VARINT(uint32_t{1});
    WriteCompactSize(stream, MAX_MSGS_TOTAL_BATCHED_SIGS + 1);

    CBatchedSigShares batched_sig_shares;
    BOOST_CHECK_THROW(stream >> batched_sig_shares, std::ios_base::failure);
    BOOST_CHECK(batched_sig_shares.sigShares.empty());
}

BOOST_AUTO_TEST_CASE(batched_sig_shares_accepts_max_inner_vector)
{
    CBatchedSigShares batched;
    batched.sessionId = 1;
    batched.sigShares.resize(MAX_MSGS_TOTAL_BATCHED_SIGS); // exactly the cap must be accepted

    DataStream stream{};
    stream << batched;

    CBatchedSigShares roundtripped;
    BOOST_CHECK_NO_THROW(stream >> roundtripped);
    BOOST_CHECK_EQUAL(roundtripped.sigShares.size(), MAX_MSGS_TOTAL_BATCHED_SIGS);
}

static CBatchedSigShares MakeBatch(uint32_t session_id, size_t share_count)
{
    CBatchedSigShares batch;
    batch.sessionId = session_id;
    batch.sigShares.resize(share_count); // default pairs are enough to exercise the count invariant
    return batch;
}

// Exercise the production QBSIGSHARES decoder directly: the outer batch count is
// bounded regardless of the inner contents. Every batch here is empty, so the
// aggregate running-total guard never fires; only the outer-count guard can
// reject the stream, which keeps this case a genuine test of that guard rather
// than an end-of-stream artifact.
BOOST_AUTO_TEST_CASE(qbsigshares_rejects_oversized_batch_count)
{
    std::vector<CBatchedSigShares> msgs(MAX_MSGS_TOTAL_BATCHED_SIGS + 1); // count over cap, 0 inner shares each

    DataStream stream{};
    stream << msgs;

    BOOST_CHECK_THROW(UnserializeBatchedSigShares(stream, BLSCurve::Bls12_381), std::ios_base::failure);
}

// The regression this targets: each batch is individually within the per-batch
// LIMITED_VECTOR cap, but their running aggregate exceeds MAX_MSGS_TOTAL_BATCHED_SIGS,
// so the decoder must abort mid-stream rather than accept the cross product.
BOOST_AUTO_TEST_CASE(qbsigshares_rejects_oversized_aggregate_total)
{
    std::vector<CBatchedSigShares> msgs;
    msgs.push_back(MakeBatch(1, 300));
    msgs.push_back(MakeBatch(2, 200)); // 300 + 200 = 500 > 400, though each batch is <= the cap

    DataStream stream{};
    stream << msgs;

    BOOST_CHECK_THROW(UnserializeBatchedSigShares(stream, BLSCurve::Bls12_381), std::ios_base::failure);
}

// Batches whose aggregate is exactly at the cap must be accepted and decoded intact.
BOOST_AUTO_TEST_CASE(qbsigshares_accepts_aggregate_at_cap)
{
    std::vector<CBatchedSigShares> msgs;
    msgs.push_back(MakeBatch(1, 200));
    msgs.push_back(MakeBatch(2, MAX_MSGS_TOTAL_BATCHED_SIGS - 200)); // aggregate == cap

    DataStream stream{};
    stream << msgs;

    std::vector<CBatchedSigShares> decoded;
    BOOST_CHECK_NO_THROW(decoded = UnserializeBatchedSigShares(stream, BLSCurve::Bls12_381));
    BOOST_CHECK_EQUAL(decoded.size(), 2U);
    BOOST_CHECK_EQUAL(decoded[0].sigShares.size(), 200U);
    BOOST_CHECK_EQUAL(decoded[1].sigShares.size(), MAX_MSGS_TOTAL_BATCHED_SIGS - 200);
}

//! A signature of the curve over a hash, of a fresh key
static CBLSSignature SignOnCurve(BLSCurve curve, const uint256& hash)
{
    CBLSSecretKey key;
    key.MakeNewKey(curve);
    return key.Sign(hash);
}

BOOST_AUTO_TEST_CASE(signing_messages_take_the_size_of_their_type_curve)
{
    const uint256 quorum_hash{GetTestQuorumHash(1)}, id{GetTestQuorumHash(2)}, msg_hash{GetTestQuorumHash(3)};
    // Type, curve, and the sizes of a signature share, a recovered signature, a batch of two shares in its message
    const std::vector<std::tuple<Consensus::LLMQType, BLSCurve, size_t, size_t, size_t>> cases{
        {Consensus::LLMQType::LLMQ_TEST, BLSCurve::Bls12_381, 195, 193, 199},
        {Consensus::LLMQType::LLMQ_TEST_BLS24, BLSCurve::Bls24_509, 163, 161, 135},
        // A type the chain does not have is read by its number all the same
        {Consensus::LLMQType::LLMQ_DEVNET_BLS24, BLSCurve::Bls24_509, 163, 161, 135},
    };
    for (const auto& [type, curve, share_size, rec_sig_size, batch_size] : cases) {
        const CBLSSignature sig{SignOnCurve(curve, SignHash(type, quorum_hash, id, msg_hash).Get())};
        CBLSLazySignature lazy_sig;
        lazy_sig.Set(sig);
        const CSigShare share{type, quorum_hash, id, msg_hash, /*_quorumMember=*/7, lazy_sig};
        DataStream share_bytes{};
        share_bytes << share;
        BOOST_CHECK_EQUAL(share_bytes.size(), share_size);
        CSigShare share_read;
        share_bytes >> share_read;
        BOOST_CHECK(share_bytes.empty());
        BOOST_CHECK(share_read.sigShare.Get() == sig);
        BOOST_CHECK_EQUAL(share_read.getQuorumMember(), 7);

        const CRecoveredSig rec_sig{type, quorum_hash, id, msg_hash, sig};
        DataStream rec_sig_bytes{};
        rec_sig_bytes << rec_sig;
        BOOST_CHECK_EQUAL(rec_sig_bytes.size(), rec_sig_size);
        // The fields, then the signature in the encoding of its curve
        DataStream expected{};
        expected << type << quorum_hash << id << msg_hash;
        expected.write(MakeByteSpan(sig.ToByteVector(BLSSchemeOf(curve))));
        BOOST_CHECK(std::ranges::equal(rec_sig_bytes, expected));
        CRecoveredSig rec_sig_read;
        rec_sig_bytes >> rec_sig_read;
        BOOST_CHECK(rec_sig_bytes.empty());
        BOOST_CHECK(rec_sig_read.sig.Get() == sig);
        BOOST_CHECK(rec_sig_read.GetHash() == rec_sig.GetHash());

        CBatchedSigShares batch;
        batch.curve = curve;
        batch.sessionId = 1;
        batch.sigShares.emplace_back(0, lazy_sig);
        batch.sigShares.emplace_back(2, lazy_sig);
        DataStream batch_bytes{};
        batch_bytes << std::vector<CBatchedSigShares>{batch};
        BOOST_CHECK_EQUAL(batch_bytes.size(), batch_size);
        DataStream other_curve_bytes{batch_bytes};
        const auto batches{UnserializeBatchedSigShares(batch_bytes, curve)};
        BOOST_CHECK(batch_bytes.empty());
        BOOST_REQUIRE_EQUAL(batches.size(), 1U);
        BOOST_CHECK(batches[0].curve == curve);
        BOOST_REQUIRE_EQUAL(batches[0].sigShares.size(), 2U);
        BOOST_CHECK_EQUAL(batches[0].sigShares[1].first, 2);
        BOOST_CHECK(batches[0].sigShares[1].second.Get() == sig);
        // The message of the other curve cannot carry them: its shares are of another size
        const BLSCurve other{curve == BLSCurve::Bls24_509 ? BLSCurve::Bls12_381 : BLSCurve::Bls24_509};
        bool read_as_other{false};
        try {
            const auto misread{UnserializeBatchedSigShares(other_curve_bytes, other)};
            read_as_other = other_curve_bytes.empty() && misread.at(0).sigShares.at(1).second.Get() == sig;
        } catch (const std::ios_base::failure&) {
        }
        BOOST_CHECK(!read_as_other);
    }
}

BOOST_AUTO_TEST_CASE(recovered_sigs_of_both_curves_are_stored_under_their_type)
{
    const uint256 quorum_hash{GetTestQuorumHash(1)}, id{GetTestQuorumHash(2)}, msg_hash{GetTestQuorumHash(3)};
    const auto make = [&](Consensus::LLMQType type, BLSCurve curve) {
        return CRecoveredSig{type, quorum_hash, id, msg_hash,
                             SignOnCurve(curve, SignHash(type, quorum_hash, id, msg_hash).Get())};
    };
    const CRecoveredSig bls12{make(Consensus::LLMQType::LLMQ_TEST, BLSCurve::Bls12_381)};
    const CRecoveredSig bls24{make(Consensus::LLMQType::LLMQ_TEST_BLS24, BLSCurve::Bls24_509)};
    // A type the chain does not have (devnet's) is stored and read back by its number
    const CRecoveredSig absent{make(Consensus::LLMQType::LLMQ_DEVNET_BLS24, BLSCurve::Bls24_509)};
    BOOST_REQUIRE(!Params().GetLLMQ(absent.getLlmqType()).has_value());
    // A record of a BLS12-381 type is what it was before there were two curves: the fields and the basic encoding
    DataStream bls12_record{};
    bls12_record << bls12.getLlmqType() << quorum_hash << id << msg_hash;
    bls12_record.write(MakeByteSpan(bls12.sig.Get().ToByteVector(BLSScheme::Basic)));

    const auto path = m_args.GetDataDirBase() / "recsigs_of_both_curves";
    const std::vector<const CRecoveredSig*> rec_sigs{&bls12, &bls24, &absent};
    {
        CRecoveredSigsDb db(Params().GetConsensus().llmqTypePlatform, {.path = path, .wipe = true});
        for (const auto* rec_sig : rec_sigs) {
            db.WriteRecoveredSig(*rec_sig);
        }
    }
    {
        auto raw = util::MakeDbWrapper({.path = path / "llmq" / "recsigdb"});
        const std::vector<std::pair<const CRecoveredSig*, size_t>> sizes{{&bls12, 193}, {&bls24, 161}, {&absent, 161}};
        for (const auto& [rec_sig, size] : sizes) {
            DataStream record{};
            BOOST_REQUIRE(raw->ReadDataStream(std::make_tuple(std::string("rs_r"), rec_sig->getLlmqType(), id), record));
            BOOST_CHECK_EQUAL(record.size(), size);
            if (rec_sig == &bls12) BOOST_CHECK(std::ranges::equal(record, bls12_record));
        }
    }
    CRecoveredSigsDb db(Params().GetConsensus().llmqTypePlatform, {.path = path});
    for (const auto* rec_sig : rec_sigs) {
        CRecoveredSig stored;
        BOOST_REQUIRE(db.GetRecoveredSig(rec_sig->getLlmqType(), id, msg_hash, stored));
        BOOST_CHECK(stored.GetHash() == rec_sig->GetHash());
        BOOST_CHECK(stored.sig.Get() == rec_sig->sig.Get());
        BOOST_REQUIRE(db.GetRecoveredSigByHash(rec_sig->GetHash(), stored));
        BOOST_CHECK(stored.GetHash() == rec_sig->GetHash());
    }
}

BOOST_AUTO_TEST_CASE(deterministic_outbound_connection_test)
{
    // Test deterministic behavior
    // DeterministicOutboundConnection returns one of the two input hashes based on a deterministic calculation
    uint256 proTxHash1 = GetTestQuorumHash(1);
    uint256 proTxHash2 = GetTestQuorumHash(2);

    // Same inputs should produce same output
    uint256 conn1a = llmq::utils::DeterministicOutboundConnection(proTxHash1, proTxHash2);
    uint256 conn1b = llmq::utils::DeterministicOutboundConnection(proTxHash1, proTxHash2);
    BOOST_CHECK(conn1a == conn1b);
    // Result should be one of the input hashes
    BOOST_CHECK(conn1a == proTxHash1 || conn1a == proTxHash2);

    // Swapped inputs should produce the same result (commutative)
    // The function deterministically selects which node initiates the connection
    uint256 conn2 = llmq::utils::DeterministicOutboundConnection(proTxHash2, proTxHash1);
    BOOST_CHECK(conn1a == conn2);

    // The result should consistently be the same node regardless of order
    BOOST_CHECK(llmq::utils::DeterministicOutboundConnection(proTxHash1, proTxHash2) ==
                llmq::utils::DeterministicOutboundConnection(proTxHash2, proTxHash1));
}

BOOST_AUTO_TEST_CASE(deterministic_outbound_connection_edge_cases_test)
{
    // Test with null hashes
    uint256 nullHash;
    uint256 validHash = GetTestQuorumHash(1);

    // DeterministicOutboundConnection returns one of the input hashes
    uint256 conn1 = llmq::utils::DeterministicOutboundConnection(nullHash, validHash);
    uint256 conn2 = llmq::utils::DeterministicOutboundConnection(validHash, nullHash);
    uint256 conn3 = llmq::utils::DeterministicOutboundConnection(nullHash, nullHash);

    // With null and valid hash, should return one of them
    BOOST_CHECK(conn1 == nullHash || conn1 == validHash);
    BOOST_CHECK(conn2 == nullHash || conn2 == validHash);
    // Since the function is order-independent, conn1 and conn2 should be the same
    BOOST_CHECK(conn1 == conn2);

    // With two null hashes, should return null
    BOOST_CHECK(conn3 == nullHash);

    // Test with same source and destination
    uint256 sameHash = GetTestQuorumHash(42);
    uint256 connSame = llmq::utils::DeterministicOutboundConnection(sameHash, sameHash);
    // Should return the same hash
    BOOST_CHECK(connSame == sameHash);
    BOOST_CHECK(!connSame.IsNull());
}

BOOST_AUTO_TEST_CASE(a_quorum_is_replaced_by_newer_quorums_of_its_own_index)
{
    CBLSWorker bls_worker;
    std::deque<CBlockIndex> bases;
    const auto make_quorum = [&](const Consensus::LLMQParams& params, int16_t quorum_index, int base_height) {
        bases.emplace_back().nHeight = base_height;
        auto qc = std::make_unique<CFinalCommitment>(params, uint256{});
        qc->quorumIndex = quorum_index;
        return std::make_shared<const CQuorum>(params, bls_worker, std::move(qc), &bases.back(), uint256{},
                                               Span<CDeterministicMNCPtr>{});
    };
    using Positions = std::vector<std::pair<int16_t, int>>;
    const auto replaced = [&](const Consensus::LLMQParams& params, int16_t quorum_index, int base_height,
                              const Positions& newest) {
        std::vector<CQuorumCPtr> quorums;
        for (const auto& [index, height] : newest) {
            quorums.push_back(make_quorum(params, index, height));
        }
        return IsQuorumReplaced(*make_quorum(params, quorum_index, base_height), quorums);
    };

    const auto& rotated = GetLLMQParams(Consensus::LLMQType::LLMQ_TEST_DIP0024);
    BOOST_REQUIRE(rotated.useRotation);
    BOOST_REQUIRE_EQUAL(rotated.max_cycles(rotated.keepOldConnections), 2);

    const Positions two_cycles{{0, 200}, {1, 201}, {0, 176}, {1, 177}};
    BOOST_CHECK(replaced(rotated, 1, 153, two_cycles));
    BOOST_CHECK(replaced(rotated, 0, 152, two_cycles));
    BOOST_CHECK(!replaced(rotated, 1, 177, two_cycles));
    BOOST_CHECK(!replaced(rotated, 0, 176, two_cycles));
    BOOST_CHECK(!replaced(rotated, 1, 201, two_cycles));

    // Index 0 stopped forming quorums: its last ones fill the scan, and it keeps signing with base 72.
    const Positions index_0_stalled{{0, 72}, {1, 193}, {0, 48}, {1, 169}};
    BOOST_CHECK(replaced(rotated, 1, 97, index_0_stalled));
    BOOST_CHECK(!replaced(rotated, 1, 169, index_0_stalled));
    BOOST_CHECK(!replaced(rotated, 0, 72, index_0_stalled));
    BOOST_CHECK(!replaced(rotated, 0, 48, index_0_stalled));
    BOOST_CHECK(replaced(rotated, 0, 24, index_0_stalled));

    const auto& plain = GetLLMQParams(Consensus::LLMQType::LLMQ_TEST);
    BOOST_REQUIRE(!plain.useRotation);
    BOOST_REQUIRE_EQUAL(plain.keepOldConnections, 3);
    BOOST_CHECK(replaced(plain, 0, 0, {{0, 72}, {0, 48}, {0, 24}}));
    BOOST_CHECK(!replaced(plain, 0, 24, {{0, 72}, {0, 48}, {0, 24}}));
    BOOST_CHECK(!replaced(plain, 0, 0, {{0, 48}, {0, 24}}));
}

BOOST_AUTO_TEST_CASE(legacy_quarter_walk_pinned)
{
    using Positions = std::vector<std::vector<size_t>>;
    const auto walk = [](size_t list_size, size_t quorums, size_t quarter, const std::vector<size_t>& used,
                         const std::set<size_t>& rejected) {
        return llmq::utils::WalkLegacyQuarters(list_size, quorums, quarter, used,
                                               [&](size_t, size_t pos) { return rejected.count(pos) == 0; });
    };

    // (a) no skips
    auto res = walk(6, 2, 2, {0, 0}, {});
    BOOST_REQUIRE(res.has_value());
    BOOST_CHECK(res->quarters == (Positions{{0, 1}, {2, 3}}));
    BOOST_CHECK(res->skip_list.empty());
    BOOST_CHECK(llmq::utils::ReplayLegacyQuarters(5, 3, 2, {}) == (Positions{{0, 1}, {2, 3}, {4, 0}}));

    // (b) first skip at position 0 leaves firstSkippedIndex at 0, so the second entry stays absolute
    // and becomes the new base; the third is relative to that base
    res = walk(8, 1, 4, {0}, {0, 2, 5});
    BOOST_REQUIRE(res.has_value());
    BOOST_CHECK(res->quarters == (Positions{{1, 3, 4, 6}}));
    BOOST_CHECK((res->skip_list == std::vector<int>{0, 2, 3}));
    // the decoder has the same first_entry_index == 0 quirk and reproduces the positions
    BOOST_CHECK(llmq::utils::ReplayLegacyQuarters(8, 1, 4, res->skip_list) == res->quarters);

    // (c) the builder stops early once no unused candidate is left, the replay pads by wrapping
    res = walk(5, 2, 3, {0, 3}, {});
    BOOST_REQUIRE(res.has_value());
    BOOST_CHECK(res->quarters == (Positions{{0, 1, 2}, {3, 4}}));
    BOOST_CHECK(res->skip_list.empty());
    BOOST_CHECK(llmq::utils::ReplayLegacyQuarters(5, 2, 3, res->skip_list) == (Positions{{0, 1, 2}, {3, 4, 0}}));

    // a full pass without progress gives up
    BOOST_CHECK(!walk(3, 1, 2, {0}, {0, 1, 2}).has_value());

    // (d) serialized snapshot holding (b)'s skip list
    llmq::CQuorumSnapshot snapshot{{true, false, true, true, false, false, false, true},
                                   SnapshotSkipMode::MODE_SKIPPING_ENTRIES, {0, 2, 3}};
    DataStream ss{};
    ss << snapshot;
    BOOST_CHECK_EQUAL(HexStr(ss), "01000000" "08" "8d" "03" "00000000" "02000000" "03000000");
}

namespace {
using Positions = std::vector<std::vector<size_t>>;

// can_add that rejects positions already used by the index (and records additions) or failing for index 0
struct StepWalkFixture {
    std::vector<std::vector<bool>> used;
    std::set<size_t> failing_for_index0;

    StepWalkFixture(size_t list_size, size_t quorums) : used(quorums, std::vector<bool>(list_size, false)) {}

    bool CanAdd(size_t i, size_t pos)
    {
        if (used[i][pos] || (i == 0 && failing_for_index0.count(pos) != 0)) return false;
        used[i][pos] = true;
        return true;
    }
    std::optional<llmq::utils::QuarterWalkResult> Walk(size_t list_size, size_t quorums, size_t quarter)
    {
        return llmq::utils::WalkNewQuarters(list_size, quorums, quarter,
                                            [this](size_t i, size_t pos) { return CanAdd(i, pos); });
    }
};
} // namespace

BOOST_AUTO_TEST_CASE(quarter_walk_roundtrip_exhaustive)
{
    for (size_t list_size = 0; list_size <= 5; ++list_size) {
        for (size_t quorums = 1; quorums <= 3; ++quorums) {
            for (size_t quarter = 1; quarter <= 2; ++quarter) {
                const size_t used_combos = size_t{1} << (list_size * quorums);
                for (size_t used_mask = 0; used_mask < used_combos; ++used_mask) {
                    for (size_t fail_mask = 0; fail_mask < (size_t{1} << list_size); ++fail_mask) {
                        StepWalkFixture fx(list_size, quorums);
                        for (size_t i = 0; i < quorums; ++i) {
                            for (size_t p = 0; p < list_size; ++p) {
                                fx.used[i][p] = (used_mask >> (i * list_size + p)) & 1;
                            }
                        }
                        for (size_t p = 0; p < list_size; ++p) {
                            if ((fail_mask >> p) & 1) fx.failing_for_index0.insert(p);
                        }
                        const auto walk = fx.Walk(list_size, quorums, quarter);
                        BOOST_REQUIRE(walk.has_value());
                        const auto replayed = llmq::utils::ReplayNewQuarters(list_size, quorums, quarter, walk->skip_list);
                        BOOST_REQUIRE(replayed.has_value());
                        BOOST_CHECK(*replayed == walk->quarters);
                        BOOST_CHECK_LE(walk->skip_list.size(), 2 * list_size * quorums);
                        BOOST_REQUIRE_EQUAL(walk->quarters.size(), quorums);
                        for (size_t i = 0; i < quorums; ++i) {
                            const auto& q = walk->quarters[i];
                            BOOST_CHECK_LE(q.size(), quarter);
                            BOOST_CHECK_EQUAL(std::set<size_t>(q.begin(), q.end()).size(), q.size());
                            if (q.size() < quarter) {
                                for (size_t p = 0; p < list_size; ++p) {
                                    // fx.used now includes the additions
                                    BOOST_CHECK(fx.used[i][p] || (i == 0 && fx.failing_for_index0.count(p) != 0));
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

BOOST_AUTO_TEST_CASE(quarter_walk_collision_case)
{
    // the legacy encoding records skips [0] for both of these
    StepWalkFixture index1_has_0(1, 2);
    index1_has_0.used[1][0] = true;
    const auto a = index1_has_0.Walk(1, 2, 1);
    BOOST_REQUIRE(a.has_value());
    BOOST_CHECK(a->quarters == (Positions{{0}, {}}));

    StepWalkFixture index0_has_0(1, 2);
    index0_has_0.used[0][0] = true;
    const auto b = index0_has_0.Walk(1, 2, 1);
    BOOST_REQUIRE(b.has_value());
    BOOST_CHECK(b->quarters == (Positions{{}, {0}}));

    BOOST_CHECK(a->skip_list != b->skip_list);
    BOOST_CHECK(llmq::utils::ReplayNewQuarters(1, 2, 1, a->skip_list) == a->quarters);
    BOOST_CHECK(llmq::utils::ReplayNewQuarters(1, 2, 1, b->skip_list) == b->quarters);
}

BOOST_AUTO_TEST_CASE(quarter_walk_addmn_failure_short)
{
    StepWalkFixture fx(5, 1);
    fx.failing_for_index0 = {1, 2, 3};
    const auto walk = fx.Walk(5, 1, 3);
    BOOST_REQUIRE(walk.has_value());
    BOOST_CHECK(walk->quarters == (Positions{{0, 4}}));
    BOOST_CHECK(llmq::utils::ReplayNewQuarters(5, 1, 3, walk->skip_list) == walk->quarters);
}

BOOST_AUTO_TEST_CASE(quarter_walk_empty_list)
{
    StepWalkFixture fx(0, 3);
    const auto walk = fx.Walk(0, 3, 2);
    BOOST_REQUIRE(walk.has_value());
    BOOST_CHECK(walk->quarters == (Positions{{}, {}, {}}));
    BOOST_CHECK(walk->skip_list.empty());
    BOOST_CHECK(llmq::utils::ReplayNewQuarters(0, 3, 2, {}) == walk->quarters);
}

BOOST_AUTO_TEST_CASE(quarter_walk_replay_rejects_malformed)
{
    const auto replay = [](const std::vector<int>& skips) {
        return llmq::utils::ReplayNewQuarters(4, 2, 2, skips);
    };
    BOOST_CHECK(!replay({-1}).has_value());
    BOOST_CHECK(!replay({0, 0}).has_value());
    BOOST_CHECK(!replay({3, -1}).has_value());
    BOOST_CHECK(!replay({0, std::numeric_limits<int>::max(), 1}).has_value());

    // a valid list with one extra trailing entry is not fully consumed
    BOOST_CHECK(replay({1}).has_value());
    BOOST_CHECK(!replay({1, 1, 1, 1, 1, 1, 1, 1, 1, 1}).has_value());
    StepWalkFixture fx(4, 2);
    fx.failing_for_index0 = {1};
    const auto walk = fx.Walk(4, 2, 2);
    BOOST_REQUIRE(walk.has_value());
    BOOST_REQUIRE(!walk->skip_list.empty());
    BOOST_CHECK(llmq::utils::ReplayNewQuarters(4, 2, 2, walk->skip_list).has_value());
    auto extended = walk->skip_list;
    extended.push_back(1000); // a skip step the walk never reaches
    BOOST_CHECK(!llmq::utils::ReplayNewQuarters(4, 2, 2, extended).has_value());

    // wrapping around within one quarter would repeat a position, which the walk never does
    BOOST_CHECK(!llmq::utils::ReplayNewQuarters(2, 1, 3, {}).has_value());
    BOOST_CHECK(!llmq::utils::ReplayNewQuarters(3, 1, 3, std::vector<int>{1}).has_value());
    BOOST_CHECK(llmq::utils::ReplayNewQuarters(2, 1, 2, {}) == (Positions{{0, 1}}));
}

BOOST_AUTO_TEST_CASE(quarter_walk_snapshot_roundtrip)
{
    const auto check = [](StepWalkFixture& fx, size_t list_size, size_t quorums, size_t quarter) {
        const auto walk = fx.Walk(list_size, quorums, quarter);
        BOOST_REQUIRE(walk.has_value());
        BOOST_REQUIRE(!walk->skip_list.empty());
        llmq::CQuorumSnapshot snapshot{std::vector<bool>(list_size, true), SnapshotSkipMode::MODE_SHORT_QUARTERS,
                                       walk->skip_list};
        DataStream ss{};
        ss << snapshot;
        llmq::CQuorumSnapshot decoded;
        ss >> decoded;
        BOOST_CHECK(decoded.mnSkipListMode == SnapshotSkipMode::MODE_SHORT_QUARTERS);
        const auto replayed = llmq::utils::ReplayNewQuarters(list_size, quorums, quarter, decoded.mnSkipList);
        BOOST_REQUIRE(replayed.has_value());
        BOOST_CHECK(*replayed == walk->quarters);
    };

    StepWalkFixture collision(1, 2);
    collision.used[0][0] = true;
    check(collision, 1, 2, 1);

    StepWalkFixture failure(5, 1);
    failure.failing_for_index0 = {1, 2, 3};
    check(failure, 5, 1, 3);
}

BOOST_AUTO_TEST_CASE(quarter_walk_legacy_skip_list)
{
    // Wherever the legacy walk fills every quarter, the step walk selects the same positions and
    // LegacySkipListForWalk gives the skip list the legacy walk stores, including after wrapping around the
    // list, where the legacy replay can rebuild something else
    size_t full{0};
    size_t lossy{0};
    for (size_t list_size = 1; list_size <= 5; ++list_size) {
        for (size_t quorums = 1; quorums <= 3; ++quorums) {
            for (size_t quarter = 1; quarter <= 2; ++quarter) {
                for (size_t used_mask = 0; used_mask < (size_t{1} << (list_size * quorums)); ++used_mask) {
                    StepWalkFixture fx(list_size, quorums);
                    std::vector<size_t> used_counts(quorums, 0);
                    for (size_t i = 0; i < quorums; ++i) {
                        for (size_t p = 0; p < list_size; ++p) {
                            fx.used[i][p] = (used_mask >> (i * list_size + p)) & 1;
                            used_counts[i] += fx.used[i][p];
                        }
                    }
                    StepWalkFixture legacy_fx{fx};
                    const auto legacy = llmq::utils::WalkLegacyQuarters(list_size, quorums, quarter, used_counts,
                                                                        [&](size_t i, size_t pos) { return legacy_fx.CanAdd(i, pos); });
                    if (!legacy || std::ranges::any_of(legacy->quarters, [&](const auto& q) { return q.size() < quarter; })) continue;
                    ++full;
                    const auto walk = fx.Walk(list_size, quorums, quarter);
                    BOOST_REQUIRE(walk.has_value());
                    BOOST_CHECK(walk->quarters == legacy->quarters);
                    BOOST_CHECK(llmq::utils::LegacySkipListForWalk(list_size, *walk) == legacy->skip_list);
                    if (llmq::utils::ReplayLegacyQuarters(list_size, quorums, quarter, legacy->skip_list) != legacy->quarters) ++lossy;
                }
            }
        }
    }
    BOOST_CHECK_GT(full, 0U);
    BOOST_CHECK_GT(lossy, 0U);

    // the smallest lossy case: the only skip is position 0 on the second pass, which the legacy replay
    // consumes on the first
    StepWalkFixture fx(3, 2);
    fx.used[1][0] = true;
    const auto walk = fx.Walk(3, 2, 2);
    BOOST_REQUIRE(walk.has_value());
    BOOST_CHECK(walk->quarters == (Positions{{0, 1}, {2, 1}}));
    const auto legacy_list = llmq::utils::LegacySkipListForWalk(3, *walk);
    BOOST_CHECK(legacy_list == std::vector<int>{0});
    BOOST_CHECK(llmq::utils::ReplayLegacyQuarters(3, 2, 2, legacy_list) == (Positions{{1, 2}, {0, 1}}));
}

namespace {
// Regtest chain with v19/v20 active from height 109 unless other activation heights are given
struct RotationChainSetup : public TestChainSetup {
    explicit RotationChainSetup(const std::vector<const char*>& activation = {"-testactivationheight=v19@109",
                                                                              "-testactivationheight=v20@109",
                                                                              "-testactivationheight=mn_rr@109"},
                                Consensus::LLMQType type = Consensus::LLMQType::LLMQ_TEST_DIP0024) :
        TestChainSetup(103, ChainType::REGTEST, Cat(std::vector<const char*>{"-dip3params=100:500"}, activation)),
        chainman(*Assert(m_node.chainman)),
        dmnman(*Assert(m_node.chainman)->ActiveEvo().dmnman),
        qsnapman(*Assert(m_node.chainman)->ActiveEvo().qsnapman),
        llmq_params(*Assert(Params().GetLLMQ(type))),
        utxos(BuildSimpleUtxoMap(m_coinbase_txns)),
        coinbase_pk(GetScriptForRawPubKey(coinbaseKey.GetPubKey()))
    {
        MineTo(110);
    }

    const CBlockIndex* Tip() const { return WITH_LOCK(::cs_main, return chainman.ActiveChain().Tip()); }

    void Mine(const std::vector<CMutableTransaction>& txs = {})
    {
        CreateAndProcessBlock(txs, coinbase_pk);
        dmnman.UpdatedBlockTip(Tip());
    }

    void MineTo(int height)
    {
        while (Tip()->nHeight < height)
            Mine();
    }

    CMutableTransaction RegisterTx(int port, CBLSSecretKey& operator_key)
    {
        CKey owner_key;
        return RegisterTx(port, operator_key, owner_key);
    }

    CMutableTransaction RegisterTx(int port, CBLSSecretKey& operator_key, CKey& owner_key)
    {
        return CreateProRegTx(chainman, utxos, port, GenerateRandomAddress(), coinbaseKey, owner_key, operator_key);
    }

    CMutableTransaction RevokeTx(const uint256& pro_tx_hash, const CBLSSecretKey& operator_key)
    {
        CProUpRevTx pro_tx;
        pro_tx.nVersion = ProTxVersionForNextBlock(chainman);
        pro_tx.proTxHash = pro_tx_hash;
        CMutableTransaction tx;
        tx.nVersion = 3;
        tx.nType = TRANSACTION_PROVIDER_UPDATE_REVOKE;
        const auto spent = FundTransaction(chainman, tx, utxos, coinbase_pk, 1 * COIN);
        pro_tx.inputsHash = CalcTxInputsHash(CTransaction(tx));
        pro_tx.sig = SignBLS(operator_key, ::SerializeSigHash(pro_tx), SchemeForNextBlock(chainman));
        SetTxPayload(tx, pro_tx);
        SignTransaction(tx, spent, coinbaseKey);
        return tx;
    }

    CMutableTransaction UpServTx(const uint256& pro_tx_hash, const CBLSSecretKey& operator_key, int port)
    {
        CProUpServTx pro_tx;
        pro_tx.nVersion = ProTxVersionForNextBlock(chainman);
        pro_tx.netInfo = NetInfoInterface::MakeNetInfo(pro_tx.nVersion);
        pro_tx.proTxHash = pro_tx_hash;
        BOOST_REQUIRE(pro_tx.netInfo->AddEntry(NetInfoPurpose::CORE_P2P, strprintf("1.1.1.1:%d", port)) ==
                      NetInfoStatus::Success);
        CMutableTransaction tx;
        tx.nVersion = 3;
        tx.nType = TRANSACTION_PROVIDER_UPDATE_SERVICE;
        const auto spent = FundTransaction(chainman, tx, utxos, coinbase_pk, 1 * COIN);
        pro_tx.inputsHash = CalcTxInputsHash(CTransaction(tx));
        pro_tx.sig = SignBLS(operator_key, ::SerializeSigHash(pro_tx), SchemeForNextBlock(chainman));
        SetTxPayload(tx, pro_tx);
        SignTransaction(tx, spent, coinbaseKey);
        return tx;
    }

    std::vector<std::array<llmq::utils::QuorumMembers, 4>> Quarters(int cycle_height)
    {
        const CBlockIndex* base = Assert(Tip()->GetAncestor(cycle_height));
        const CBlockIndex* work = Assert(base->GetAncestor(cycle_height - llmq::WORK_DIFF_DEPTH));
        // v20 modifier of a work block without a coinbase chainlock
        BOOST_REQUIRE(!GetNonNullCoinbaseChainlock(chainman.m_blockman, work, chainman.GetConsensus()).has_value());
        const uint256 modifier = ::SerializeHash(std::make_pair(llmq_params.type, work->GetBlockHash()));
        return llmq::utils::ComputeRotationQuarters(llmq_params, {dmnman, qsnapman, chainman, base}, work, cycle_height,
                                                    modifier, /*predicting=*/false);
    }

    size_t CountStoredSnapshots()
    {
        const std::string prefix{"llmq_S"};
        std::unique_ptr<CDBIterator> it(Assert(m_node.chainman)->ActiveEvo().evodb->GetRawDB().NewIterator());
        size_t count{0};
        for (it->Seek(prefix); it->Valid(); it->Next()) {
            std::pair<std::string, uint256> key;
            if (!it->GetKey(key) || key.first != prefix) break;
            ++count;
        }
        return count;
    }

    ChainstateManager& chainman;
    CDeterministicMNManager& dmnman;
    llmq::CQuorumSnapshotManager& qsnapman;
    const Consensus::LLMQParams llmq_params;
    SimpleUTXOMap utxos;
    const CScript coinbase_pk;
};

std::vector<uint256> ProTxHashes(const llmq::utils::QuorumMembers& members)
{
    std::vector<uint256> ret;
    for (const auto& dmn : members)
        ret.push_back(dmn->proTxHash);
    return ret;
}
} // namespace

BOOST_FIXTURE_TEST_CASE(rotation_builder_matches_rebuild, RotationChainSetup)
{
    // Two masternodes for quarters of one member each, first eligible at cycle 144: by its third cycle
    // every index has used both
    CBLSSecretKey op1, op2;
    Mine({RegisterTx(1, op1), RegisterTx(2, op2)});
    const int cycle{192};
    MineTo(cycle);

    const size_t quarter_size{static_cast<size_t>(llmq_params.size / 4)};
    const auto built = Quarters(cycle);
    BOOST_REQUIRE_EQUAL(built.size(), static_cast<size_t>(llmq_params.signingActiveQuorumCount));
    BOOST_REQUIRE(std::ranges::any_of(built, [&](const auto& q) { return q[3].size() < quarter_size; }));
    const auto snapshot = qsnapman.GetSnapshotForBlock(llmq_params.type, Tip()->GetAncestor(cycle));
    BOOST_REQUIRE(snapshot.has_value());
    BOOST_CHECK(snapshot->mnSkipListMode == SnapshotSkipMode::MODE_SHORT_QUARTERS);

    MineTo(cycle + llmq_params.dkgInterval);
    const auto next = Quarters(cycle + llmq_params.dkgInterval);
    BOOST_REQUIRE_EQUAL(next.size(), built.size());
    for (size_t i = 0; i < built.size(); ++i) {
        const auto expected = ProTxHashes(built[i][3]);
        const auto rebuilt = ProTxHashes(next[i][2]);
        BOOST_CHECK_EQUAL_COLLECTIONS(rebuilt.begin(), rebuilt.end(), expected.begin(), expected.end());
    }
}

namespace {
using CycleQuarters = std::vector<std::array<llmq::utils::QuorumMembers, 4>>;

// Mines to cycle and builds its quarters; no index may repeat a masternode, and the new quarters of the previous
// cycle, if built, must be rebuilt unchanged
void BuildAndCheckCycle(RotationChainSetup& setup, std::map<int, CycleQuarters>& built, int cycle)
{
    setup.MineTo(cycle);
    auto& quarters = built[cycle] = setup.Quarters(cycle);
    BOOST_REQUIRE_EQUAL(quarters.size(), static_cast<size_t>(setup.llmq_params.signingActiveQuorumCount));
    for (const auto& q : quarters) {
        std::vector<uint256> composition;
        for (const auto& quarter : q) {
            const auto hashes = ProTxHashes(quarter);
            composition.insert(composition.end(), hashes.begin(), hashes.end());
        }
        BOOST_CHECK_EQUAL(std::set<uint256>(composition.begin(), composition.end()).size(), composition.size());
    }
    if (const auto prev = built.find(cycle - setup.llmq_params.dkgInterval); prev != built.end()) {
        for (size_t i = 0; i < quarters.size(); ++i) {
            const auto expected = ProTxHashes(prev->second[i][3]);
            const auto rebuilt = ProTxHashes(quarters[i][2]);
            BOOST_CHECK_EQUAL_COLLECTIONS(rebuilt.begin(), rebuilt.end(), expected.begin(), expected.end());
        }
    }
}
} // namespace

BOOST_FIXTURE_TEST_CASE(rotation_candidate_conflicting_with_previous_member_is_skipped, RotationChainSetup)
{
    // Three masternodes for quarters of one member each: cycle 144 leaves the third unused. Before cycle 168's
    // work block, index 0's member moves to a new address and the unused one takes its former address. The
    // unused candidate is visited first at 168, but conflicts with the historical address of index 0's previous
    // member, so index 0 skips it, as the legacy walk did.
    std::map<uint256, std::pair<int, CBLSSecretKey>> mns;
    std::vector<CMutableTransaction> regs;
    for (const int port : {1, 2, 3}) {
        CBLSSecretKey op;
        regs.push_back(RegisterTx(port, op));
        mns.emplace(regs.back().GetHash(), std::make_pair(port, op));
    }
    Mine(regs);

    std::map<int, CycleQuarters> built;
    BuildAndCheckCycle(*this, built, 144);
    std::set<uint256> unused;
    for (const auto& [hash, _] : mns) {
        unused.insert(hash);
    }
    for (const auto& q : built[144]) {
        BOOST_REQUIRE_EQUAL(q[3].size(), 1U);
        unused.erase(q[3][0]->proTxHash);
    }
    BOOST_REQUIRE_EQUAL(unused.size(), 1U);
    const uint256 moved{built[144][0][3][0]->proTxHash};
    const uint256 newcomer{*unused.begin()};
    Mine({UpServTx(moved, mns.at(moved).second, 10)});
    Mine({UpServTx(newcomer, mns.at(newcomer).second, mns.at(moved).first)});

    BuildAndCheckCycle(*this, built, 168);
    BOOST_REQUIRE_EQUAL(built[168][0][3].size(), 1U);
    BOOST_CHECK(built[168][0][3][0]->proTxHash != newcomer);
    BuildAndCheckCycle(*this, built, 192);
}

namespace {
// Before V19, a previous member removed from the masternode list stays a rotation candidate
struct PreV19RotationChainSetup : public RotationChainSetup {
    PreV19RotationChainSetup() :
        RotationChainSetup({"-testactivationheight=v19@1000", "-testactivationheight=v20@1000",
                            "-testactivationheight=mn_rr@1000"})
    {
    }

    std::vector<uint256> Members(int cycle, bool reset_cache = false)
    {
        return ProTxHashes(llmq::utils::GetAllQuorumMembers(llmq_params.type,
                                                            {dmnman, qsnapman, chainman, Tip()->GetAncestor(cycle)},
                                                            reset_cache));
    }

    // Registers mn_count masternodes, which all join cycle 144, then spends their collaterals before cycle 168's
    // work block. Cycle 168 still visits them as previous members, but its snapshot only describes the work
    // block's masternodes, none, so its quarters must stay empty for the next cycle to rebuild them as built.
    void CheckCycleAfterPreviousMembersLeave(size_t mn_count)
    {
        const CScript payout{GetScriptForDestination(PKHash(coinbaseKey.GetPubKey()))};
        std::vector<CMutableTransaction> regs;
        for (const size_t port : util::irange(mn_count)) {
            CKey owner_key;
            CBLSSecretKey operator_key;
            regs.push_back(CreateProRegTx(chainman, utxos, static_cast<int>(port) + 1, payout, coinbaseKey, owner_key,
                                          operator_key));
        }
        Mine(regs);
        const int registered{Tip()->nHeight};

        MineTo(144);
        const auto members_144{Members(144)};
        BOOST_REQUIRE_EQUAL(members_144.size(), 1U);

        CMutableTransaction spend;
        SimpleUTXOMap collaterals;
        CAmount total{0};
        for (const auto& reg : regs) {
            spend.vin.emplace_back(COutPoint{reg.GetHash(), 0});
            collaterals.emplace(spend.vin.back().prevout, Coin{reg.vout[0], registered, false});
            total += reg.vout[0].nValue;
        }
        spend.vout.emplace_back(total - 1000, coinbase_pk);
        SignTransaction(spend, collaterals, coinbaseKey);
        Mine({spend});
        BOOST_REQUIRE_EQUAL(dmnman.GetListAtChainTip().GetCounts().total(), 0U);

        const int cycle{168};
        MineTo(cycle);
        const auto snapshot{qsnapman.GetSnapshotForBlock(llmq_params.type, Tip()->GetAncestor(cycle))};
        BOOST_REQUIRE(snapshot.has_value());
        BOOST_CHECK(snapshot->mnSkipListMode == SnapshotSkipMode::MODE_SHORT_QUARTERS);
        BOOST_CHECK(snapshot->mnSkipList.empty());
        BOOST_CHECK(Members(cycle) == members_144);

        const int next{cycle + llmq_params.dkgInterval};
        MineTo(next);
        BOOST_REQUIRE_EQUAL(Tip()->nHeight, next);
        BOOST_CHECK(!*Assert(m_node.shutdown));
        BOOST_CHECK(Members(next, /*reset_cache=*/true) == members_144);
    }
};
} // namespace

BOOST_FIXTURE_TEST_CASE(rotation_short_cycle_skips_removed_previous_member, PreV19RotationChainSetup)
{
    // The only masternode is a previous member of both indexes, so neither can add it and the quarters are short
    CheckCycleAfterPreviousMembersLeave(1);
}

BOOST_FIXTURE_TEST_CASE(rotation_cycle_without_enabled_masternodes_skips_removed_previous_members,
                        PreV19RotationChainSetup)
{
    // Each index can add the other index's previous member, which would fill both quarters with removed members
    CheckCycleAfterPreviousMembersLeave(2);
}

BOOST_FIXTURE_TEST_CASE(rotation_malformed_snapshot_stops_node, RotationChainSetup)
{
    // A snapshot that can't be replayed is local EvoDB corruption: the node stops, and a block whose validation
    // runs into it is neither connected nor marked invalid
    std::atomic<int>& exit_status{m_node.exit_status};
    // A fatal error leaves a shutdown request, an exit status and a warning behind; don't let them outlive the test
    struct ShutdownStateCleanup {
        util::SignalInterrupt& shutdown;
        std::atomic<int>& exit_status;
        ~ShutdownStateCleanup()
        {
            BOOST_CHECK(shutdown.reset());
            exit_status = EXIT_SUCCESS;
            SetMiscWarning({});
        }
    } const cleanup{*Assert(m_node.shutdown), exit_status};
    const auto expect_stopped = [&] {
        BOOST_CHECK(*m_node.shutdown);
        BOOST_CHECK_EQUAL(exit_status.exchange(EXIT_SUCCESS), EXIT_FAILURE);
        BOOST_CHECK(m_node.shutdown->reset());
    };
    const auto expect_not_connected_nor_invalid = [&](const CBlock& block) {
        const int height{Tip()->nHeight};
        chainman.ProcessNewBlock(std::make_shared<const CBlock>(block), /*force_processing=*/true, nullptr);
        BOOST_CHECK_EQUAL(Tip()->nHeight, height);
        LOCK(::cs_main);
        const CBlockIndex* pindex{chainman.m_blockman.LookupBlockIndex(block.GetHash())};
        BOOST_REQUIRE(pindex);
        BOOST_CHECK(!(pindex->nStatus & BLOCK_FAILED_MASK));
    };
    const auto malform = [&](int height) {
        const CBlockIndex* base{Tip()->GetAncestor(height)};
        auto snapshot{qsnapman.GetSnapshotForBlock(llmq_params.type, base)};
        BOOST_REQUIRE(snapshot.has_value());
        const auto original{*snapshot};
        // A negative first step is malformed
        snapshot->mnSkipListMode = SnapshotSkipMode::MODE_SHORT_QUARTERS;
        snapshot->mnSkipList = {-1};
        qsnapman.StoreSnapshotForBlock(llmq_params.type, base, *snapshot);
        return original;
    };

    CBLSSecretKey op1, op2;
    Mine({RegisterTx(1, op1), RegisterTx(2, op2)});
    const int cycle{192};
    MineTo(cycle);
    BOOST_REQUIRE_EQUAL(Quarters(cycle).size(), static_cast<size_t>(llmq_params.signingActiveQuorumCount));
    const CBlockIndex* cycle_base{Tip()->GetAncestor(cycle)};

    // A commitment check meeting it: computing the cycle's members uses the previous cycle's snapshot. Outside
    // block validation there just are no members.
    const int prev_cycle{cycle - llmq_params.dkgInterval};
    const auto original{malform(prev_cycle)};
    BOOST_CHECK(llmq::utils::GetAllQuorumMembers(llmq_params.type, {dmnman, qsnapman, chainman, cycle_base},
                                                 /*reset_cache=*/true)
                    .empty());
    expect_stopped();
    CFinalCommitmentTxPayload qc;
    qc.nVersion = CFinalCommitmentTxPayload::CURRENT_VERSION;
    qc.nHeight = Tip()->nHeight + 1;
    qc.commitment.nVersion = CFinalCommitment::BASIC_BLS_INDEXED_QUORUM_VERSION;
    qc.commitment.llmqType = llmq_params.type;
    qc.commitment.quorumHash = cycle_base->GetBlockHash();
    qc.commitment.quorumIndex = 0;
    qc.commitment.validMembers.assign(llmq_params.size, true);
    qc.commitment.signers.assign(llmq_params.size, true);
    CBLSSecretKey quorum_key;
    quorum_key.MakeNewKey();
    qc.commitment.quorumPublicKey = quorum_key.GetPublicKey();
    qc.commitment.quorumVvecHash = uint256::ONE;
    qc.commitment.membersSig = quorum_key.Sign(uint256::ONE);
    qc.commitment.quorumSig = quorum_key.Sign(uint256::ONE);
    CMutableTransaction qc_tx;
    qc_tx.nVersion = CTransaction::SPECIAL_VERSION;
    qc_tx.nType = TRANSACTION_QUORUM_COMMITMENT;
    SetTxPayload(qc_tx, qc);
    const CBlock qc_block{CreateBlock({qc_tx}, coinbase_pk, chainman.ActiveChainstate())};
    expect_stopped();
    expect_not_connected_nor_invalid(qc_block);
    expect_stopped();
    qsnapman.StoreSnapshotForBlock(llmq_params.type, Tip()->GetAncestor(prev_cycle), original);

    // A bitmap shorter than the work block's candidate list can't be read either
    auto short_bitmap{original};
    BOOST_REQUIRE(!short_bitmap.activeQuorumMembers.empty());
    short_bitmap.activeQuorumMembers.pop_back();
    qsnapman.StoreSnapshotForBlock(llmq_params.type, Tip()->GetAncestor(prev_cycle), short_bitmap);
    BOOST_CHECK(llmq::utils::GetAllQuorumMembers(llmq_params.type, {dmnman, qsnapman, chainman, cycle_base},
                                                 /*reset_cache=*/true)
                    .empty());
    expect_stopped();
    qsnapman.StoreSnapshotForBlock(llmq_params.type, Tip()->GetAncestor(prev_cycle), original);

    // The next cycle's base block meeting it: precomputing that cycle's members uses this cycle's snapshot.
    // Cycle 192 has short quarters (see rotation_builder_matches_rebuild), so it is stored in MODE_SHORT_QUARTERS.
    BOOST_REQUIRE(qsnapman.GetSnapshotForBlock(llmq_params.type, cycle_base)->mnSkipListMode ==
                  SnapshotSkipMode::MODE_SHORT_QUARTERS);
    const int next{cycle + llmq_params.dkgInterval};
    MineTo(next - 1);
    malform(cycle);
    const size_t stored{CountStoredSnapshots()};
    node::BlockAssembler::Options options;
    options.test_block_validity = false;
    CBlock base_block{
        node::BlockAssembler{chainman.ActiveChainstate(), m_node, nullptr, options}.CreateNewBlock(coinbase_pk)->block};
    base_block.hashMerkleRoot = BlockMerkleRoot(base_block);
    while (!CheckProofOfWork(base_block.GetHash(), base_block.nBits, chainman.GetConsensus()))
        ++base_block.nNonce;
    expect_not_connected_nor_invalid(base_block);
    expect_stopped();
    BOOST_CHECK_EQUAL(CountStoredSnapshots(), stored);
}

BOOST_FIXTURE_TEST_CASE(rotation_zero_candidates_store_snapshot, RotationChainSetup)
{
    CBLSSecretKey op;
    const auto reg = RegisterTx(1, op);
    Mine({reg});
    Mine({RevokeTx(reg.GetHash(), op)});
    const int cycle{120};
    MineTo(cycle);

    const CBlockIndex* base = Tip()->GetAncestor(cycle);
    const auto work_list = dmnman.GetListForBlock(base->GetAncestor(cycle - llmq::WORK_DIFF_DEPTH));
    BOOST_REQUIRE_EQUAL(work_list.GetCounts().total(), 1U);
    BOOST_REQUIRE_EQUAL(work_list.GetCounts().enabled(), 0U);

    const auto quarters = Quarters(cycle);
    BOOST_CHECK(qsnapman.GetSnapshotForBlock(llmq_params.type, base).has_value());
    BOOST_REQUIRE_EQUAL(quarters.size(), static_cast<size_t>(llmq_params.signingActiveQuorumCount));
    for (const auto& q : quarters) {
        for (const auto& quarter : q) {
            BOOST_CHECK(quarter.empty());
        }
    }
}

BOOST_FIXTURE_TEST_CASE(rotation_bls24_cycle_below_four_fifths_stores_an_empty_quarter, RotationChainSetup)
{
    CBLSSecretKey op1, op2;
    Mine({RegisterTx(1, op1), RegisterTx(2, op2)});
    const int cycle{120};
    MineTo(cycle);

    const Consensus::LLMQParams bls24_params{*Assert(Params().GetLLMQ(Consensus::LLMQType::LLMQ_TEST_DIP0024_BLS24))};
    const CBlockIndex* base = Tip()->GetAncestor(cycle);
    const CBlockIndex* work = base->GetAncestor(cycle - llmq::WORK_DIFF_DEPTH);
    const auto work_list = dmnman.GetListForBlock(work);
    BOOST_REQUIRE_EQUAL(work_list.GetCounts().enabled(), 2U);
    BOOST_REQUIRE(!utils::HasBls24KeyShare(work_list, /*evo_only=*/false));

    const uint256 modifier = ::SerializeHash(std::make_pair(bls24_params.type, work->GetBlockHash()));
    const auto predicted{llmq::utils::ComputeRotationQuarters(bls24_params, {dmnman, qsnapman, chainman, base}, work,
                                                              cycle, modifier, /*predicting=*/true)};
    BOOST_CHECK_EQUAL(predicted.size(), static_cast<size_t>(bls24_params.signingActiveQuorumCount));
    for (const auto& q : predicted) {
        for (const auto& quarter : q) {
            BOOST_CHECK(quarter.empty());
        }
    }
    BOOST_CHECK(!qsnapman.GetSnapshotForBlock(bls24_params.type, base).has_value());

    const auto quarters = llmq::utils::ComputeRotationQuarters(bls24_params, {dmnman, qsnapman, chainman, base}, work,
                                                               cycle, modifier, /*predicting=*/false);
    BOOST_REQUIRE_EQUAL(quarters.size(), static_cast<size_t>(bls24_params.signingActiveQuorumCount));
    for (const auto& q : quarters) {
        for (const auto& quarter : q) {
            BOOST_CHECK(quarter.empty());
        }
    }
    const auto snapshot{qsnapman.GetSnapshotForBlock(bls24_params.type, base)};
    BOOST_REQUIRE(snapshot.has_value());
    BOOST_CHECK(snapshot->mnSkipListMode == SnapshotSkipMode::MODE_ALL_SKIPPED);
    BOOST_CHECK_EQUAL(snapshot->activeQuorumMembers.size(), work_list.GetCounts().total());
}

namespace {
//! A rotating type on BLS24-509 on a chain where pqai is active from height 130, by miners' version bits, so that
//! masternodes register operator keys on that curve
struct Bls24RotationChainSetup : public RotationChainSetup {
    struct Masternode {
        uint256 pro_tx_hash;
        CBLSSecretKey operator_key;
        CKey owner_key;
    };
    std::vector<Masternode> mns;

    explicit Bls24RotationChainSetup(const std::vector<const char*>& extra = {}) :
        RotationChainSetup(Cat(std::vector<const char*>{"-testactivationheight=v19@109", "-testactivationheight=v20@109",
                                                        "-testactivationheight=mn_rr@109",
                                                        "-testactivationheight=v24@109",
                                                        // signalled from the first window after the pinned chain of
                                                        // 103 blocks (their mock times)
                                                        "-vbparams=pqai:1598888052:999999999999:130:10:8:6:5:0"},
                               extra),
                           Consensus::LLMQType::LLMQ_TEST_DIP0024_BLS24)
    {
        MineTo(130);
        BOOST_REQUIRE(DeploymentActiveAfter(Tip(), chainman, Consensus::DEPLOYMENT_PQAI));
    }

    CMutableTransaction PqTx(CProUpPqTx pro_tx, const std::function<void(CProUpPqTx&)>& sign)
    {
        CMutableTransaction tx;
        tx.nVersion = 3;
        tx.nType = TRANSACTION_PROVIDER_UPDATE_PQ;
        const auto spent = FundTransaction(chainman, tx, utxos, coinbase_pk, 1 * COIN);
        pro_tx.inputsHash = CalcTxInputsHash(CTransaction(tx));
        sign(pro_tx);
        SetTxPayload(tx, pro_tx);
        SignTransaction(tx, spent, coinbaseKey);
        return tx;
    }

    //! The operator names its key on BLS24-509 with its BLS12-381 key, while it has no other
    CMutableTransaction Bls24KeyTx(const Masternode& mn)
    {
        CProUpPqTx pro_tx;
        pro_tx.proTxHash = mn.pro_tx_hash;
        pro_tx.nAuth = CProUpPqTx::AUTH_OPERATOR;
        const auto key{pqmn::CSecretKey::Generate(pqmn::Role::BLS24_OPERATOR)};
        pro_tx.keys.push_back(
            *Assert(key.MakeEntry(pqmn::ChainId(chainman.GetConsensus()), pqmn::Anchor::PROTX, mn.pro_tx_hash)));
        return PqTx(pro_tx, [&](CProUpPqTx& p) { p.vchSig = mn.operator_key.Sign(::SerializeSigHash(p)).ToByteVector(); });
    }

    //! The owner gives the masternode its first lattice owner key with its ECDSA key and names no operator key:
    //! the masternode keeps its BLS12-381 operator key and loses the one on BLS24-509, and stays selectable
    CMutableTransaction OwnerBootstrapTx(const Masternode& mn)
    {
        CProUpPqTx pro_tx;
        pro_tx.proTxHash = mn.pro_tx_hash;
        pro_tx.nAuth = CProUpPqTx::AUTH_ECDSA_OWNER;
        const auto key{pqmn::CSecretKey::Generate(pqmn::Role::OWNER)};
        pro_tx.keys.push_back(
            *Assert(key.MakeEntry(pqmn::ChainId(chainman.GetConsensus()), pqmn::Anchor::PROTX, mn.pro_tx_hash)));
        return PqTx(pro_tx, [&](CProUpPqTx& p) {
            BOOST_REQUIRE(CHashSigner::SignHash(::SerializeSigHash(p), mn.owner_key, p.vchSig));
        });
    }

    //! The owner appoints another operator, which bans the masternode and clears the operator's keys; the new
    //! operator's service update revives it, without a key on BLS24-509
    std::vector<CMutableTransaction> NewOperatorTxs(Masternode& mn, int port)
    {
        CBLSSecretKey new_operator;
        new_operator.MakeNewKey();
        const auto state{dmnman.GetListAtChainTip().GetMN(mn.pro_tx_hash)->pdmnState};
        CProUpRegTx pro_tx;
        pro_tx.nVersion = ProTxVersionForNextBlock(chainman);
        pro_tx.proTxHash = mn.pro_tx_hash;
        pro_tx.pubKeyOperator.Set(new_operator.GetPublicKey());
        pro_tx.keyIDVoting = state->keyIDVoting;
        pro_tx.scriptPayout = state->scriptPayout;
        CMutableTransaction tx;
        tx.nVersion = 3;
        tx.nType = TRANSACTION_PROVIDER_UPDATE_REGISTRAR;
        const auto spent = FundTransaction(chainman, tx, utxos, coinbase_pk, 1 * COIN);
        pro_tx.inputsHash = CalcTxInputsHash(CTransaction(tx));
        BOOST_REQUIRE(CHashSigner::SignHash(::SerializeSigHash(pro_tx), mn.owner_key, pro_tx.vchSig));
        SetTxPayload(tx, pro_tx);
        SignTransaction(tx, spent, coinbaseKey);
        mn.operator_key = new_operator;
        return {tx, UpServTx(mn.pro_tx_hash, new_operator, port)};
    }

    //! Masternodes of each type, with a key on BLS24-509 or without, in that order
    void RegisterMasternodes(const std::vector<std::pair<MnType, bool>>& kinds)
    {
        std::vector<CMutableTransaction> regs;
        for (const auto& [type, _] : kinds) {
            Masternode& mn{mns.emplace_back()};
            mn.owner_key.MakeNewKey(true);
            mn.operator_key.MakeNewKey();
            regs.push_back(CreateProRegTx(chainman, utxos, static_cast<int>(mns.size()), GenerateRandomAddress(),
                                          coinbaseKey, mn.owner_key, mn.operator_key, type));
            mn.pro_tx_hash = regs.back().GetHash();
        }
        Mine(regs);
        std::vector<CMutableTransaction> keys;
        for (size_t i = 0; i < kinds.size(); ++i) {
            if (kinds[i].second) keys.push_back(Bls24KeyTx(mns[i]));
        }
        Mine(keys);
    }

    void RegisterKeyedMasternodes(int count)
    {
        RegisterMasternodes(std::vector<std::pair<MnType, bool>>(count, {MnType::Regular, true}));
        dmnman.GetListAtChainTip().ForEachMN(/*onlyValid=*/false, [](const auto& dmn) {
            BOOST_REQUIRE(dmn.pdmnState->pq.HasBls24OperatorKey());
        });
    }

    Masternode& ByHash(const uint256& pro_tx_hash)
    {
        return *std::ranges::find_if(mns, [&](const Masternode& mn) { return mn.pro_tx_hash == pro_tx_hash; });
    }

    bool HasBls24Key(const uint256& pro_tx_hash)
    {
        return dmnman.GetListAtChainTip().GetMN(pro_tx_hash)->pdmnState->pq.HasBls24OperatorKey();
    }
};

//! Every member of the new quarters a cycle built has a key on BLS24-509 in the cycle's work block
void CheckNewMembersAreKeyed(Bls24RotationChainSetup& setup, const CycleQuarters& quarters, int cycle)
{
    const auto work_list{setup.dmnman.GetListForBlock(setup.Tip()->GetAncestor(cycle - llmq::WORK_DIFF_DEPTH))};
    for (const auto& q : quarters) {
        for (const auto& dmn : q[3]) {
            BOOST_CHECK_MESSAGE(work_list.GetMN(dmn->proTxHash)->pdmnState->pq.HasBls24OperatorKey(),
                                "cycle " << cycle << " drew " << dmn->proTxHash.ToString() << " without a key");
        }
    }
}
} // namespace

BOOST_FIXTURE_TEST_CASE(rotation_bls24_previous_member_without_key_is_dropped_on_both_sides, Bls24RotationChainSetup)
{
    // Five keyed masternodes for quarters of one member each: by the third cycle every one of them has been used.
    // A previous member that loses its key stays selectable; the build of the next cycle and the replay of it from the
    // stored snapshot must draw from the same list, without it.
    RegisterKeyedMasternodes(5);
    std::map<int, CycleQuarters> built;
    for (const int cycle : {144, 168}) {
        BuildAndCheckCycle(*this, built, cycle);
        CheckNewMembersAreKeyed(*this, built[cycle], cycle);
    }

    // The owner's first lattice key, naming no operator key, clears the key of a member of the last cycle
    Masternode& bootstrapped{ByHash(built[168][0][3].at(0)->proTxHash)};
    Mine({OwnerBootstrapTx(bootstrapped)});
    BOOST_REQUIRE(!HasBls24Key(bootstrapped.pro_tx_hash));
    BOOST_REQUIRE(dmnman.GetListAtChainTip().GetMN(bootstrapped.pro_tx_hash)->pdmnState->IsQuorumSelectable());
    BOOST_REQUIRE(utils::HasBls24KeyShare(dmnman.GetListAtChainTip(), /*evo_only=*/false));
    for (const int cycle : {192, 216, 240}) {
        BuildAndCheckCycle(*this, built, cycle);
        CheckNewMembersAreKeyed(*this, built[cycle], cycle);
    }

    // The same where a new operator was appointed: banned and revived, the masternode is selectable and keyless
    Mine({Bls24KeyTx(bootstrapped)});
    BOOST_REQUIRE(HasBls24Key(bootstrapped.pro_tx_hash));
    BuildAndCheckCycle(*this, built, 264);
    // A member of the last cycle whose owner still signs with its ECDSA key
    const auto previous_member{[&] {
        for (const auto& q : built[264]) {
            for (const auto& dmn : q[3]) {
                if (dmn->proTxHash != bootstrapped.pro_tx_hash) return dmn->proTxHash;
            }
        }
        return uint256{};
    }()};
    BOOST_REQUIRE(!previous_member.IsNull());
    Masternode& reappointed{ByHash(previous_member)};
    for (const auto& tx : NewOperatorTxs(reappointed, 20)) {
        Mine({tx});
    }
    BOOST_REQUIRE(!HasBls24Key(reappointed.pro_tx_hash));
    BOOST_REQUIRE(dmnman.GetListAtChainTip().GetMN(reappointed.pro_tx_hash)->pdmnState->IsQuorumSelectable());
    for (const int cycle : {288, 312}) {
        BuildAndCheckCycle(*this, built, cycle);
        CheckNewMembersAreKeyed(*this, built[cycle], cycle);
    }

    // Across the share: with three keys of five the cycle draws no member at all and stores an empty quarter, which the
    // next cycle, above the share again, replays
    const auto keyed_other{
        std::ranges::find_if(mns, [&](const Masternode& mn) { return &mn != &bootstrapped && &mn != &reappointed; })};
    Mine({OwnerBootstrapTx(*keyed_other)});
    BOOST_REQUIRE(!utils::HasBls24KeyShare(dmnman.GetListAtChainTip(), /*evo_only=*/false));
    MineTo(336);
    built[336] = Quarters(336);
    for (const auto& q : built[336]) {
        BOOST_CHECK(std::ranges::all_of(q, [](const auto& quarter) { return quarter.empty(); }));
    }
    BOOST_CHECK(qsnapman.GetSnapshotForBlock(llmq_params.type, Tip()->GetAncestor(336))->mnSkipListMode ==
                SnapshotSkipMode::MODE_ALL_SKIPPED);
    Mine({Bls24KeyTx(reappointed)});
    BOOST_REQUIRE(utils::HasBls24KeyShare(dmnman.GetListAtChainTip(), /*evo_only=*/false));
    for (const int cycle : {360, 384}) {
        BuildAndCheckCycle(*this, built, cycle);
        CheckNewMembersAreKeyed(*this, built[cycle], cycle);
    }
}

namespace {
//! And pqai2 from height 240
struct Bls24TypesChainSetup : public Bls24RotationChainSetup {
    Bls24TypesChainSetup() :
        Bls24RotationChainSetup({"-vbparams=pqai2:1598888052:999999999999:240:10:8:6:5:0"})
    {
    }
};
} // namespace

BOOST_FIXTURE_TEST_CASE(bls24_types_draw_keyed_masternodes_of_their_class, Bls24TypesChainSetup)
{
    using Consensus::LLMQType;
    const std::array bls24_types{LLMQType::LLMQ_TEST_BLS24, LLMQType::LLMQ_TEST_DIP0024_BLS24,
                                 LLMQType::LLMQ_TEST_PLATFORM_BLS24};

    // Before pqai2 the types of the curve are in the chain's table but neither enabled nor known: a block or a message
    // that names one is judged as by a node that has no such type. Types of BLS12-381 are known as before, enabled
    // or not.
    const CBlockIndex* const before{Tip()};
    BOOST_REQUIRE(!DeploymentActiveAfter(before, chainman, Consensus::DEPLOYMENT_PQAI2));
    for (const auto type : bls24_types) {
        BOOST_TEST_CONTEXT("type " << static_cast<int>(type))
        {
            BOOST_CHECK(chainman.GetParams().GetLLMQ(type).has_value());
            BOOST_CHECK(!chainman.IsQuorumTypeEnabled(type, before));
            BOOST_CHECK(!chainman.GetKnownLLMQ(type, before).has_value());
        }
    }
    BOOST_CHECK(!chainman.IsQuorumTypeEnabled(LLMQType::LLMQ_TEST_V17, before));
    BOOST_CHECK(chainman.GetKnownLLMQ(LLMQType::LLMQ_TEST_V17, before).has_value());
    BOOST_CHECK(chainman.GetKnownLLMQ(LLMQType::LLMQ_TEST, before).has_value());
    BOOST_CHECK(!chainman.GetKnownLLMQ(static_cast<LLMQType>(111), before).has_value());
    BOOST_CHECK(!chainman.GetKnownLLMQ(LLMQType::LLMQ_50_60_BLS24, before).has_value());

    // Four keyed Evo masternodes and one without a key; five keyed regular ones. Collaterals from mature coinbases.
    MineTo(205);
    RegisterMasternodes({{MnType::Evo, true},
                         {MnType::Evo, true},
                         {MnType::Evo, true},
                         {MnType::Evo, true},
                         {MnType::Evo, false},
                         {MnType::Regular, true},
                         {MnType::Regular, true},
                         {MnType::Regular, true},
                         {MnType::Regular, true},
                         {MnType::Regular, true}});
    std::set<uint256> keyed, keyed_evo;
    dmnman.GetListAtChainTip().ForEachMN(/*onlyValid=*/false, [&](const auto& dmn) {
        if (!dmn.pdmnState->pq.HasBls24OperatorKey()) return;
        keyed.insert(dmn.proTxHash);
        if (dmn.nType == MnType::Evo) keyed_evo.insert(dmn.proTxHash);
    });
    BOOST_REQUIRE_EQUAL(keyed.size(), 9U);
    BOOST_REQUIRE_EQUAL(keyed_evo.size(), 4U);

    while (!DeploymentActiveAfter(Tip(), chainman, Consensus::DEPLOYMENT_PQAI2)) {
        Mine();
    }
    const CBlockIndex* const after{Tip()};
    for (const auto type : bls24_types) {
        BOOST_TEST_CONTEXT("type " << static_cast<int>(type))
        {
            BOOST_CHECK(chainman.IsQuorumTypeEnabled(type, after));
            BOOST_CHECK(chainman.GetKnownLLMQ(type, after).has_value());
        }
    }
    // A rotating type of the curve also needs DIP0024
    BOOST_CHECK(!chainman.IsQuorumTypeEnabled(LLMQType::LLMQ_TEST_DIP0024_BLS24, after, /*optDIP0024IsActive=*/false));

    // Members are keyed, and those of Platform's type keyed Evo masternodes, in every cycle
    const auto members_at{[&](LLMQType type, int height) {
        std::set<uint256> members;
        for (const auto& dmn : utils::GetAllQuorumMembers(type, {dmnman, qsnapman, chainman, Tip()->GetAncestor(height)})) {
            members.insert(dmn->proTxHash);
        }
        return members;
    }};
    const int interval{Params().GetLLMQ(LLMQType::LLMQ_TEST_BLS24)->dkgInterval};
    int cycle{(Tip()->nHeight / interval + 1) * interval};
    for (int i = 0; i < 8; ++i, cycle += interval) {
        BOOST_TEST_CONTEXT("cycle " << cycle)
        {
            MineTo(cycle);
            const auto all{members_at(LLMQType::LLMQ_TEST_BLS24, cycle)};
            BOOST_CHECK_EQUAL(all.size(), 3U);
            BOOST_CHECK(std::includes(keyed.begin(), keyed.end(), all.begin(), all.end()));
            const auto platform{members_at(LLMQType::LLMQ_TEST_PLATFORM_BLS24, cycle)};
            BOOST_CHECK_EQUAL(platform.size(), 3U);
            BOOST_CHECK(std::includes(keyed_evo.begin(), keyed_evo.end(), platform.begin(), platform.end()));
        }
    }

    // Without one more Evo key the Evo masternodes fall below four fifths (three of five), while all masternodes
    // stay at it (eight of ten): Platform's type draws nobody, the other type its members
    const auto evo_mn{std::ranges::find_if(mns, [&](const Masternode& mn) { return keyed_evo.contains(mn.pro_tx_hash); })};
    Mine({OwnerBootstrapTx(*evo_mn)});
    cycle += interval;
    MineTo(cycle);
    BOOST_CHECK(members_at(LLMQType::LLMQ_TEST_PLATFORM_BLS24, cycle).empty());
    BOOST_CHECK_EQUAL(members_at(LLMQType::LLMQ_TEST_BLS24, cycle).size(), 3U);
}

BOOST_FIXTURE_TEST_CASE(rotation_prediction_writes_no_snapshot, RotationChainSetup)
{
    CBLSSecretKey op1, op2;
    Mine({RegisterTx(1, op1), RegisterTx(2, op2)});
    const int cycle{192};
    MineTo(cycle - llmq::WORK_DIFF_DEPTH);

    const size_t before{CountStoredSnapshots()};
    BOOST_REQUIRE_GT(before, 0U);
    const CBlockIndex* work = Tip();
    const auto members = llmq::utils::ComputeQuorumMembersFromWorkBlock(llmq_params.type,
                                                                        {dmnman, qsnapman, chainman, work}, work, cycle);
    BOOST_REQUIRE(members.has_value());
    BOOST_CHECK_EQUAL(CountStoredSnapshots(), before);
}

namespace {
struct TestnetSetup : public TestingSetup {
    TestnetSetup() : TestingSetup(ChainType::TESTNET) {}
};
} // namespace

BOOST_FIXTURE_TEST_CASE(rotation_legacy_cycle_dispatch, TestnetSetup)
{
    // A synthetic testnet chain below DIP3, so the work block has no masternodes: the legacy walk returns
    // early without a snapshot, the step walk stores a MODE_SHORT_QUARTERS one. Only the cycle base's hash
    // decides which runs.
    auto& chainman = *Assert(m_node.chainman);
    auto& dmnman = *Assert(m_node.chainman)->ActiveEvo().dmnman;
    auto& qsnapman = *Assert(m_node.chainman)->ActiveEvo().qsnapman;
    const auto& consensus = chainman.GetConsensus();
    const Consensus::LLMQParams llmq_params{*Assert(Params().GetLLMQ(consensus.llmqTypeDIP0024InstantSend))};
    const int cycle{llmq_params.dkgInterval};
    BOOST_REQUIRE_LT(cycle, consensus.DIP0003Height);
    const auto build = [&](const uint256& base_hash) {
        std::vector<uint256> hashes(cycle + 1);
        std::vector<CBlockIndex> chain(cycle + 1);
        for (int h = 0; h <= cycle; ++h) {
            hashes[h] = h == cycle ? base_hash : ArithToUint256(arith_uint256{static_cast<uint64_t>(h) + 1});
            chain[h].nHeight = h;
            chain[h].phashBlock = &hashes[h];
            chain[h].pprev = h > 0 ? &chain[h - 1] : nullptr;
            chain[h].BuildSkip();
        }
        const CBlockIndex* base = &chain[cycle];
        const CBlockIndex* work = Assert(base->GetAncestor(cycle - llmq::WORK_DIFF_DEPTH));
        const auto quarters = llmq::utils::ComputeRotationQuarters(llmq_params, {dmnman, qsnapman, chainman, base}, work,
                                                                   cycle, uint256::ONE, /*predicting=*/false);
        BOOST_REQUIRE_EQUAL(quarters.size(), static_cast<size_t>(llmq_params.signingActiveQuorumCount));
        for (const auto& q : quarters) {
            for (const auto& quarter : q) {
                BOOST_CHECK(quarter.empty());
            }
        }
        return qsnapman.GetSnapshotForBlock(llmq_params.type, base);
    };

    BOOST_CHECK(!build(consensus.llmqLegacyRotationCycles.front()).has_value());
    const auto snapshot = build(ArithToUint256(arith_uint256{1000000}));
    BOOST_REQUIRE(snapshot.has_value());
    BOOST_CHECK(snapshot->mnSkipListMode == SnapshotSkipMode::MODE_SHORT_QUARTERS);
}

BOOST_AUTO_TEST_CASE(rotation_legacy_cycles)
{
    const auto testnet = CreateChainParams(*m_node.args, ChainType::TESTNET);
    const auto& legacy = testnet->GetConsensus().llmqLegacyRotationCycles;
    BOOST_REQUIRE_EQUAL(legacy.size(), 12U);
    CBlockIndex index;
    for (const auto& hash : legacy) {
        index.phashBlock = &hash;
        BOOST_CHECK(llmq::utils::IsLegacyRotationCycle(testnet->GetConsensus(), index));
    }
    const uint256 other{uint256::ONE};
    index.phashBlock = &other;
    BOOST_CHECK(!llmq::utils::IsLegacyRotationCycle(testnet->GetConsensus(), index));
    const auto mainnet = CreateChainParams(*m_node.args, ChainType::MAIN);
    BOOST_CHECK(mainnet->GetConsensus().llmqLegacyRotationCycles.empty());
    index.phashBlock = &legacy.front();
    BOOST_CHECK(!llmq::utils::IsLegacyRotationCycle(mainnet->GetConsensus(), index));
}

BOOST_AUTO_TEST_CASE(bls24_types_draw_members_while_four_fifths_have_a_key)
{
    // The share is counted over the masternodes a type draws from: all selectable ones, or the selectable Evo
    // masternodes for a type that draws only those. Banned and excluded ones count on neither side.
    struct Group {
        int count;
        MnType type{MnType::Regular};
        bool key{false};
        bool banned{false};
        bool excluded{false};
    };
    const auto list_with{[](const std::vector<Group>& groups) {
        CDeterministicMNList list{uint256::ONE, /*_height=*/1, /*_totalRegisteredCount=*/0};
        uint64_t n{0};
        for (const auto& group : groups) {
            for (int i = 0; i < group.count; ++i) {
                ++n;
                auto state{std::make_shared<CDeterministicMNState>()};
                state->nVersion = ProTxVersion::BasicBLS;
                state->netInfo = NetInfoInterface::MakeNetInfo(state->nVersion);
                uint160 owner;
                std::copy_n(ArithToUint256(arith_uint256{n}).begin(), owner.size(), owner.begin());
                state->keyIDOwner = CKeyID{owner};
                if (group.type == MnType::Evo) {
                    std::copy_n(ArithToUint256(arith_uint256{n}).begin(), state->platformNodeID.size(),
                                state->platformNodeID.begin());
                }
                if (group.key) state->pq.bls24OperatorKey.assign(BLS24_PUBKEY_SIZE, static_cast<uint8_t>(n));
                if (group.banned) state->BanIfNotBanned(1);
                state->pq.quorumExcluded = group.excluded;
                auto dmn{std::make_shared<CDeterministicMN>(n, group.type)};
                dmn->proTxHash = ArithToUint256(arith_uint256{n});
                dmn->collateralOutpoint = COutPoint{Txid::FromUint256(dmn->proTxHash), 0};
                dmn->pdmnState = state;
                list.AddMN(dmn);
            }
        }
        return list;
    }};
    const auto key_share{[&](const std::vector<Group>& groups, bool evo_only) {
        return utils::HasBls24KeyShare(list_with(groups), evo_only);
    }};
    BOOST_CHECK(key_share({{8, MnType::Regular, true}, {2}}, false));
    BOOST_CHECK(!key_share({{7, MnType::Regular, true}, {3}}, false));
    BOOST_CHECK(key_share(
        {{8, MnType::Regular, true}, {2}, {5, MnType::Regular, false, true}, {5, MnType::Regular, false, false, true}},
        false));
    BOOST_CHECK(key_share({{4, MnType::Regular, true}, {1}}, false));
    BOOST_CHECK(!key_share({{3, MnType::Regular, true}, {1}}, false));

    // Evo masternodes: four of five keyed is the share for a type that draws only those, whatever the others have
    const std::vector<Group> evo_at_share{{4, MnType::Evo, true}, {1, MnType::Evo}, {10}};
    BOOST_CHECK(key_share(evo_at_share, true));
    BOOST_CHECK(!key_share(evo_at_share, false));
    const std::vector<Group> evo_below_share{{3, MnType::Evo, true}, {1, MnType::Evo}, {12, MnType::Regular, true}};
    BOOST_CHECK(!key_share(evo_below_share, true));
    BOOST_CHECK(key_share(evo_below_share, false));
    BOOST_CHECK(key_share({{4, MnType::Evo, true}, {1, MnType::Evo}, {3, MnType::Evo, false, true}}, true));
}

BOOST_AUTO_TEST_CASE(operator_key_on_curve_is_the_key_the_state_names)
{
    CDeterministicMNState state;
    CBLSSecretKey sk12;
    sk12.MakeNewKey();
    state.pubKeyOperator.Set(sk12.GetPublicKey());
    BOOST_CHECK(utils::OperatorKeyOnCurve(state, BLSCurve::Bls12_381) == sk12.GetPublicKey());
    BOOST_CHECK(!utils::OperatorKeyOnCurve(state, BLSCurve::Bls24_509).IsValid());

    // A key on BLS24-509 is read again as often as it is asked for, and a changed one is read as the new key
    for (int key = 0; key < 2; ++key) {
        CBLSSecretKey sk24;
        sk24.MakeNewKey(BLSCurve::Bls24_509);
        state.pq.bls24OperatorKey = sk24.GetPublicKey().ToByteVector(BLSScheme::Bls24);
        for (int read = 0; read < 2; ++read) {
            BOOST_CHECK(utils::OperatorKeyOnCurve(state, BLSCurve::Bls24_509) == sk24.GetPublicKey());
        }
    }
    state.pq.bls24OperatorKey.assign(BLS24_PUBKEY_SIZE, 0x01);
    for (int read = 0; read < 2; ++read) {
        BOOST_CHECK(!utils::OperatorKeyOnCurve(state, BLSCurve::Bls24_509).IsValid());
    }
}

BOOST_AUTO_TEST_SUITE_END()
