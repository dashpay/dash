// Copyright (c) 2025 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <addresstype.h>
#include <bls/bls.h>
#include <chain.h>
#include <chainparams.h>
#include <consensus/amount.h>
#include <consensus/consensus.h>
#include <consensus/validation.h>
#include <evo/assetlocktx.h>
#include <evo/specialtx.h>
#include <evo/specialtxman.h>
#include <hash.h>
#include <instantsend/instantsend.h>
#include <instantsend/lock.h>
#include <instantsend/net_instantsend.h>
#include <interfaces/handler.h>
#include <key.h>
#include <llmq/context.h>
#include <llmq/params.h>
#include <llmq/signhash.h>
#include <policy/feerate.h>
#include <primitives/transaction.h>
#include <protocol.h>
#include <random.h>
#include <saltedhasher.h>
#include <script/script.h>
#include <span.h>
#include <spork.h>
#include <streams.h>
#include <sync.h>
#include <test/util/setup_common.h>
#include <txmempool.h>
#include <uint256.h>
#include <util/check.h>
#include <util/strencodings.h>
#include <util/time.h>
#include <validation.h>
#include <validationinterface.h>

#include <functional>
#include <initializer_list>
#include <memory>
#include <optional>
#include <stdint.h>
#include <unordered_map>
#include <utility>
#include <vector>

#include <boost/test/unit_test.hpp>

BOOST_AUTO_TEST_SUITE(evo_islock_tests)

BOOST_FIXTURE_TEST_CASE(chainlocked_conflict_overrides_confirmed_locks, TestChain100Setup)
{
    constexpr const char* REGTEST_SPORK_PRIVKEY{"cP4EKFyJsHT39LDqgdcB43Y3YXjNyjb5Fuas1GQSeAtjnZWmZEQK"};
    BOOST_REQUIRE(m_node.sporkman->SetSporkAddress(Params().SporkAddress()));
    BOOST_REQUIRE(m_node.sporkman->SetPrivKey(REGTEST_SPORK_PRIVKEY));
    BOOST_REQUIRE(m_node.sporkman->UpdateSpork(SPORK_2_INSTANTSEND_ENABLED, 0).has_value());

    // Confirming a lock keeps it only in the db caches; a ChainLocked transaction that later
    // overrides such locks must leave neither a conflict nor their transactions reported as locked
    auto& isman = *m_node.isman;
    CMutableTransaction conflict;
    conflict.vin.emplace_back(COutPoint{Txid::FromUint256(GetRandHash()), 0});
    conflict.vin.emplace_back(COutPoint{Txid::FromUint256(GetRandHash()), 1});
    conflict.vout.emplace_back(COIN, CScript{});
    const CTransaction conflict_tx{conflict};

    const auto* tip = WITH_LOCK(cs_main, return m_node.chainman->ActiveChain().Tip());
    std::vector<uint256> locked_txids;
    // The second lock takes over the cached index entry of the input both locks share
    const COutPoint& shared_input{conflict_tx.vin[1].prevout};
    for (const auto& inputs : {std::vector{conflict_tx.vin[0].prevout, shared_input}, std::vector{shared_input}}) {
        auto islock = std::make_shared<instantsend::InstantSendLock>();
        islock->txid = GetRandHash();
        islock->inputs = inputs;
        isman.WriteNewISLock(::SerializeHash(*islock), islock, tip->nHeight);
        locked_txids.push_back(islock->txid);
    }
    isman.RemoveConfirmedInstantSendLocks(tip);
    for (const auto& txid : locked_txids) {
        BOOST_REQUIRE(isman.IsLocked(txid));
    }
    BOOST_REQUIRE(isman.GetConflictingLock(conflict_tx));

    // As ConnectBlock does for a ChainLocked block
    auto& chainstate{m_node.chainman->ActiveChainstate()};
    BOOST_REQUIRE(chainstate.m_isman == &isman);
    while (const auto islock{isman.GetConflictingLock(conflict_tx)}) {
        chainstate.DropInstantSendLock(::SerializeHash(*islock), *islock);
    }
    BOOST_CHECK(!isman.GetConflictingLock(conflict_tx));
    for (const auto& txid : locked_txids) {
        BOOST_CHECK(!isman.IsLocked(txid));
    }
}

BOOST_FIXTURE_TEST_CASE(dropped_lock_unpins_the_transactions_of_the_locks_it_removes, TestChain100Setup)
{
    constexpr const char* REGTEST_SPORK_PRIVKEY{"cP4EKFyJsHT39LDqgdcB43Y3YXjNyjb5Fuas1GQSeAtjnZWmZEQK"};
    BOOST_REQUIRE(m_node.sporkman->SetSporkAddress(Params().SporkAddress()));
    BOOST_REQUIRE(m_node.sporkman->SetPrivKey(REGTEST_SPORK_PRIVKEY));
    BOOST_REQUIRE(m_node.sporkman->UpdateSpork(SPORK_2_INSTANTSEND_ENABLED, 0).has_value());
    auto& isman = *m_node.isman;
    auto& mempool = *m_node.mempool;
    auto& chainstate{m_node.chainman->ActiveChainstate()};
    const CScript script{GetScriptForDestination(PKHash{coinbaseKey.GetPubKey()})};

    const auto spend = [&](const CTransactionRef& parent, int height) {
        return MakeTransactionRef(CreateValidMempoolTransaction(parent, /*input_vout=*/0, height, coinbaseKey, script,
                                                                parent->vout[0].nValue - 1000, /*submit=*/false));
    };
    const auto accept = [&](const CTransactionRef& tx) {
        return WITH_LOCK(cs_main, return m_node.chainman->ProcessTransaction(tx)).m_result_type ==
               MempoolAcceptResult::ResultType::VALID;
    };
    const auto lock_on = [](const CTransactionRef& tx) {
        auto islock = std::make_shared<instantsend::InstantSendLock>();
        islock->txid = tx->GetHash();
        islock->inputs.push_back(tx->vin[0].prevout);
        return islock;
    };
    const auto pinned = [&](const CTransactionRef& tx) {
        LOCK(mempool.cs);
        const auto it{mempool.GetIter(tx->GetHash())};
        return it && (*it)->IsInstantSendPinned();
    };
    const auto pinned_usage = [&] { return WITH_LOCK(mempool.cs, return mempool.GetPinnedUsage()); };

    // A mined parent and its child in the mempool, each with a lock: dropping the parent's lock
    // removes the child's and unpins the child
    const auto parent{spend(m_coinbase_txns[0], /*height=*/1)};
    CreateAndProcessBlock({CMutableTransaction{*parent}}, script);
    const int mined_height{WITH_LOCK(cs_main, return m_node.chainman->ActiveChain().Height())};
    const auto child{spend(parent, mined_height)};
    const auto parent_lock{lock_on(parent)};
    const auto child_lock{lock_on(child)};
    isman.WriteNewISLock(::SerializeHash(*parent_lock), parent_lock, mined_height);
    isman.WriteNewISLock(::SerializeHash(*child_lock), child_lock, std::nullopt);
    BOOST_REQUIRE(accept(child));
    BOOST_REQUIRE(pinned(child));
    chainstate.DropInstantSendLock(::SerializeHash(*parent_lock), *parent_lock);
    BOOST_CHECK(!isman.IsLocked(child->GetHash()));
    BOOST_CHECK(!pinned(child));
    BOOST_CHECK_EQUAL(pinned_usage(), 0U);

    // In the mempool: a, b spending a, c spending b. b's lock is stored, c's lock waits for c;
    // a is pinned as TrimToSize pins the ancestors of a pinned transaction
    const auto a{spend(m_coinbase_txns[1], /*height=*/2)};
    const auto b{spend(a, mined_height)};
    const auto c{spend(b, mined_height)};
    const auto b_lock{lock_on(b)};
    const auto c_lock{lock_on(c)};
    BOOST_REQUIRE(accept(a));
    isman.WriteNewISLock(::SerializeHash(*b_lock), b_lock, std::nullopt);
    BOOST_REQUIRE(accept(b));
    BOOST_REQUIRE(isman.AddPendingISLock(::SerializeHash(*c_lock), c_lock, /*from=*/1));
    BOOST_REQUIRE(accept(c));
    WITH_LOCK(mempool.cs, mempool.PinInstantSendLocked(a->GetHash()));
    BOOST_REQUIRE(pinned(a) && pinned(b) && pinned(c));

    // c's waiting lock still needs b and a
    chainstate.DropInstantSendLock(::SerializeHash(*b_lock), *b_lock);
    BOOST_CHECK(!isman.IsLocked(b->GetHash()));
    BOOST_CHECK(isman.IsWaitingForTx(c->GetHash()));
    BOOST_CHECK(pinned(a) && pinned(b) && pinned(c));

    // Once that lock is gone too, nothing holds them
    chainstate.DropInstantSendLock(::SerializeHash(*c_lock), *c_lock);
    BOOST_CHECK(!isman.IsWaitingForTx(c->GetHash()));
    BOOST_CHECK(!pinned(a) && !pinned(b) && !pinned(c));
    BOOST_CHECK_EQUAL(pinned_usage(), 0U);
}

BOOST_FIXTURE_TEST_CASE(final_for_instantsend_on_the_branch_of_the_tip, TestChain100Setup)
{
    const auto& special_tx{m_node.chainman->ActiveChainstate().m_special_tx};
    const int keep{Params().GetConsensus().nInstantSendKeepLock};
    LOCK(cs_main);
    const CChain& chain{m_node.chainman->ActiveChain()};
    const gsl::not_null<const CBlockIndex*> tip{chain.Tip()};
    BOOST_CHECK(special_tx.IsFinalForInstantSend(gsl::not_null{chain[tip->nHeight - keep]}, tip));
    BOOST_CHECK(!special_tx.IsFinalForInstantSend(gsl::not_null{chain[tip->nHeight - keep + 1]}, tip));

    // A block of another branch is not final however far this one has grown past its height
    const uint256 other_hash{GetRandHash()};
    CBlockIndex other;
    other.pprev = chain[tip->nHeight - keep - 1];
    other.nHeight = tip->nHeight - keep;
    other.phashBlock = &other_hash;
    other.BuildSkip();
    BOOST_CHECK(!special_tx.IsFinalForInstantSend(gsl::not_null{&other}, tip));
}

BOOST_FIXTURE_TEST_CASE(claimed_collateral_conflicts_as_a_spend, TestChain100Setup)
{
    constexpr const char* REGTEST_SPORK_PRIVKEY{"cP4EKFyJsHT39LDqgdcB43Y3YXjNyjb5Fuas1GQSeAtjnZWmZEQK"};
    BOOST_REQUIRE(m_node.sporkman->SetSporkAddress(Params().SporkAddress()));
    BOOST_REQUIRE(m_node.sporkman->SetPrivKey(REGTEST_SPORK_PRIVKEY));
    BOOST_REQUIRE(m_node.sporkman->UpdateSpork(SPORK_2_INSTANTSEND_ENABLED, 0).has_value());

    // A transaction that sets a withdrawal address conflicts with a lock on a spend of the
    // collateral it claims, which is none of its inputs
    auto& isman = *m_node.isman;
    const COutPoint collateral{Txid::FromUint256(GetRandHash()), 1};
    auto islock = std::make_shared<instantsend::InstantSendLock>();
    islock->txid = GetRandHash();
    islock->inputs = {collateral};
    isman.WriteNewISLock(::SerializeHash(*islock), islock, std::nullopt);

    CMutableTransaction setter;
    setter.vin.emplace_back(COutPoint{Txid::FromUint256(GetRandHash()), 0});
    setter.vout.emplace_back(COIN, CScript{});
    const CTransaction setter_tx{setter};
    BOOST_CHECK(!isman.GetConflictingLock(setter_tx));
    BOOST_CHECK(!isman.GetConflictingLock(setter_tx, COutPoint{collateral.hash, 0}));
    const auto conflict{isman.GetConflictingLock(setter_tx, collateral)};
    BOOST_REQUIRE(conflict);
    BOOST_CHECK(conflict->txid == islock->txid);
}

BOOST_FIXTURE_TEST_CASE(tracked_spends_name_the_blocks_that_mined_them, TestChain100Setup)
{
    auto& isman = *m_node.isman;
    const CBlockIndex* tip{WITH_LOCK(::cs_main, return m_node.chainman->ActiveChain().Tip())};
    CMutableTransaction spend;
    spend.vin.emplace_back(COutPoint{Txid::FromUint256(GetRandHash()), 0});
    spend.vout.emplace_back(COIN, CScript{});
    const auto tx{MakeTransactionRef(spend)};
    const std::vector<COutPoint> inputs{tx->vin[0].prevout};
    const std::vector<const CBlockIndex*> mined{tip};

    isman.AddNonLockedTx(tx, nullptr);
    BOOST_CHECK(isman.GetMinedSpendBlocks(tx->GetHash(), inputs).empty());
    // Once mined, the block is known for the transaction and for any other spend of its inputs
    isman.AddNonLockedTx(tx, tip);
    BOOST_CHECK(isman.GetMinedSpendBlocks(tx->GetHash(), {}) == mined);
    BOOST_CHECK(isman.GetMinedSpendBlocks(GetRandHash(), inputs) == mined);
    BOOST_CHECK(isman.GetMinedSpendBlocks(GetRandHash(), {COutPoint{inputs[0].hash, 1}}).empty());
}

BOOST_FIXTURE_TEST_CASE(locked_tx_keeps_its_lock_and_its_place_in_the_mempool, TestChain100Setup)
{
    constexpr const char* REGTEST_SPORK_PRIVKEY{"cP4EKFyJsHT39LDqgdcB43Y3YXjNyjb5Fuas1GQSeAtjnZWmZEQK"};
    BOOST_REQUIRE(m_node.sporkman->SetSporkAddress(Params().SporkAddress()));
    BOOST_REQUIRE(m_node.sporkman->SetPrivKey(REGTEST_SPORK_PRIVKEY));
    BOOST_REQUIRE(m_node.sporkman->UpdateSpork(SPORK_2_INSTANTSEND_ENABLED, 0).has_value());
    auto& isman = *m_node.isman;

    const auto& coinbase = m_coinbase_txns[0];
    const auto tx = MakeTransactionRef(
        CreateValidMempoolTransaction(coinbase, /*input_vout=*/0, /*input_height=*/1, coinbaseKey,
                                      GetScriptForDestination(PKHash(coinbaseKey.GetPubKey())),
                                      coinbase->vout[0].nValue - 1000,
                                      /*submit=*/false));
    const auto make_lock = [&](const uint256& txid) {
        auto islock = std::make_shared<instantsend::InstantSendLock>();
        islock->txid = txid;
        islock->inputs.push_back(tx->vin[0].prevout);
        return islock;
    };
    const auto islock = make_lock(tx->GetHash());
    const auto islock_hash = ::SerializeHash(*islock);
    const auto accept = [&] {
        return WITH_LOCK(cs_main, return m_node.chainman->ProcessTransaction(tx)).m_result_type ==
               MempoolAcceptResult::ResultType::VALID;
    };

    // The fee floor of a full mempool keeps the transaction out until its lock is known
    MockMempoolMinFee(CFeeRate{100000});
    BOOST_CHECK(!accept());
    BOOST_REQUIRE(isman.AddPendingISLock(islock_hash, islock, /*from=*/1));
    BOOST_REQUIRE(isman.IsWaitingForTx(tx->GetHash()));
    BOOST_REQUIRE(accept());

    // Neither its age nor a full mempool removes it
    {
        LOCK(m_node.mempool->cs);
        BOOST_CHECK_EQUAL(m_node.mempool->Expire(GetTime<std::chrono::seconds>() + std::chrono::seconds{1}), 0);
        m_node.mempool->TrimToSize(0);
    }
    BOOST_CHECK(m_node.mempool->exists(tx->GetHash()));

    // A second lock on its input is refused once the lock is stored
    const auto other_lock = make_lock(GetRandHash());
    const auto other_hash = ::SerializeHash(*other_lock);
    BOOST_CHECK(isman.PreVerifyIsLock(other_hash, other_lock, /*from=*/2));
    isman.WriteNewISLock(islock_hash, islock, /*minedHeight=*/std::nullopt);
    BOOST_REQUIRE(isman.IsLocked(tx->GetHash()));
    BOOST_CHECK(!isman.PreVerifyIsLock(other_hash, other_lock, /*from=*/2));

    // The lock outlives the transaction leaving the mempool
    WITH_LOCK(m_node.mempool->cs, m_node.mempool->removeRecursive(*tx, MemPoolRemovalReason::REORG));
    BOOST_REQUIRE(!m_node.mempool->exists(tx->GetHash()));
    isman.TransactionIsRemoved(tx);
    BOOST_CHECK(isman.IsLocked(tx->GetHash()));
    const auto stored = isman.GetInstantSendLockByTxid(tx->GetHash());
    BOOST_REQUIRE(stored);
    BOOST_CHECK(::SerializeHash(*stored) == islock_hash);

    // The signalled min relay fee keeps an unlocked young transaction out, but a lock
    // admits it whether the lock is still waiting for the transaction or already stored
    m_node.mempool->SetRelayFeeSignalled(true);
    BOOST_REQUIRE(accept());
    const auto young_tx = MakeTransactionRef(
        CreateValidMempoolTransaction(tx, /*input_vout=*/0, /*input_height=*/101, coinbaseKey,
                                      GetScriptForDestination(PKHash(coinbaseKey.GetPubKey())), tx->vout[0].nValue - 1000,
                                      /*submit=*/false));
    const auto accept_tx = [&](const CTransactionRef& target) {
        return WITH_LOCK(cs_main, return m_node.chainman->ProcessTransaction(target));
    };
    const auto young_rejected = accept_tx(young_tx);
    BOOST_CHECK(young_rejected.m_result_type == MempoolAcceptResult::ResultType::INVALID);
    BOOST_CHECK_EQUAL(young_rejected.m_state.GetRejectReason(), "min relay fee not met");

    auto young_lock = std::make_shared<instantsend::InstantSendLock>();
    young_lock->txid = young_tx->GetHash();
    young_lock->inputs.push_back(young_tx->vin[0].prevout);
    const uint256 young_lock_hash{::SerializeHash(*young_lock)};

    BOOST_REQUIRE(isman.AddPendingISLock(young_lock_hash, young_lock, /*from=*/1));
    BOOST_REQUIRE(isman.IsWaitingForTx(young_tx->GetHash()));
    BOOST_CHECK(accept_tx(young_tx).m_result_type == MempoolAcceptResult::ResultType::VALID);

    isman.RemovePendingNoTxLock(young_lock_hash);
    isman.WriteNewISLock(young_lock_hash, young_lock, /*minedHeight=*/std::nullopt);
    BOOST_REQUIRE(!isman.IsWaitingForTx(young_tx->GetHash()));
    BOOST_REQUIRE(isman.IsLocked(young_tx->GetHash()));
    WITH_LOCK(m_node.mempool->cs, m_node.mempool->removeRecursive(*young_tx, MemPoolRemovalReason::REORG));
    BOOST_REQUIRE(!m_node.mempool->exists(young_tx->GetHash()));
    BOOST_CHECK(accept_tx(young_tx).m_result_type == MempoolAcceptResult::ResultType::VALID);
}

//! A lock discarded for a block it conflicts with, whether stored or still
//! waiting for its transaction, is no longer served, and is not requested again.
BOOST_FIXTURE_TEST_CASE(discarded_lock_is_not_served, TestChain100Setup)
{
    constexpr const char* REGTEST_SPORK_PRIVKEY{"cP4EKFyJsHT39LDqgdcB43Y3YXjNyjb5Fuas1GQSeAtjnZWmZEQK"};
    BOOST_REQUIRE(m_node.sporkman->SetSporkAddress(Params().SporkAddress()));
    BOOST_REQUIRE(m_node.sporkman->SetPrivKey(REGTEST_SPORK_PRIVKEY));
    BOOST_REQUIRE(m_node.sporkman->UpdateSpork(SPORK_2_INSTANTSEND_ENABLED, 0).has_value());

    auto& isman = *m_node.isman;
    for (const bool stored : {true, false}) {
        auto islock = std::make_shared<instantsend::InstantSendLock>();
        islock->txid = GetRandHash();
        islock->inputs = {COutPoint{Txid::FromUint256(GetRandHash()), 0}};
        const uint256 hash{::SerializeHash(*islock)};
        if (stored) {
            isman.WriteNewISLock(hash, islock, /*minedHeight=*/std::nullopt);
        } else {
            BOOST_REQUIRE(isman.AddPendingISLock(hash, islock, /*from=*/0));
        }
        instantsend::InstantSendLock served;
        BOOST_REQUIRE(isman.GetInstantSendLockByHash(hash, served));
        BOOST_CHECK_EQUAL(isman.HasTxForLock(hash), stored);

        isman.RemoveConflictingLock(hash, *islock);
        isman.RemovePendingNoTxLock(hash);
        BOOST_CHECK(!isman.GetInstantSendLockByHash(hash, served));
        BOOST_CHECK(isman.HasTxForLock(hash));
        BOOST_CHECK(isman.AlreadyHave(CInv{MSG_ISDLOCK, hash}));
    }
}

uint256 CalculateRequestId(const std::vector<COutPoint>& inputs)
{
    HashWriter hw{};
    hw << std::string_view("islock");
    hw << inputs;
    return hw.GetHash();
}

BOOST_AUTO_TEST_CASE(getrequestid)
{
    // Create an empty InstantSendLock
    instantsend::InstantSendLock islock;

    // Compute expected hash for an empty inputs vector.
    // Note: InstantSendLock::GetRequestId() serializes the prefix "islock"
    // followed by the 'inputs' vector.
    {
        const uint256 expected = CalculateRequestId(islock.inputs);

        BOOST_CHECK(islock.GetRequestId() == expected);
    }

    // Now add two dummy inputs to the lock
    islock.inputs.clear();
    // Construct two dummy outpoints (using uint256S for a dummy hash)
    COutPoint op1(Txid::FromUint256(uint256::ONE), 0);
    COutPoint op2(Txid::FromUint256(uint256::TWO), 1);
    islock.inputs.push_back(op1);
    islock.inputs.push_back(op2);

    const uint256 expected = CalculateRequestId(islock.inputs);

    BOOST_CHECK(islock.GetRequestId() == expected);
}

BOOST_AUTO_TEST_CASE(deserialize_instantlock_from_realdata2)
{
    // Expected values from the provided getislocks output:
    const std::string_view expectedTxidStr = "7b33968effa613e8ea9c1b5734c9bbbe467ff4650f8060caf8a5c213c6059d5b";
    const std::string_view expectedCycleHashStr = "000000000000000bbd0b1bb95540351e7ee99c5b08efde076b3d712a57ea74d6";
    const std::string_view expectedSignatureStr =
        "997d0b36738a9eef46ceeb4405998ff7235317708f277402799ffe05258015cae9b6bae"
        "43683f992b2f50f70f8f0cb9c0f26af340b00903e93995c1345d1b2c5b697ebecdbe581"
        "1dd112e11889101dcb4553b2bc206ab304026b96c07dec4f24";
    const std::string quorumHashStr = "0000000000000019756ecc9c9c5f476d3f66876b1dcfa5dde1ea82f0d99334a2";
    const std::string_view expectedSignHashStr = "6a3c37bc610c4efd5babd8941068a8eca9e7bec942fe175b8ca9cae31b67e838";
    // The serialized InstantSend lock from the "hex" field of getislocks:
    const std::string_view islockHex =
        "0101497915895c30eebfad0c5fcfb9e0e72308c7e92cd3749be2fd49c8320c4c58b6010000005b9d05c613c2a5f8ca60800f65f47f46be"
        "bbc934571b9ceae813a6ff8e96337bd674ea572a713d6b07deef085b9ce97e1e354055b91b0bbd0b00000000000000997d0b36738a9eef"
        "46ceeb4405998ff7235317708f277402799ffe05258015cae9b6bae43683f992b2f50f70f8f0cb9c0f26af340b00903e93995c1345d1b2"
        "c5b697ebecdbe5811dd112e11889101dcb4553b2bc206ab304026b96c07dec4f24";

    // This InstantSend lock's signature is basic. An un-annotated decode reads it as basic.
    // Convert hex string to a byte vector and deserialize.
    std::vector<unsigned char> islockData = ParseHex(islockHex);
    DataStream ss{islockData};
    instantsend::InstantSendLock islock;
    ss >> islock;

    // Verify the calculated signHash
    auto signHash =
        llmq::SignHash(Consensus::LLMQType::LLMQ_60_75, uint256S(quorumHashStr), islock.GetRequestId(), islock.txid).Get();
    BOOST_CHECK_EQUAL(signHash.ToString(), expectedSignHashStr);

    // Verify the txid field.
    BOOST_CHECK_EQUAL(islock.txid.ToString(), expectedTxidStr);

    // Verify the cycleHash field.
    BOOST_CHECK_EQUAL(islock.cycleHash.ToString(), expectedCycleHashStr);

    // Verify the inputs vector has exactly one element.
    BOOST_REQUIRE_EQUAL(islock.inputs.size(), 1U);
    const COutPoint& input = islock.inputs.front();
    const std::string expectedInputTxid = "b6584c0c32c849fde29b74d32ce9c70823e7e0b9cf5f0cadbfee305c89157949";
    const unsigned int expectedInputN = 1;
    BOOST_CHECK_EQUAL(input.hash.ToString(), expectedInputTxid);
    BOOST_CHECK_EQUAL(input.n, expectedInputN);

    // Compute the expected request ID: it is the hash of the constant prefix "islock" followed by the inputs.
    uint256 expectedRequestId = CalculateRequestId(islock.inputs);
    BOOST_CHECK_EQUAL(islock.GetRequestId().ToString(), expectedRequestId.ToString());

    // Verify the signature field.
    BOOST_CHECK_EQUAL(islock.sig.Get().ToString(), expectedSignatureStr);
}

BOOST_AUTO_TEST_CASE(geninputlockrequestid_serialization_format)
{
    // Test that the serialization format is: SerializeHash(pair("inlock", outpoint))
    const uint256 txHash = uint256S("0x0000000000000000000000000000000000000000000000000000000000000001");
    const uint32_t outputIndex = 0;

    COutPoint outpoint(Txid::FromUint256(txHash), outputIndex);

    // Calculate the expected hash manually
    const uint256 expectedHash = ::SerializeHash(std::make_pair(std::string_view("inlock"), outpoint));

    // Get the actual hash from the function
    const uint256 actualHash = instantsend::GenInputLockRequestId(outpoint);

    BOOST_CHECK(actualHash == expectedHash);

    // A null prevout hash and a null output index still hash as outpoints. Both
    // ids stay non-null, and they stay distinct from each other.
    const COutPoint null_outpoint{Txid{}, 0};
    const COutPoint null_index_outpoint{Txid::FromUint256(uint256::ONE), COutPoint::NULL_INDEX};
    const uint256 null_id{instantsend::GenInputLockRequestId(null_outpoint)};
    const uint256 null_index_id{instantsend::GenInputLockRequestId(null_index_outpoint)};
    BOOST_CHECK(!null_id.IsNull());
    BOOST_CHECK(!null_index_id.IsNull());
    BOOST_CHECK(null_id != null_index_id);
    BOOST_CHECK(null_id == ::SerializeHash(std::make_pair(std::string_view("inlock"), null_outpoint)));
    BOOST_CHECK(null_index_id == ::SerializeHash(std::make_pair(std::string_view("inlock"), null_index_outpoint)));
}

// Regression test for the islock input cap: an oversized input vector must be
// rejected by TriviallyValid(), while the cap is derived so it can never reject a valid lock.
BOOST_AUTO_TEST_CASE(trivially_valid_input_cap)
{
    // A lock with a non-null txid and a few unique inputs is trivially valid.
    instantsend::InstantSendLock islock;
    islock.txid = uint256::ONE;
    islock.inputs = {COutPoint(Txid::FromUint256(uint256::ONE), 0), COutPoint(Txid::FromUint256(uint256::ONE), 1)};
    BOOST_CHECK(islock.TriviallyValid());

    // A consensus-valid transaction is at most MAX_LEGACY_BLOCK_SIZE bytes and each input is
    // >=41 bytes on the wire, so it can never carry more than MAX_INPUTS inputs. The cap thus
    // cannot reject a legitimate islock.
    BOOST_CHECK_EQUAL(instantsend::InstantSendLock::MAX_INPUTS, MAX_DIP0001_BLOCK_SIZE / 41);
    BOOST_CHECK_GT(instantsend::InstantSendLock::MAX_INPUTS, MAX_LEGACY_BLOCK_SIZE / 41);

    // A lock carrying more than MAX_INPUTS inputs is rejected up front, before any O(n)
    // hashing/dedup work, so a peer cannot pin an oversized input vector.
    instantsend::InstantSendLock oversized;
    oversized.txid = uint256::ONE;
    oversized.inputs.assign(instantsend::InstantSendLock::MAX_INPUTS + 1, COutPoint(Txid::FromUint256(uint256::ONE), 0));
    BOOST_CHECK(!oversized.TriviallyValid());
}

BOOST_FIXTURE_TEST_CASE(pending_lock_queue_is_bounded_in_bytes, TestingSetup)
{
    // A lock may pin as many inputs as fit in a block, so a limit on the number of queued locks
    // alone lets a peer hold gigabytes of unverified locks.
    auto& isman{*Assert(m_node.isman)};
    const auto enqueue_largest_lock = [&](uint32_t id) {
        auto islock{std::make_shared<instantsend::InstantSendLock>()};
        islock->txid = uint256{static_cast<uint8_t>(id + 1)};
        islock->inputs.assign(instantsend::InstantSendLock::MAX_INPUTS, COutPoint{Txid::FromUint256(islock->txid), 0});
        const uint256 hash{islock->txid};
        return isman.EnqueueInstantSendLock(/*from=*/0, hash, std::move(islock));
    };

    uint32_t queued{0};
    while (queued < 64 && enqueue_largest_lock(queued)) ++queued;
    BOOST_CHECK_GT(queued, 0U);
    BOOST_CHECK_LE(queued * instantsend::InstantSendLock::MAX_INPUTS * sizeof(COutPoint), 16U * 1024 * 1024);
    BOOST_CHECK(!enqueue_largest_lock(queued));

    // Locks handed over for verification no longer count towards the limit
    while (isman.FetchPendingLocks().m_pending_work) {}
    BOOST_CHECK(enqueue_largest_lock(queued));
}

BOOST_AUTO_TEST_CASE(lock_inputs_of_asset_unlock)
{
    // An asset unlock has no inputs; its lock pins the synthetic outpoint {DIP-27 request id, 0}
    const auto make_unlock = [](uint8_t version, uint64_t index, uint32_t requested_height) {
        CMutableTransaction mtx;
        mtx.nVersion = 3;
        mtx.nType = TRANSACTION_ASSET_UNLOCK;
        mtx.vout.emplace_back(COIN, CScript{});
        SetTxPayload(mtx, CAssetUnlockPayload{version, index, /*fee=*/2000, requested_height, uint256::ONE,
                                              CBLSSignature{}});
        return CTransaction{mtx};
    };
    const uint64_t index{0x0011223344556677ULL};
    const uint256 request_id{::SerializeHash(std::make_pair(std::string{"plwdtx"}, index))};

    const CTransaction unlock{make_unlock(2, index, 500)};
    BOOST_CHECK(instantsend::HasLockInputs(unlock));
    const auto inputs = instantsend::GetLockInputs(unlock);
    BOOST_REQUIRE_EQUAL(inputs.size(), 1U);
    BOOST_CHECK(inputs[0] == COutPoint(Txid::FromUint256(request_id), 0));

    // Every instance of one withdrawal maps to the same outpoint: re-signs (same txid), and
    // version 1 instances (different txid) - so any two claimants of the index conflict
    BOOST_CHECK(instantsend::GetLockInputs(make_unlock(2, index, 700)) == inputs);
    const CTransaction unlock_v1{make_unlock(1, index, 500)};
    BOOST_CHECK(unlock_v1.GetHash() != unlock.GetHash());
    BOOST_CHECK(instantsend::GetLockInputs(unlock_v1) == inputs);
    // A different withdrawal maps elsewhere
    BOOST_CHECK(instantsend::GetLockInputs(make_unlock(2, index + 1, 500)) != inputs);

    // Ordinary transactions pin their prevouts; input-less non-unlock transactions pin nothing
    CMutableTransaction spend;
    spend.vin.emplace_back(COutPoint(Txid::FromUint256(uint256::TWO), 3));
    spend.vin.emplace_back(COutPoint(Txid::FromUint256(uint256::ONE), 1));
    BOOST_CHECK(instantsend::HasLockInputs(CTransaction{spend}));
    BOOST_CHECK((instantsend::GetLockInputs(CTransaction{spend}) ==
                 std::vector<COutPoint>{COutPoint(Txid::FromUint256(uint256::TWO), 3), COutPoint(Txid::FromUint256(uint256::ONE), 1)}));
    CMutableTransaction commitment;
    commitment.nVersion = 3;
    commitment.nType = TRANSACTION_QUORUM_COMMITMENT;
    BOOST_CHECK(!instantsend::HasLockInputs(CTransaction{commitment}));
    BOOST_CHECK(instantsend::GetLockInputs(CTransaction{commitment}).empty());
    CMutableTransaction coinbase;
    coinbase.vin.emplace_back(COutPoint{});
    BOOST_CHECK(!instantsend::HasLockInputs(CTransaction{coinbase}));
}

BOOST_FIXTURE_TEST_CASE(nonlocked_asset_unlock_refresh_is_retried, TestChain100Setup)
{
    // A re-signed instance of a tracked version 2 asset unlock shares its txid; the retry queue
    // must hand out the fresh instance, not the stale one first tracked
    auto& isman = *m_node.isman;
    const auto make_unlock = [](uint32_t requested_height) {
        CMutableTransaction mtx;
        mtx.nVersion = 3;
        mtx.nType = TRANSACTION_ASSET_UNLOCK;
        mtx.vout.emplace_back(COIN, CScript{});
        SetTxPayload(mtx, CAssetUnlockPayload{2, /*index=*/7, /*fee=*/2000, requested_height, uint256::ONE,
                                              CBLSSignature{}});
        return MakeTransactionRef(mtx);
    };
    const auto unlock = make_unlock(500);
    const auto unlock_resigned = make_unlock(700);
    BOOST_REQUIRE(unlock->GetHash() == unlock_resigned->GetHash());
    BOOST_REQUIRE(unlock->GetWitnessHash() != unlock_resigned->GetWitnessHash());

    isman.AddNonLockedTx(unlock, nullptr);
    isman.AddNonLockedTx(unlock_resigned, nullptr);
    isman.RetryUnminedAssetUnlocks();
    const auto retry = isman.PrepareTxToRetry();
    BOOST_REQUIRE_EQUAL(retry.size(), 1U);
    BOOST_CHECK(retry[0]->GetWitnessHash() == unlock_resigned->GetWitnessHash());

    // Once handed out, an unlock is not retried again until the next block or refresh re-queues
    // it; otherwise the worker would re-verify its signature on every iteration
    BOOST_CHECK(isman.PrepareTxToRetry().empty());
    isman.RetryUnminedAssetUnlocks();
    BOOST_CHECK_EQUAL(isman.PrepareTxToRetry().size(), 1U);

    // A stale instance arriving after the fresh one is likewise recorded: the mempool (not this
    // tracker) decides which instance is held, and the tracker mirrors the last admitted one
    isman.RemoveNonLockedTx(unlock->GetHash(), false);
    BOOST_CHECK(isman.PrepareTxToRetry().empty());
}

BOOST_FIXTURE_TEST_CASE(nonlocked_asset_unlock_dropped_when_removed_from_mempool, TestChain100Setup)
{
    // An unlocked asset unlock leaving the mempool has no inputs for the conflict cleanup to key
    // on; the removal hook must drop it from the tracker or it is re-queued on every block
    auto& isman = *m_node.isman;
    CMutableTransaction mtx;
    mtx.nVersion = 3;
    mtx.nType = TRANSACTION_ASSET_UNLOCK;
    mtx.vout.emplace_back(COIN, CScript{});
    SetTxPayload(mtx, CAssetUnlockPayload{2, /*index=*/9, /*fee=*/2000, /*requestedHeight=*/500, uint256::ONE,
                                          CBLSSignature{}});
    const auto unlock = MakeTransactionRef(mtx);

    isman.AddNonLockedTx(unlock, nullptr);
    isman.RetryUnminedAssetUnlocks();
    BOOST_REQUIRE_EQUAL(isman.PrepareTxToRetry().size(), 1U);
    isman.TransactionIsRemoved(unlock);
    BOOST_CHECK_EQUAL(isman.GetCounts().m_unprotected_tx, 0U);
    isman.RetryUnminedAssetUnlocks();
    BOOST_CHECK(isman.PrepareTxToRetry().empty());
}

BOOST_FIXTURE_TEST_CASE(nonlocked_ordinary_tx_released_on_mempool_removal, TestChain100Setup)
{
    auto& isman = *m_node.isman;
    auto net = std::make_shared<NetInstantSend>(m_node.peerman.get(), isman, nullptr, *m_node.llmq_ctx->sigman,
                                                *m_node.chainlocks, *m_node.chainman, *m_node.mempool, *m_node.mn_sync);
    m_node.validation_signals->RegisterSharedValidationInterface(net);
    const auto unregister = interfaces::MakeCleanupHandler([&] { m_node.validation_signals->UnregisterSharedValidationInterface(net); });
    for (const bool expire : {true, false}) {
        auto mtx = CreateValidMempoolTransaction(m_coinbase_txns.front(), 0, 1, coinbaseKey,
                                                 GetScriptForDestination(PKHash(coinbaseKey.GetPubKey())),
                                                 m_coinbase_txns.front()->vout[0].nValue - (expire ? 1000 : 2000));
        const auto tx = WITH_LOCK(m_node.mempool->cs, return m_node.mempool->get(mtx.GetHash()));
        BOOST_REQUIRE(tx);
        isman.AddNonLockedTx(tx, nullptr);
        if (expire) {
            WITH_LOCK(m_node.mempool->cs,
                      m_node.mempool->Expire(GetTime<std::chrono::seconds>() + std::chrono::seconds{1}));
        } else {
            WITH_LOCK(m_node.mempool->cs, m_node.mempool->TrimToSize(0));
        }
        m_node.validation_signals->SyncWithValidationInterfaceQueue();
        BOOST_CHECK_EQUAL(tx.use_count(), 1);
    }
    unregister->disconnect();

    // Block removals do not emit TransactionRemovedFromMempool. Mined tracking must still
    // retain the transaction and report a conflict until confirmation cleanup removes it.
    CMutableTransaction mined;
    mined.vin.emplace_back(COutPoint{Txid::FromUint256(GetRandHash()), 0});
    mined.vout.emplace_back(COIN, CScript{});
    const auto tx = MakeTransactionRef(mined);
    const auto* tip = WITH_LOCK(cs_main, return m_node.chainman->ActiveTip());
    isman.AddNonLockedTx(tx, tip);
    // Peer rejection also reaches this entry point; it must preserve still-mined conflicts.
    isman.TransactionIsRemoved(tx);
    BOOST_CHECK_EQUAL(tx.use_count(), 2);
    // An unmined spend of the same input, e.g. admitted after a reorg, must not drop the mined
    // transaction from the outpoint index when it leaves the mempool.
    CMutableTransaction spend;
    spend.vin = mined.vin;
    spend.vout.emplace_back(COIN / 2, CScript{});
    const auto spend_tx = MakeTransactionRef(spend);
    isman.AddNonLockedTx(spend_tx, nullptr);
    isman.TransactionIsRemoved(spend_tx);
    instantsend::InstantSendLock conflict;
    conflict.txid = GetRandHash();
    conflict.inputs.push_back(mined.vin.front().prevout);
    {
        const auto conflicts = isman.RetrieveISConflicts(GetRandHash(), conflict);
        BOOST_REQUIRE_EQUAL(conflicts.size(), 1U);
        BOOST_CHECK(conflicts.at(tip).contains(tx->GetHash()));
    }
    isman.RemoveNonLockedTx(tx->GetHash(), false);
    BOOST_CHECK_EQUAL(tx.use_count(), 1);
}

BOOST_AUTO_TEST_SUITE_END()
