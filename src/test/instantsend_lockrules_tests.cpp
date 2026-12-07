// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <chainparams.h>
#include <hash.h>
#include <instantsend/instantsend.h>
#include <instantsend/lock.h>
#include <instantsend/lockrules.h>
#include <primitives/transaction.h>
#include <protocol.h>
#include <spork.h>
#include <test/util/setup_common.h>
#include <validation.h>

#include <boost/test/unit_test.hpp>

#include <atomic>
#include <set>

using instantsend::InstantSendLock;
using instantsend::InstantSendLockPtr;
using instantsend::LockView;

namespace {
/**
 * A rule of these tests: a lock of a transaction in `ending` binds only below `height`, and is
 * forgotten once the best ChainLock is at `height` or above; every other lock binds everywhere.
 * A lock of a transaction in `settled` binds nothing but settles its transaction for the ChainLock
 * signer. Its views say whether they may forget anything, and in which state.
 */
struct TestRule final : instantsend::LockRule {
    int height;
    bool can_apply{true};
    std::set<uint256> ending;
    std::set<uint256> settled;
    bool can_forget{true};
    std::optional<uint256> forget_state;
    std::shared_ptr<std::atomic<int>> asked{std::make_shared<std::atomic<int>>(0)};
    explicit TestRule(int h) : height{h} {}

    bool CanApply() const override { return can_apply; }
    bool Binds(const InstantSendLock& lock, const CBlockIndex* pindexPrev) const override EXCLUSIVE_LOCKS_REQUIRED(::cs_main)
    {
        if (settled.contains(lock.txid)) return false;
        return !ending.contains(lock.txid) || pindexPrev->nHeight + 1 < height;
    }

    struct View final : LockView {
        std::set<uint256> ending;
        std::set<uint256> settled;
        bool binds_next;
        bool forgets;
        bool can_forget;
        std::optional<uint256> forget_state;
        std::shared_ptr<std::atomic<int>> asked;
        bool Forgotten(const InstantSendLock& lock) const override
        {
            ++*asked;
            return forgets && ending.contains(lock.txid);
        }
        bool BindsNext(const InstantSendLock& lock) const override
        {
            return !settled.contains(lock.txid) && (binds_next || !ending.contains(lock.txid));
        }
        bool SettlesForChainLock(const InstantSendLock& lock) const override { return settled.contains(lock.txid) || BindsNext(lock); }
        bool CanForgetAnything() const override { return can_forget; }
        std::optional<uint256> ForgetState() const override { return forget_state; }
    };
    std::unique_ptr<const LockView> MakeView(const CBlockIndex* tip, const CBlockIndex* best_chainlocked) const override
        EXCLUSIVE_LOCKS_REQUIRED(::cs_main)
    {
        auto view{std::make_unique<View>()};
        view->ending = ending;
        view->settled = settled;
        view->binds_next = tip->nHeight + 1 < height;
        view->forgets = best_chainlocked != nullptr && best_chainlocked->nHeight >= height;
        view->can_forget = can_forget;
        view->forget_state = forget_state;
        view->asked = asked;
        return view;
    }
};

/** A chain on which no deployment that registers a rule can activate: only the rule a test registers applies */
struct NoRulesChain100Setup : TestChain100Setup {
    NoRulesChain100Setup() : TestChain100Setup{ChainType::REGTEST, {"-vbparams=pqai:-2:0", "-vbparams=pqai2:-2:0"}} {}
};

void EnableInstantSend(node::NodeContext& node)
{
    constexpr const char* REGTEST_SPORK_PRIVKEY{"cP4EKFyJsHT39LDqgdcB43Y3YXjNyjb5Fuas1GQSeAtjnZWmZEQK"};
    BOOST_REQUIRE(node.sporkman->SetSporkAddress(Params().SporkAddress()));
    BOOST_REQUIRE(node.sporkman->SetPrivKey(REGTEST_SPORK_PRIVKEY));
    BOOST_REQUIRE(node.sporkman->UpdateSpork(SPORK_2_INSTANTSEND_ENABLED, 0).has_value());
}

InstantSendLockPtr MakeLock(const uint256& txid, std::vector<COutPoint> inputs)
{
    auto islock = std::make_shared<InstantSendLock>();
    islock->txid = txid;
    islock->inputs = std::move(inputs);
    return islock;
}

CTransaction Spending(const COutPoint& outpoint, CAmount amount = COIN)
{
    CMutableTransaction tx;
    tx.vin.emplace_back(outpoint);
    tx.vout.emplace_back(amount, CScript{});
    return CTransaction{tx};
}

/** Every answer of a manager whose rules do not apply is develop's: one lock per input, every lock binds, none is forgotten */
void CheckDevelopAnswers(llmq::CInstantSendManager& isman, const CBlockIndex* tip)
{
    const auto& rules{isman.Rules()};
    BOOST_CHECK(!rules.CanApply());
    BOOST_CHECK(!WITH_LOCK(cs_main, return bool{rules.BindsNothingAfter(tip)}));

    const COutPoint input{GetRandHash(), 0};
    const auto first{MakeLock(GetRandHash(), {input})};
    const auto second{MakeLock(GetRandHash(), {input})};
    isman.WriteNewISLock(::SerializeHash(*first), first, std::nullopt);
    BOOST_CHECK(!isman.PreVerifyIsLock(::SerializeHash(*second), second, /*from=*/1));
    BOOST_CHECK(isman.IsLocked(first->txid));
    BOOST_CHECK(isman.CountsAsLocked(first->txid));
    BOOST_CHECK(isman.SettlesForChainLock(first->txid));
    BOOST_CHECK(isman.GetConflictingLock(Spending(input)) == first);
    BOOST_CHECK(isman.RemoveForgottenLocks(tip->nHeight).empty());
    BOOST_CHECK(isman.IsLocked(first->txid));

    // A lock that a ChainLocked block overrides goes with every lock that builds on it
    const auto child{MakeLock(GetRandHash(), {COutPoint{first->txid, 0}})};
    isman.WriteNewISLock(::SerializeHash(*child), child, std::nullopt);
    isman.RemoveConflictingLock(::SerializeHash(*first), *first);
    BOOST_CHECK(!isman.IsLocked(first->txid));
    BOOST_CHECK(!isman.IsLocked(child->txid));
}
} // namespace

BOOST_AUTO_TEST_SUITE(instantsend_lockrules_tests)

BOOST_FIXTURE_TEST_CASE(without_a_rule_that_applies_every_answer_is_develops, NoRulesChain100Setup)
{
    EnableInstantSend(m_node);
    const CBlockIndex* tip{WITH_LOCK(cs_main, return m_node.chainman->ActiveChain().Tip())};
    CheckDevelopAnswers(*m_node.isman, tip);

    // A registered rule that cannot apply on this chain changes nothing, though it would forget
    // every lock and let none bind
    llmq::CInstantSendManager isman{*m_node.sporkman, util::DbWrapperParams{.path = m_args.GetDataDirNet(), .memory = true, .wipe = true}};
    const auto rule{std::make_shared<TestRule>(0)};
    rule->can_apply = false;
    isman.Rules().Register(rule);
    isman.RulesChanged();
    BOOST_CHECK(isman.TakeRulesChanged());
    CBlockIndex chainlocked;
    chainlocked.nHeight = tip->nHeight + 1;
    WITH_LOCK(cs_main, isman.Rules().Refresh(&chainlocked, &chainlocked));
    CheckDevelopAnswers(isman, tip);
}

BOOST_FIXTURE_TEST_CASE(every_path_that_acts_on_a_lock_asks_the_rules, NoRulesChain100Setup)
{
    // Every path that acts on a stored lock goes through one of the questions below, and each
    // answers by the registered rules: a lock that binds nothing after the tip, then is forgotten
    EnableInstantSend(m_node);
    auto& isman{*m_node.isman};
    const CBlockIndex* tip{WITH_LOCK(cs_main, return m_node.chainman->ActiveChain().Tip())};
    const auto rule{std::make_shared<TestRule>(tip->nHeight + 1)};

    const COutPoint input{GetRandHash(), 0};
    const CTransaction paid{Spending(input, 1)}, other{Spending(input, 2)};
    const auto lock{MakeLock(paid.GetHash(), {input})};
    const auto waiting{MakeLock(GetRandHash(), {COutPoint{GetRandHash(), 0}})};
    rule->ending = {lock->txid, waiting->txid};
    isman.Rules().Register(rule);
    isman.RulesChanged();
    WITH_LOCK(cs_main, isman.Rules().Refresh(tip, nullptr));
    isman.WriteNewISLock(::SerializeHash(*lock), lock, std::nullopt);
    BOOST_CHECK(isman.AddPendingISLock(::SerializeHash(*waiting), waiting, /*from=*/1));

    {
        LOCK(cs_main);
        // ResolveBlockConflicts: which blocks a lock is held against
        BOOST_CHECK(!isman.Rules().Binds(*lock, tip));
        // AcceptToMemoryPool, ConnectBlock and the miner: a conflict, and a lock that waits for
        // its transaction
        const auto disregard{isman.Rules().BindsNothingAfter(tip)};
        BOOST_CHECK(!isman.ConflictingISLockIfAny(other, disregard));
        BOOST_CHECK(!isman.IsWaitingForTx(waiting->txid, disregard));
        // (below the height, it binds)
        BOOST_CHECK(isman.ConflictingISLockIfAny(other, isman.Rules().BindsNothingAfter(tip->pprev)));
    }
    // NetInstantSend's purge of mempool conflicts when a lock is stored or its transaction
    // arrives, and its notifications
    BOOST_CHECK(!isman.Rules().BindsNext(*lock));
    // The RPCs, the wallet, the miner, the signer's retries and parent check, and CoinJoin
    BOOST_CHECK(!isman.CountsAsLocked(paid.GetHash()));
    // The ChainLock signer
    BOOST_CHECK(!isman.SettlesForChainLock(paid.GetHash()));
    // Still stored, and in the way of another lock on its input
    BOOST_CHECK(isman.IsLocked(paid.GetHash()));
    BOOST_CHECK(!isman.PreVerifyIsLock(::SerializeHash(*MakeLock(other.GetHash(), {input})), MakeLock(other.GetHash(), {input}), /*from=*/1));

    // Once forgotten, the lock is absent to every other question as well: the signer's conflict
    // check, getislocks and getdata, and storage
    CBlockIndex chainlocked;
    chainlocked.nHeight = tip->nHeight + 1;
    WITH_LOCK(cs_main, isman.Rules().Refresh(&chainlocked, &chainlocked));
    BOOST_CHECK(isman.Rules().Forgotten(*lock));
    BOOST_CHECK(isman.GetConflictingLock(other) == nullptr);
    BOOST_CHECK(!isman.IsWaitingForTx(waiting->txid));
    BOOST_CHECK(isman.GetInstantSendLockByTxid(paid.GetHash()) == nullptr);
    BOOST_CHECK(!isman.IsLocked(paid.GetHash()));
    instantsend::InstantSendLock served;
    BOOST_CHECK(!isman.GetInstantSendLockByHash(::SerializeHash(*lock), served));
    BOOST_CHECK(!isman.GetInstantSendLockByHash(::SerializeHash(*waiting), served));

    BOOST_CHECK_EQUAL(isman.RemoveForgottenLocks(tip->nHeight).size(), 2U);
    BOOST_CHECK(!isman.IsLocked(paid.GetHash()));
    BOOST_CHECK(isman.AlreadyHave(CInv{MSG_ISDLOCK, ::SerializeHash(*lock)}));
}

BOOST_FIXTURE_TEST_CASE(a_lock_stored_beside_a_forgotten_one_keeps_its_place_once_that_one_goes, NoRulesChain100Setup)
{
    EnableInstantSend(m_node);
    const CBlockIndex* tip{WITH_LOCK(cs_main, return m_node.chainman->ActiveChain().Tip())};
    const util::DbWrapperParams on_disk{.path = m_args.GetDataDirNet() / "lockrules_test", .memory = false, .wipe = true};
    const COutPoint input{GetRandHash(), 0};
    const CTransaction paid{Spending(input, 1)}, other{Spending(input, 2)};
    const auto forgotten{MakeLock(paid.GetHash(), {input})};
    const auto replacing{MakeLock(other.GetHash(), {input})};
    CBlockIndex chainlocked;
    chainlocked.nHeight = tip->nHeight + 1;
    {
        llmq::CInstantSendManager isman{*m_node.sporkman, on_disk};
        const auto rule{std::make_shared<TestRule>(tip->nHeight + 1)};
        rule->ending = {forgotten->txid};
        isman.Rules().Register(rule);
        isman.RulesChanged();
        WITH_LOCK(cs_main, isman.Rules().Refresh(tip, nullptr));
        isman.WriteNewISLock(::SerializeHash(*forgotten), forgotten, std::nullopt);
        WITH_LOCK(cs_main, isman.Rules().Refresh(&chainlocked, &chainlocked));
        // A lock of another transaction on its input is stored while the forgotten one waits to
        // be deleted, and the deletion leaves the new lock's index entries alone
        BOOST_CHECK(isman.PreVerifyIsLock(::SerializeHash(*replacing), replacing, /*from=*/1));
        isman.WriteNewISLock(::SerializeHash(*replacing), replacing, std::nullopt);
        BOOST_CHECK_EQUAL(isman.RemoveForgottenLocks(tip->nHeight).size(), 1U);
    }
    // (read from disk, as after a restart)
    llmq::CInstantSendManager isman{*m_node.sporkman, util::DbWrapperParams{.path = on_disk.path, .memory = false, .wipe = false}};
    BOOST_CHECK(!isman.IsLocked(paid.GetHash()));
    BOOST_CHECK(isman.IsLocked(other.GetHash()));
    const auto conflict{isman.GetConflictingLock(paid)};
    BOOST_REQUIRE(conflict != nullptr);
    BOOST_CHECK(::SerializeHash(*conflict) == ::SerializeHash(*replacing));
}

BOOST_FIXTURE_TEST_CASE(a_rule_registered_after_the_locks_were_stored_gets_a_view_and_a_scan, NoRulesChain100Setup)
{
    EnableInstantSend(m_node);
    const CBlockIndex* tip{WITH_LOCK(cs_main, return m_node.chainman->ActiveChain().Tip())};
    llmq::CInstantSendManager isman{*m_node.sporkman, util::DbWrapperParams{.path = m_args.GetDataDirNet(), .memory = true, .wipe = true}};
    BOOST_CHECK(!isman.TakeRulesChanged());

    // A rule that forgets nothing, scanned once in its only state
    const auto first{std::make_shared<TestRule>(tip->nHeight + 1)};
    first->forget_state = uint256::ONE;
    isman.Rules().Register(first);
    isman.RulesChanged();
    BOOST_CHECK(isman.TakeRulesChanged());
    BOOST_CHECK(!isman.TakeRulesChanged());
    WITH_LOCK(cs_main, isman.Rules().Refresh(tip, nullptr));
    BOOST_CHECK(isman.RemoveForgottenLocks(tip->nHeight).empty());

    // Locks stored before the next rule is registered, as the lock database is loaded before init
    // registers one
    const auto stored{MakeLock(GetRandHash(), {COutPoint{GetRandHash(), 0}})};
    isman.WriteNewISLock(::SerializeHash(*stored), stored, std::nullopt);
    WITH_LOCK(cs_main, isman.Rules().Refresh(tip, nullptr));
    BOOST_CHECK(isman.RemoveForgottenLocks(tip->nHeight).empty());

    // The rule that forgets it, in a state of its own: the next view that is made (at start, or by
    // the work thread, which takes the change) scans the stored locks again, though no state that
    // was scanned before changed
    const auto second{std::make_shared<TestRule>(tip->nHeight + 1)};
    second->ending = {stored->txid};
    second->forget_state = uint256::ONE;
    CBlockIndex chainlocked;
    chainlocked.nHeight = tip->nHeight + 1;
    isman.Rules().Register(second);
    isman.RulesChanged();
    BOOST_CHECK(isman.TakeRulesChanged());
    BOOST_CHECK(isman.IsLocked(stored->txid));
    WITH_LOCK(cs_main, isman.Rules().Refresh(&chainlocked, &chainlocked));
    const auto removed{isman.RemoveForgottenLocks(chainlocked.nHeight)};
    BOOST_REQUIRE_EQUAL(removed.size(), 1U);
    BOOST_CHECK(removed[0]->txid == stored->txid);
    BOOST_CHECK(!isman.IsLocked(stored->txid));
}

BOOST_FIXTURE_TEST_CASE(a_rule_may_keep_a_lock_for_the_chainlock_signer_and_spare_scans, NoRulesChain100Setup)
{
    EnableInstantSend(m_node);
    const CBlockIndex* tip{WITH_LOCK(cs_main, return m_node.chainman->ActiveChain().Tip())};
    llmq::CInstantSendManager isman{*m_node.sporkman, util::DbWrapperParams{.path = m_args.GetDataDirNet(), .memory = true, .wipe = true}};
    const auto rule{std::make_shared<TestRule>(tip->nHeight + 1)};
    const auto kept{MakeLock(GetRandHash(), {COutPoint{GetRandHash(), 0}})};
    rule->settled = {kept->txid};
    rule->can_forget = false;
    isman.Rules().Register(rule);
    isman.RulesChanged();
    WITH_LOCK(cs_main, isman.Rules().Refresh(tip, nullptr));
    isman.WriteNewISLock(::SerializeHash(*kept), kept, std::nullopt);
    // It binds nothing, and settles its transaction for the ChainLock signer alone
    BOOST_CHECK(!WITH_LOCK(cs_main, return isman.Rules().Binds(*kept, tip)));
    BOOST_CHECK(!isman.CountsAsLocked(kept->txid));
    BOOST_CHECK(isman.SettlesForChainLock(kept->txid));

    // A view that can forget nothing spares the scan of the stored locks
    const auto scanned = [&] {
        const int asked_before{*rule->asked};
        BOOST_CHECK(isman.RemoveForgottenLocks(tip->nHeight).empty());
        return *rule->asked != asked_before;
    };
    BOOST_CHECK(!scanned());
    // Where it may, the stored locks are scanned at the first view, then only when what it may
    // forget changes, not at every view
    const auto refresh = [&](bool can_forget, std::optional<uint256> forget_state) {
        rule->can_forget = can_forget;
        rule->forget_state = forget_state;
        WITH_LOCK(cs_main, isman.Rules().Refresh(tip, nullptr));
    };
    refresh(true, uint256::ONE);
    BOOST_CHECK(scanned());
    BOOST_CHECK(!scanned());
    refresh(true, uint256::ONE);
    BOOST_CHECK(!scanned());
    refresh(true, uint256::TWO);
    BOOST_CHECK(scanned());
    refresh(false, uint256::TWO);
    BOOST_CHECK(!scanned());
    // and again when it may forget once more, in the state it was scanned in before
    refresh(true, uint256::TWO);
    BOOST_CHECK(scanned());
    // A view that does not say, at every one
    refresh(true, std::nullopt);
    BOOST_CHECK(scanned());
    BOOST_CHECK(scanned());
    BOOST_CHECK(isman.IsLocked(kept->txid));
}

BOOST_AUTO_TEST_SUITE_END()
