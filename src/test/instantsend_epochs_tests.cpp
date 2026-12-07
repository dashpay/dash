// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <chainparams.h>
#include <hash.h>
#include <instantsend/epochs.h>
#include <instantsend/instantsend.h>
#include <instantsend/lock.h>
#include <instantsend/signing.h>
#include <primitives/transaction.h>
#include <protocol.h>
#include <spork.h>
#include <streams.h>
#include <test/util/setup_common.h>
#include <validation.h>

#include <boost/test/unit_test.hpp>

#include <algorithm>
#include <atomic>
#include <set>
#include <string_view>

using instantsend::EpochCandidate;
using instantsend::ForgetView;
using instantsend::InstantSendLock;
using instantsend::InstantSendLockPtr;

namespace {
constexpr uint32_t TEST_EPOCH{7};

/**
 * A rule of these tests: it gives locks epoch 7. A lock of epoch 0 binds only below `height`, and
 * is forgotten once the best ChainLock is at `height` or above; a lock of epoch 7 binds everywhere.
 */
struct TestRule final : instantsend::LockEpochRule, instantsend::ForgetRule {
    int height;
    explicit TestRule(int h) : height{h} {}

    bool CanGiveEpochs() const override { return true; }
    bool Admits(uint32_t epoch) const override { return epoch == TEST_EPOCH; }
    bool Binds(const InstantSendLock& lock, const CBlockIndex* pindexPrev) const override EXCLUSIVE_LOCKS_REQUIRED(::cs_main)
    {
        return lock.epoch != instantsend::EPOCH_DEVELOP || pindexPrev->nHeight + 1 < height;
    }
    std::optional<std::vector<EpochCandidate>> SignEpochs(const CTransaction&, const CBlockIndex*) const override EXCLUSIVE_LOCKS_REQUIRED(::cs_main)
    {
        return std::vector{EpochCandidate{TEST_EPOCH, {}}};
    }

    struct View final : ForgetView {
        bool old_binds_next;
        bool old_forgotten;
        View(bool b, bool f) : old_binds_next{b}, old_forgotten{f} {}
        bool Forgotten(const InstantSendLock& lock) const override { return lock.epoch == instantsend::EPOCH_DEVELOP && old_forgotten; }
        bool BindsNext(const InstantSendLock& lock) const override { return lock.epoch != instantsend::EPOCH_DEVELOP || old_binds_next; }
        bool EpochForgotten(uint32_t epoch) const override { return epoch == instantsend::EPOCH_DEVELOP && old_forgotten; }
        std::vector<uint32_t> LiveEpochs() const override { return {TEST_EPOCH}; }
        uint256 SigningState() const override { return uint256{old_forgotten ? uint8_t{1} : uint8_t{0}}; }
    };
    std::unique_ptr<const ForgetView> MakeView(const CBlockIndex* tip, const CBlockIndex* best_chainlocked) const override
        EXCLUSIVE_LOCKS_REQUIRED(::cs_main)
    {
        return std::make_unique<View>(tip->nHeight + 1 < height, best_chainlocked != nullptr && best_chainlocked->nHeight >= height);
    }
};

/**
 * A chain on which no deployment that registers a rule can activate (as mainnet and testnet are
 * today): only the rule a test registers gives locks epochs
 */
struct NoEpochsChain100Setup : TestChain100Setup {
    NoEpochsChain100Setup() : TestChain100Setup{ChainType::REGTEST, {"-vbparams=pqai:-2:0", "-vbparams=pqai2:-2:0"}} {}
};

constexpr uint32_t LIVE_EPOCHS{10000};
constexpr uint8_t MANY_EPOCHS_RULE{2};
constexpr uint32_t Event(uint32_t value) { return instantsend::EventEpoch(MANY_EPOCHS_RULE, 0, value); }

// A rule with ten thousand epochs whose votes count, one per event, none of which a view lists
struct ManyEpochs final : instantsend::LockEpochRule, instantsend::ForgetRule {
    bool CanGiveEpochs() const override { return true; }
    bool Admits(uint32_t epoch) const override { return instantsend::IsEventEpoch(epoch) && instantsend::EventEpochRule(epoch) == MANY_EPOCHS_RULE; }
    bool Binds(const InstantSendLock&, const CBlockIndex*) const override EXCLUSIVE_LOCKS_REQUIRED(::cs_main) { return true; }
    struct View final : ForgetView {
        bool Forgotten(const InstantSendLock&) const override { return false; }
        bool BindsNext(const InstantSendLock&) const override { return true; }
        bool EpochForgotten(uint32_t) const override { return false; }
        std::vector<uint32_t> LiveEpochs() const override { return {}; }
        bool EpochLive(uint32_t epoch) const override
        {
            return instantsend::IsEventEpoch(epoch) && (epoch & instantsend::EPOCH_EVENT_VALUE_MASK) < LIVE_EPOCHS;
        }
    };
    std::unique_ptr<const ForgetView> MakeView(const CBlockIndex*, const CBlockIndex*) const override
        EXCLUSIVE_LOCKS_REQUIRED(::cs_main)
    {
        return std::make_unique<View>();
    }
};

/**
 * An event rule (rule id 1) and a fixed-epoch rule (epoch 9) of these tests. The event rule signs a
 * spend of a marked outpoint under that outpoint's epoch, in the era the registry gives, and no
 * spend of two. The fixed rule abstains below `from`; from there it signs every transaction under
 * epoch 9, else epoch 0, and makes the era 1. Its view keeps the locks of `settled` for a ChainLock
 * without letting them bind, and forgets nothing, saying it may where `can_forget`.
 */
struct MarkedOutpoints final : instantsend::LockEpochRule, instantsend::ForgetRule {
    const instantsend::LockRules& registry;
    std::set<COutPoint> marked;
    explicit MarkedOutpoints(const instantsend::LockRules& r) : registry{r} {}
    bool CanGiveEpochs() const override { return true; }
    bool Admits(uint32_t epoch) const override { return instantsend::IsEventEpoch(epoch) && instantsend::EventEpochRule(epoch) == instantsend::EVENT_RULE_COLLATERAL; }
    bool Binds(const InstantSendLock&, const CBlockIndex*) const override EXCLUSIVE_LOCKS_REQUIRED(::cs_main) { return true; }
    std::optional<std::vector<EpochCandidate>> SignEpochs(const CTransaction& tx, const CBlockIndex* tip) const override
        EXCLUSIVE_LOCKS_REQUIRED(::cs_main)
    {
        std::vector<EpochCandidate> own;
        for (const auto& in : tx.vin) {
            if (marked.contains(in.prevout)) own.push_back({instantsend::EventEpoch(instantsend::EVENT_RULE_COLLATERAL, registry.Era(tip), in.prevout.n), {}});
        }
        if (own.empty()) return std::nullopt;
        if (own.size() > 1) return std::vector<EpochCandidate>{};
        return own;
    }
    struct View final : ForgetView {
        bool Forgotten(const InstantSendLock&) const override { return false; }
        bool BindsNext(const InstantSendLock&) const override { return true; }
        bool EpochForgotten(uint32_t) const override { return false; }
        std::vector<uint32_t> LiveEpochs() const override { return {}; }
    };
    std::unique_ptr<const ForgetView> MakeView(const CBlockIndex*, const CBlockIndex*) const override EXCLUSIVE_LOCKS_REQUIRED(::cs_main)
    {
        return std::make_unique<View>();
    }
};

constexpr uint32_t FIXED_EPOCH{9};

struct FromHeight final : instantsend::LockEpochRule, instantsend::ForgetRule {
    int from;
    std::set<uint256> settled;
    bool can_forget{false};
    std::optional<uint256> forget_state;
    std::shared_ptr<std::atomic<int>> asked{std::make_shared<std::atomic<int>>(0)};
    explicit FromHeight(int f) : from{f} {}
    bool CanGiveEpochs() const override { return true; }
    bool Admits(uint32_t epoch) const override { return epoch == FIXED_EPOCH; }
    bool Binds(const InstantSendLock& lock, const CBlockIndex*) const override EXCLUSIVE_LOCKS_REQUIRED(::cs_main) { return !settled.contains(lock.txid); }
    std::optional<std::vector<EpochCandidate>> SignEpochs(const CTransaction&, const CBlockIndex* tip) const override
        EXCLUSIVE_LOCKS_REQUIRED(::cs_main)
    {
        if (Era(tip) == 0) return std::nullopt;
        return std::vector{EpochCandidate{instantsend::EPOCH_DEVELOP, {}}, EpochCandidate{FIXED_EPOCH, {}}};
    }
    uint8_t Era(const CBlockIndex* tip) const override EXCLUSIVE_LOCKS_REQUIRED(::cs_main) { return tip->nHeight + 1 >= from ? 1 : 0; }
    struct View final : ForgetView {
        std::set<uint256> settled;
        std::shared_ptr<std::atomic<int>> asked;
        bool can_forget;
        std::optional<uint256> forget_state;
        View(const FromHeight& rule) : settled{rule.settled}, asked{rule.asked}, can_forget{rule.can_forget}, forget_state{rule.forget_state} {}
        bool Forgotten(const InstantSendLock&) const override { ++*asked; return false; }
        bool BindsNext(const InstantSendLock& lock) const override { return !settled.contains(lock.txid); }
        bool EpochForgotten(uint32_t) const override { return false; }
        std::vector<uint32_t> LiveEpochs() const override { return {FIXED_EPOCH}; }
        bool SettlesForChainLock(const InstantSendLock&) const override { return true; }
        bool CanForgetAnything() const override { return can_forget; }
        std::optional<uint256> ForgetState() const override { return forget_state; }
    };
    std::unique_ptr<const ForgetView> MakeView(const CBlockIndex*, const CBlockIndex*) const override EXCLUSIVE_LOCKS_REQUIRED(::cs_main)
    {
        return std::make_unique<View>(*this);
    }
};

void EnableInstantSend(node::NodeContext& node)
{
    constexpr const char* REGTEST_SPORK_PRIVKEY{"cP4EKFyJsHT39LDqgdcB43Y3YXjNyjb5Fuas1GQSeAtjnZWmZEQK"};
    BOOST_REQUIRE(node.sporkman->SetSporkAddress(Params().SporkAddress()));
    BOOST_REQUIRE(node.sporkman->SetPrivKey(REGTEST_SPORK_PRIVKEY));
    BOOST_REQUIRE(node.sporkman->UpdateSpork(SPORK_2_INSTANTSEND_ENABLED, 0).has_value());
}

InstantSendLockPtr MakeLock(const uint256& txid, std::vector<COutPoint> inputs, uint32_t epoch)
{
    auto islock = std::make_shared<InstantSendLock>();
    islock->txid = txid;
    islock->inputs = std::move(inputs);
    islock->epoch = epoch;
    if (epoch != instantsend::EPOCH_DEVELOP) islock->nVersion = InstantSendLock::EPOCH_VERSION;
    return islock;
}

CTransaction Spending(const COutPoint& outpoint, CAmount amount = COIN)
{
    CMutableTransaction tx;
    tx.vin.emplace_back(outpoint);
    tx.vout.emplace_back(amount, CScript{});
    return CTransaction{tx};
}
} // namespace

BOOST_AUTO_TEST_SUITE(instantsend_epochs_tests)

BOOST_FIXTURE_TEST_CASE(lock_format_and_request_ids_by_epoch, BasicTestingSetup)
{
    const std::vector<COutPoint> inputs{COutPoint{uint256::ONE, 3}};
    auto old_lock{MakeLock(uint256::ONE, inputs, instantsend::EPOCH_DEVELOP)};

    // Epoch 0 is develop's lock byte for byte: the epoch is not serialized, nor in the ids
    DataStream old_bytes{};
    old_bytes << *old_lock;
    DataStream develop_bytes{};
    develop_bytes << uint8_t{1} << old_lock->inputs << old_lock->txid << old_lock->cycleHash << old_lock->sig;
    BOOST_CHECK(old_bytes.str() == develop_bytes.str());
    HashWriter develop_id{};
    develop_id << std::string_view{"islock"} << inputs;
    BOOST_CHECK(old_lock->GetRequestId() == develop_id.GetHash());
    BOOST_CHECK(instantsend::GenInputLockRequestId(inputs[0]) ==
                ::SerializeHash(std::make_pair(std::string_view{"inlock"}, inputs[0])));
    BOOST_CHECK(old_lock->HasKnownVersion());

    // Another epoch is version 2, carries its epoch, and has ids of its own
    auto new_lock{MakeLock(uint256::ONE, inputs, TEST_EPOCH)};
    DataStream new_bytes{};
    new_bytes << *new_lock;
    InstantSendLock read;
    new_bytes >> read;
    BOOST_CHECK_EQUAL(read.nVersion, InstantSendLock::EPOCH_VERSION);
    BOOST_CHECK_EQUAL(read.epoch, TEST_EPOCH);
    BOOST_CHECK(::SerializeHash(read) == ::SerializeHash(*new_lock));
    BOOST_CHECK(::SerializeHash(*new_lock) != ::SerializeHash(*old_lock));
    BOOST_CHECK(new_lock->GetRequestId() != old_lock->GetRequestId());
    BOOST_CHECK(instantsend::GenInputLockRequestId(inputs[0], TEST_EPOCH) != instantsend::GenInputLockRequestId(inputs[0]));
    BOOST_CHECK(instantsend::GenInputLockRequestId(inputs[0], TEST_EPOCH) != instantsend::GenInputLockRequestId(inputs[0], TEST_EPOCH + 1));

    // The vectors of the DIP: input 0x…01:3, under epoch 0, a fixed epoch and a per-event epoch (a raw
    // number, of the reserved rule id 0: the ids do not read the layout)
    for (const auto& [epoch, input_id, lock_id] : {
             std::tuple{instantsend::EPOCH_DEVELOP, "b9c1baac5a326be96416bfa2221345d4207e501efad9fb4a4527ae82af9a4724",
                        "15b1a05f1a90e68d3c16960b739e2709e9926d994622de290705a14ff07fb2ee"},
             std::tuple{instantsend::EPOCH_ECDSA_RETIREMENT, "730812752de9bf9db6b3907735370ec376b96c2ee2c08835f765e85ff1d6436a",
                        "cbc3400f7180d5d7b1af92026f14eec2e98d386d07c3435c1551892e3111ae46"},
             std::tuple{uint32_t{0x80000005}, "09302e6ed2c23f85ee7890068e4267617f29773b4426774a1445a217a82ca57c",
                        "389098131b1826b7d8864da258425e2c02bf311e23cf717777b7dcc84a7a6b51"}}) {
        BOOST_CHECK_EQUAL(instantsend::GenInputLockRequestId(inputs[0], epoch).ToString(), input_id);
        BOOST_CHECK_EQUAL(MakeLock(uint256::ONE, inputs, epoch)->GetRequestId().ToString(), lock_id);
    }

    // From a peer: where no rule gives epochs, every version is read in version 1's layout, as on
    // develop, and a version 2 lock written so is read and then unknown. Where one does, such a lock
    // is no lock rather than a parse error, and one with its epoch is read with it.
    const auto v2_without_epoch = [&] {
        DataStream bytes{};
        bytes << uint8_t{2} << inputs << uint256::ONE << uint256::TWO << old_lock->sig;
        return bytes;
    };
    {
        DataStream bytes{v2_without_epoch()};
        InstantSendLock read_lock;
        BOOST_CHECK(instantsend::UnserializeNetworkLock(bytes, read_lock, /*epochs=*/false));
        BOOST_CHECK_EQUAL(read_lock.nVersion, 2);
        BOOST_CHECK_EQUAL(read_lock.epoch, instantsend::EPOCH_DEVELOP);
        BOOST_CHECK(read_lock.cycleHash == uint256::TWO);
        BOOST_CHECK(!read_lock.HasKnownVersion());
    }
    {
        DataStream bytes{v2_without_epoch()};
        InstantSendLock read_lock;
        BOOST_CHECK(!instantsend::UnserializeNetworkLock(bytes, read_lock, /*epochs=*/true));
    }
    {
        DataStream bytes{};
        bytes << *new_lock;
        InstantSendLock read_lock;
        BOOST_CHECK(instantsend::UnserializeNetworkLock(bytes, read_lock, /*epochs=*/true));
        BOOST_CHECK_EQUAL(read_lock.epoch, TEST_EPOCH);
        BOOST_CHECK(read_lock.HasKnownVersion());
    }
    // A version 1 lock that cannot be read fails as on develop, either way
    for (const bool epochs : {false, true}) {
        DataStream bytes{};
        bytes << uint8_t{1} << inputs;
        InstantSendLock read_lock;
        BOOST_CHECK_THROW(instantsend::UnserializeNetworkLock(bytes, read_lock, epochs), std::ios_base::failure);
    }

    // A version and an epoch that do not go together are unknown
    for (const auto& [version, epoch, known] : {std::tuple{1, 0u, true}, std::tuple{2, 7u, true}, std::tuple{1, 7u, false},
                                                std::tuple{2, 0u, false}, std::tuple{3, 7u, false}}) {
        InstantSendLock lock;
        lock.nVersion = version;
        lock.epoch = epoch;
        BOOST_CHECK_EQUAL(lock.HasKnownVersion(), known);
    }

    // The partition of the numbers: bit 31 an event, bits 30-29 its rule, bit 28 its era, the rest the rule's
    using instantsend::EventEpoch;
    BOOST_CHECK_EQUAL(EventEpoch(instantsend::EVENT_RULE_COLLATERAL, 0, 5), 0xa0000005U);
    BOOST_CHECK_EQUAL(EventEpoch(instantsend::EVENT_RULE_COLLATERAL, 1, 5), 0xb0000005U);
    BOOST_CHECK_EQUAL(EventEpoch(3, 1, 0x0fffffff), 0xffffffffU);
    BOOST_CHECK_EQUAL(EventEpoch(2, 0, 0x0fffffff), 0xcfffffffU);
    for (const uint32_t epoch : {EventEpoch(1, 0, 5), EventEpoch(1, 1, 0x0fffffff), EventEpoch(3, 1, 0)}) {
        BOOST_CHECK(instantsend::IsEventEpoch(epoch));
    }
    BOOST_CHECK_EQUAL(int{instantsend::EventEpochRule(EventEpoch(2, 1, 7))}, 2);
    BOOST_CHECK(instantsend::EventEpochEra(EventEpoch(2, 1, 7)));
    BOOST_CHECK(!instantsend::EventEpochEra(EventEpoch(2, 0, 7)));
    BOOST_CHECK_EQUAL(EventEpoch(2, 1, 7) & instantsend::EPOCH_EVENT_VALUE_MASK, 7U);
    BOOST_CHECK(!instantsend::IsEventEpoch(instantsend::EPOCH_ECDSA_RETIREMENT));
    BOOST_CHECK(!instantsend::IsEventEpoch(instantsend::EPOCH_DEVELOP));
    BOOST_CHECK(!instantsend::IsEventEpoch(0x7fffffff));
}

BOOST_FIXTURE_TEST_CASE(without_a_rule_every_answer_is_develops, NoEpochsChain100Setup)
{
    EnableInstantSend(m_node);
    auto& isman{*m_node.isman};
    const auto& rules{isman.Rules()};
    const CBlockIndex* tip{WITH_LOCK(cs_main, return m_node.chainman->ActiveChain().Tip())};
    BOOST_CHECK(!rules.EpochsPossible());
    BOOST_CHECK(rules.Admits(instantsend::EPOCH_DEVELOP));
    BOOST_CHECK(!rules.Admits(instantsend::EPOCH_ECDSA_RETIREMENT));
    BOOST_CHECK(!rules.Admits(instantsend::EventEpoch(instantsend::EVENT_RULE_COLLATERAL, 0, 1)));
    BOOST_CHECK_EQUAL(WITH_LOCK(cs_main, return rules.Era(tip)), 0);
    BOOST_CHECK(!WITH_LOCK(cs_main, return bool{rules.BindsNothingAfter(tip)}));
    const auto candidates{WITH_LOCK(cs_main, return rules.SignEpochs(Spending(COutPoint{uint256::ONE, 0}), tip))};
    BOOST_REQUIRE_EQUAL(candidates.size(), 1U);
    BOOST_CHECK_EQUAL(candidates[0].epoch, instantsend::EPOCH_DEVELOP);

    // One lock per input, as on develop
    const COutPoint input{GetRandHash(), 0};
    const auto first{MakeLock(GetRandHash(), {input}, instantsend::EPOCH_DEVELOP)};
    const auto second{MakeLock(GetRandHash(), {input}, instantsend::EPOCH_DEVELOP)};
    isman.WriteNewISLock(::SerializeHash(*first), first, std::nullopt);
    BOOST_CHECK(!isman.PreVerifyIsLock(::SerializeHash(*second), second, /*from=*/1));
    BOOST_CHECK(isman.IsLocked(first->txid));
    BOOST_CHECK(isman.CountsAsLocked(first->txid));
    BOOST_CHECK(isman.SettlesForChainLock(first->txid));
    BOOST_CHECK(isman.GetConflictingLock(Spending(input)) == first);
    BOOST_CHECK(isman.RemoveForgottenLocks(tip->nHeight).empty());
    BOOST_CHECK(rules.LiveEpochs() == std::vector<uint32_t>{instantsend::EPOCH_DEVELOP});

    // A lock that a ChainLocked block overrides goes with every lock that builds on it
    const auto child{MakeLock(GetRandHash(), {COutPoint{first->txid, 0}}, instantsend::EPOCH_DEVELOP)};
    isman.WriteNewISLock(::SerializeHash(*child), child, std::nullopt);
    isman.RemoveConflictingLock(::SerializeHash(*first), *first);
    BOOST_CHECK(!isman.IsLocked(first->txid));
    BOOST_CHECK(!isman.IsLocked(child->txid));
}

BOOST_FIXTURE_TEST_CASE(locks_of_two_epochs_are_stored_side_by_side_whatever_came_first, NoEpochsChain100Setup)
{
    EnableInstantSend(m_node);
    auto& isman{*m_node.isman};
    const CBlockIndex* tip{WITH_LOCK(cs_main, return m_node.chainman->ActiveChain().Tip())};
    // Epoch 0 binds the next block, not the one after
    const auto rule{std::make_shared<TestRule>(tip->nHeight + 2)};
    isman.Rules().Register(rule, rule);
    isman.EpochRulesChanged();
    BOOST_CHECK(isman.Rules().EpochsPossible());
    BOOST_CHECK(isman.Rules().Admits(TEST_EPOCH));
    BOOST_CHECK(!isman.Rules().Admits(TEST_EPOCH + 1));
    WITH_LOCK(cs_main, isman.Rules().Refresh(tip, nullptr));

    // The same transaction locked under each epoch (a lock of a newer quorum for a payment an older
    // one locked) is taken in either order
    COutPoint input;
    uint256 paid;
    InstantSendLockPtr old_lock, relock;
    for (const bool old_first : {true, false}) {
        input = COutPoint{GetRandHash(), 0};
        paid = GetRandHash();
        old_lock = MakeLock(paid, {input}, instantsend::EPOCH_DEVELOP);
        relock = MakeLock(paid, {input}, TEST_EPOCH);
        for (const auto& lock : old_first ? std::vector{old_lock, relock} : std::vector{relock, old_lock}) {
            BOOST_CHECK(isman.PreVerifyIsLock(::SerializeHash(*lock), lock, /*from=*/1));
            isman.WriteNewISLock(::SerializeHash(*lock), lock, std::nullopt);
        }
        BOOST_CHECK(isman.IsLocked(paid));
    }
    // Another transaction on the input is in the way of either epoch
    const auto another_old{MakeLock(GetRandHash(), {input}, instantsend::EPOCH_DEVELOP)};
    const auto another_new{MakeLock(GetRandHash(), {input}, TEST_EPOCH)};
    BOOST_CHECK(!isman.PreVerifyIsLock(::SerializeHash(*another_old), another_old, 1));
    BOOST_CHECK(!isman.PreVerifyIsLock(::SerializeHash(*another_new), another_new, 1));
    // and so is a second lock of one epoch for the same transaction
    const auto twice{MakeLock(paid, {input}, TEST_EPOCH)};
    twice->cycleHash = GetRandHash();
    BOOST_CHECK(!isman.PreVerifyIsLock(::SerializeHash(*twice), twice, 1));

    // Two transactions on one input, each locked under its own epoch, keep each other out of
    // every block both locks bind, whatever came first
    const COutPoint contested{GetRandHash(), 0};
    const CTransaction tx_a{Spending(contested, 1)}, tx_b{Spending(contested, 2)};
    const auto lock_a{MakeLock(tx_a.GetHash(), {contested}, instantsend::EPOCH_DEVELOP)};
    const auto lock_b{MakeLock(tx_b.GetHash(), {contested}, TEST_EPOCH)};
    for (const auto& lock : {lock_b, lock_a}) {
        BOOST_CHECK(isman.PreVerifyIsLock(::SerializeHash(*lock), lock, /*from=*/1));
        isman.WriteNewISLock(::SerializeHash(*lock), lock, std::nullopt);
    }
    BOOST_CHECK(isman.GetConflictingLock(tx_a) == lock_b);
    BOOST_CHECK(isman.GetConflictingLock(tx_b) == lock_a);
    // A node holds both whether or not the transaction of the second reached it: the one whose
    // transaction it lacks is held beside one it holds, whether it came first (and waited) or second
    for (const bool waiting_first : {true, false}) {
        const COutPoint spent{GetRandHash(), 0};
        const CTransaction tx_held{Spending(spent, 1)}, tx_unknown{Spending(spent, 2)};
        const auto held{MakeLock(tx_held.GetHash(), {spent}, TEST_EPOCH)};
        const auto unknown{MakeLock(tx_unknown.GetHash(), {spent}, instantsend::EPOCH_DEVELOP)};
        const auto same_epoch{MakeLock(GetRandHash(), {spent}, TEST_EPOCH)};
        if (waiting_first) {
            BOOST_CHECK(!isman.ConflictsWithStoredLock(*unknown));
            BOOST_CHECK(isman.AddPendingISLock(::SerializeHash(*unknown), unknown, /*from=*/1));
            BOOST_CHECK(isman.AddPendingISLock(::SerializeHash(*same_epoch), same_epoch, /*from=*/1));
        }
        isman.WriteNewISLock(::SerializeHash(*held), held, std::nullopt);
        const auto stored{isman.StoreWaitingConflictsOf(*held)};
        if (waiting_first) {
            // (not one of the held lock's own epoch, which would not be taken if it came now,
            // even for the sake of the one of epoch 0 that it conflicts with too)
            BOOST_REQUIRE_EQUAL(stored.size(), 1U);
            BOOST_CHECK(stored[0].second == unknown);
        } else {
            BOOST_CHECK(stored.empty());
            BOOST_CHECK(isman.ConflictsWithStoredLock(*unknown));
            BOOST_CHECK(!isman.ConflictsWithStoredLock(*same_epoch));
            isman.HoldWithoutTx(::SerializeHash(*unknown), unknown);
        }
        BOOST_CHECK(isman.GetConflictingLock(tx_held) == unknown);
        BOOST_CHECK(isman.GetConflictingLock(tx_unknown) == held);
        BOOST_CHECK(isman.IsWaitingForTx(same_epoch->txid) == waiting_first);
        BOOST_CHECK(isman.GetConflictingLock(Spending(spent, 3)) != nullptr);
        // The held lock waits for its transaction, which may then take the place of what conflicts
        // with it in the mempool, and is told of once it arrives; the other was told of when stored
        BOOST_CHECK(isman.IsWaitingForTx(tx_unknown.GetHash()));
        BOOST_CHECK(isman.TakeHeldWithoutTx(::SerializeHash(*unknown)));
        BOOST_CHECK(!isman.TakeHeldWithoutTx(::SerializeHash(*unknown)));
        BOOST_CHECK(!isman.TakeHeldWithoutTx(::SerializeHash(*held)));
    }
    // Of two waiting locks of one epoch that conflict with a lock being stored, one is held, the
    // first a node would have taken: they are checked one at a time
    {
        const COutPoint spent{GetRandHash(), 0};
        const auto held{MakeLock(GetRandHash(), {spent}, TEST_EPOCH)};
        const auto first{MakeLock(GetRandHash(), {spent}, instantsend::EPOCH_DEVELOP)};
        const auto second{MakeLock(GetRandHash(), {spent}, instantsend::EPOCH_DEVELOP)};
        for (const auto& lock : {first, second}) {
            BOOST_CHECK(isman.AddPendingISLock(::SerializeHash(*lock), lock, /*from=*/1));
        }
        isman.WriteNewISLock(::SerializeHash(*held), held, std::nullopt);
        const auto stored{isman.StoreWaitingConflictsOf(*held)};
        BOOST_REQUIRE_EQUAL(stored.size(), 1U);
        BOOST_CHECK(isman.IsWaitingForTx(stored[0].second == first ? second->txid : first->txid));
    }
    {
        // Above the height only epoch 7 binds: the spend it locked may be mined
        LOCK(cs_main);
        CBlockIndex above;
        above.nHeight = tip->nHeight + 1;
        const auto disregard{isman.Rules().BindsNothingAfter(&above)};
        BOOST_CHECK(isman.GetConflictingLock(tx_a, disregard) == lock_b);
        BOOST_CHECK(isman.GetConflictingLock(tx_b, disregard) == nullptr);
    }

    // A lock that a ChainLocked block overrides goes with every lock that builds on it, as on
    // develop, but not with the index entries another lock of its epoch took over from it (the
    // indexes of epoch 7, which no cache hides)
    const auto parent{MakeLock(GetRandHash(), {COutPoint{GetRandHash(), 0}}, TEST_EPOCH)};
    const auto child{MakeLock(GetRandHash(), {COutPoint{parent->txid, 0}}, TEST_EPOCH)};
    const auto successor{MakeLock(GetRandHash(), parent->inputs, TEST_EPOCH)};
    for (const auto& lock : {parent, child, successor}) {
        isman.WriteNewISLock(::SerializeHash(*lock), lock, std::nullopt);
    }
    isman.RemoveConflictingLock(::SerializeHash(*parent), *parent);
    BOOST_CHECK(!isman.IsLocked(parent->txid));
    BOOST_CHECK(!isman.IsLocked(child->txid));
    BOOST_CHECK(isman.GetConflictingLock(Spending(parent->inputs[0])) == successor);
    BOOST_CHECK(isman.CountsAsLocked(successor->txid));
    // A forgotten lock goes by itself: one of another epoch that builds on it binds by its own standing
    const auto old_parent{MakeLock(GetRandHash(), {COutPoint{GetRandHash(), 0}}, instantsend::EPOCH_DEVELOP)};
    const auto new_child{MakeLock(GetRandHash(), {COutPoint{old_parent->txid, 0}}, TEST_EPOCH)};
    for (const auto& lock : {old_parent, new_child}) {
        isman.WriteNewISLock(::SerializeHash(*lock), lock, std::nullopt);
    }

    // Below the height both bind; above it only epoch 7
    const CTransaction spend{Spending(input)};
    {
        LOCK(cs_main);
        BOOST_CHECK(!isman.Rules().BindsNothingAfter(tip)(*old_lock));
        CBlockIndex above;
        above.nHeight = tip->nHeight + 1;
        const auto disregard{isman.Rules().BindsNothingAfter(&above)};
        BOOST_CHECK(disregard(*old_lock));
        BOOST_CHECK(!disregard(*relock));
        const auto conflict{isman.GetConflictingLock(spend, disregard)};
        BOOST_REQUIRE(conflict);
        BOOST_CHECK(::SerializeHash(*conflict) == ::SerializeHash(*relock));
    }
    // What counts as locked is the lock that binds the next block
    BOOST_CHECK(isman.CountsAsLocked(paid));
    CBlockIndex next;
    next.nHeight = tip->nHeight + 1;
    WITH_LOCK(cs_main, isman.Rules().Refresh(&next, nullptr));
    BOOST_CHECK(isman.CountsAsLocked(paid));
    BOOST_CHECK(::SerializeHash(*isman.GetInstantSendLockByTxid(paid)) == ::SerializeHash(*relock));

    // Once a ChainLock reaches the height the old lock is forgotten: absent to every lookup, then
    // removed, and remembered so that it is not asked for again
    CBlockIndex chainlocked;
    chainlocked.nHeight = tip->nHeight + 2;
    BOOST_CHECK(WITH_LOCK(cs_main, return isman.Rules().Refresh(&chainlocked, &chainlocked)));
    BOOST_CHECK(!WITH_LOCK(cs_main, return isman.Rules().Refresh(&chainlocked, &chainlocked)));
    BOOST_CHECK(isman.Rules().EpochForgotten(instantsend::EPOCH_DEVELOP));
    BOOST_CHECK(!isman.Rules().EpochForgotten(TEST_EPOCH));
    BOOST_CHECK(::SerializeHash(*isman.GetConflictingLock(spend)) == ::SerializeHash(*relock));
    BOOST_CHECK(!isman.PreVerifyIsLock(::SerializeHash(*another_new), another_new, 1));
    BOOST_CHECK(isman.PreVerifyIsLock(::SerializeHash(*another_old), another_old, 1));
    BOOST_CHECK(isman.Rules().LiveEpochs() == std::vector<uint32_t>{TEST_EPOCH});
    // (both orders' locks of epoch 0, lock_a, the three held without their transactions, the one
    // left waiting and old_parent)
    const auto removed{isman.RemoveForgottenLocks(tip->nHeight)};
    BOOST_REQUIRE_EQUAL(removed.size(), 8U);
    BOOST_CHECK(std::ranges::all_of(removed, [](const auto& lock) { return lock->epoch == instantsend::EPOCH_DEVELOP; }));
    BOOST_CHECK(std::ranges::any_of(removed, [&](const auto& lock) { return ::SerializeHash(*lock) == ::SerializeHash(*old_lock); }));
    BOOST_CHECK(isman.AlreadyHave(CInv{MSG_ISDLOCK, ::SerializeHash(*old_lock)}));
    BOOST_CHECK(isman.IsLocked(paid));
    BOOST_CHECK(::SerializeHash(*isman.GetInstantSendLockByTxid(paid)) == ::SerializeHash(*relock));
    BOOST_CHECK(isman.RemoveForgottenLocks(tip->nHeight).empty());
    BOOST_CHECK(!isman.IsLocked(old_parent->txid));
    BOOST_CHECK(isman.CountsAsLocked(new_child->txid));
    BOOST_CHECK(isman.CountsAsLocked(lock_b->txid));
    BOOST_CHECK(isman.GetConflictingLock(tx_b) == nullptr);
}

BOOST_FIXTURE_TEST_CASE(every_path_that_acts_on_a_lock_asks_the_rules, NoEpochsChain100Setup)
{
    // Every path that acts on a stored lock goes through one of the questions below, and each
    // answers by the registered rules: a lock of epoch 0 that binds nothing after the tip, then is
    // forgotten
    EnableInstantSend(m_node);
    auto& isman{*m_node.isman};
    const CBlockIndex* tip{WITH_LOCK(cs_main, return m_node.chainman->ActiveChain().Tip())};
    const auto rule{std::make_shared<TestRule>(tip->nHeight + 1)};
    isman.Rules().Register(rule, rule);
    isman.EpochRulesChanged();
    WITH_LOCK(cs_main, isman.Rules().Refresh(tip, nullptr));

    const COutPoint input{GetRandHash(), 0};
    const CTransaction paid{Spending(input, 1)}, other{Spending(input, 2)};
    const auto lock{MakeLock(paid.GetHash(), {input}, instantsend::EPOCH_DEVELOP)};
    const auto waiting{MakeLock(GetRandHash(), {COutPoint{GetRandHash(), 0}}, instantsend::EPOCH_DEVELOP)};
    isman.WriteNewISLock(::SerializeHash(*lock), lock, std::nullopt);
    BOOST_CHECK(isman.AddPendingISLock(::SerializeHash(*waiting), waiting, /*from=*/1));

    {
        LOCK(cs_main);
        // ResolveBlockConflicts: which blocks a lock is held against
        BOOST_CHECK(!isman.Rules().Binds(*lock, tip));
        // AcceptToMemoryPool, ConnectBlock, the miner and the purge of the mempool when the rules
        // change: a conflict, and a lock that waits for its transaction
        const auto disregard{isman.Rules().BindsNothingAfter(tip)};
        BOOST_CHECK(!isman.ConflictingISLockIfAny(other, disregard));
        BOOST_CHECK(!isman.IsWaitingForTx(waiting->txid, disregard));
    }
    // NetInstantSend's purge of mempool conflicts when a lock is stored or its transaction
    // arrives, and its notifications
    BOOST_CHECK(!isman.Rules().BindsNext(*lock));
    // The RPCs, the wallet, the miner, the signer's retries and parent check, and CoinJoin
    BOOST_CHECK(!isman.CountsAsLocked(paid.GetHash()));
    // The ChainLock signer
    BOOST_CHECK(!isman.SettlesForChainLock(paid.GetHash()));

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
    BOOST_CHECK(isman.PreVerifyIsLock(::SerializeHash(*MakeLock(other.GetHash(), {input}, instantsend::EPOCH_DEVELOP)),
                                      MakeLock(other.GetHash(), {input}, instantsend::EPOCH_DEVELOP), /*from=*/1));
    BOOST_CHECK_EQUAL(isman.RemoveForgottenLocks(tip->nHeight).size(), 2U);
    BOOST_CHECK(!isman.IsLocked(paid.GetHash()));
    BOOST_CHECK(isman.AlreadyHave(CInv{MSG_ISDLOCK, ::SerializeHash(*lock)}));
}

BOOST_FIXTURE_TEST_CASE(two_rules_compose_whatever_order_they_were_registered_in, NoEpochsChain100Setup)
{
    EnableInstantSend(m_node);
    const CBlockIndex* tip{WITH_LOCK(cs_main, return m_node.chainman->ActiveChain().Tip())};
    CBlockIndex later;
    later.nHeight = tip->nHeight + 1;
    const COutPoint plain{GetRandHash(), 0}, marked_a{GetRandHash(), 5}, marked_b{GetRandHash(), 6};
    CMutableTransaction both;
    both.vin = {CTxIn{marked_a}, CTxIn{marked_b}};
    both.vout.emplace_back(COIN, CScript{});
    CMutableTransaction mixed;
    mixed.vin = {CTxIn{plain}, CTxIn{marked_a}};
    mixed.vout.emplace_back(COIN, CScript{});

    using instantsend::EventEpoch;
    using instantsend::EVENT_RULE_COLLATERAL;
    const auto epochs_of = [](const std::vector<EpochCandidate>& candidates) {
        std::vector<uint32_t> epochs;
        epochs.reserve(candidates.size());
        for (const auto& candidate : candidates) epochs.push_back(candidate.epoch);
        return epochs;
    };
    std::vector<std::vector<uint32_t>> answers[2];
    for (const bool event_rule_first : {true, false}) {
        llmq::CInstantSendManager isman{*m_node.sporkman, util::DbWrapperParams{.path = m_args.GetDataDirNet(), .memory = true, .wipe = true}};
        const auto event_rule{std::make_shared<MarkedOutpoints>(isman.Rules())};
        event_rule->marked = {marked_a, marked_b};
        const auto fixed_rule{std::make_shared<FromHeight>(later.nHeight + 1)};
        if (event_rule_first) isman.Rules().Register(event_rule, event_rule);
        isman.Rules().Register(fixed_rule, fixed_rule);
        if (!event_rule_first) isman.Rules().Register(event_rule, event_rule);
        isman.EpochRulesChanged();
        const auto& rules{isman.Rules()};

        // Each admits its own epochs only
        BOOST_CHECK(rules.Admits(EventEpoch(EVENT_RULE_COLLATERAL, 0, 5)));
        BOOST_CHECK(rules.Admits(EventEpoch(EVENT_RULE_COLLATERAL, 1, 5)));
        BOOST_CHECK(!rules.Admits(EventEpoch(2, 0, 5)));
        BOOST_CHECK(rules.Admits(FIXED_EPOCH));
        BOOST_CHECK(!rules.Admits(FIXED_EPOCH + 1));

        auto& answer{answers[event_rule_first]};
        LOCK(cs_main);
        for (const CBlockIndex* at : {tip, static_cast<const CBlockIndex*>(&later)}) {
            // Era 0 until the fixed rule has a say, 1 from then on
            BOOST_CHECK_EQUAL(rules.Era(at), at == tip ? 0 : 1);
            for (const CTransaction& tx : {Spending(plain), Spending(marked_a), CTransaction{both}, CTransaction{mixed}}) {
                answer.push_back(epochs_of(rules.SignEpochs(tx, at)));
            }
        }
    }
    // Registration order does not matter
    BOOST_CHECK(answers[0] == answers[1]);
    const std::vector<std::vector<uint32_t>> expected{
        // No rule has a say on a plain spend: epoch 0. The event rule's epoch, in era 0, for a marked
        // one, alone or with a plain input; nothing for a spend of two, which the event rule vetoes
        {instantsend::EPOCH_DEVELOP}, {EventEpoch(EVENT_RULE_COLLATERAL, 0, 5)}, {}, {EventEpoch(EVENT_RULE_COLLATERAL, 0, 5)},
        // Once the fixed rule has its say: its epochs for a plain spend, epoch 0 last; the event epoch
        // (now of era 1) alone for a marked one, which does not fall back to the fixed rule's; and
        // still nothing for a spend of two
        {FIXED_EPOCH, instantsend::EPOCH_DEVELOP},
        {EventEpoch(EVENT_RULE_COLLATERAL, 1, 5)},
        {},
        {EventEpoch(EVENT_RULE_COLLATERAL, 1, 5)}};
    BOOST_CHECK(answers[1] == expected);

    // A rule may keep a lock that binds nothing for the ChainLock signer, and only for it; a view
    // that can forget nothing spares the scan of the stored locks
    llmq::CInstantSendManager isman{*m_node.sporkman, util::DbWrapperParams{.path = m_args.GetDataDirNet(), .memory = true, .wipe = true}};
    const auto fixed_rule{std::make_shared<FromHeight>(later.nHeight + 1)};
    const auto kept{MakeLock(GetRandHash(), {COutPoint{GetRandHash(), 0}}, FIXED_EPOCH)};
    fixed_rule->settled = {kept->txid};
    isman.Rules().Register(fixed_rule, fixed_rule);
    isman.EpochRulesChanged();
    WITH_LOCK(cs_main, isman.Rules().Refresh(&later, nullptr));
    isman.WriteNewISLock(::SerializeHash(*kept), kept, std::nullopt);
    BOOST_CHECK(!WITH_LOCK(cs_main, return isman.Rules().Binds(*kept, &later)));
    BOOST_CHECK(!isman.CountsAsLocked(kept->txid));
    BOOST_CHECK(isman.SettlesForChainLock(kept->txid));
    const auto scanned = [&] {
        const int asked_before{*fixed_rule->asked};
        BOOST_CHECK(isman.RemoveForgottenLocks(later.nHeight).empty());
        return *fixed_rule->asked != asked_before;
    };
    BOOST_CHECK(!scanned());
    // Where it may, the stored locks are scanned at the first view, then only when what it may
    // forget changes, not at every view
    const auto refresh = [&](bool can_forget, std::optional<uint256> forget_state) {
        fixed_rule->can_forget = can_forget;
        fixed_rule->forget_state = forget_state;
        WITH_LOCK(cs_main, isman.Rules().Refresh(&later, nullptr));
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

BOOST_FIXTURE_TEST_CASE(one_read_tells_a_masternode_its_vote_on_an_input, NoEpochsChain100Setup)
{
    auto& isman{*m_node.isman};
    const auto rule{std::make_shared<ManyEpochs>()};
    isman.Rules().Register(rule, rule);
    isman.EpochRulesChanged();
    WITH_LOCK(cs_main, isman.Rules().Refresh(m_node.chainman->ActiveChain().Tip(), nullptr));
    const auto& rules{isman.Rules()};
    using instantsend::OwnVoteBarring;

    const COutPoint input{GetRandHash(), 0};
    const uint256 a{GetRandHash()}, b{GetRandHash()};
    const auto bars = [&](const COutPoint& outpoint, const uint256& txid, uint32_t epoch) {
        return OwnVoteBarring(isman.GetOwnInputVotes(outpoint), txid, epoch, rules) != nullptr;
    };
    BOOST_CHECK(isman.GetOwnInputVotes(input).empty());
    BOOST_CHECK(!bars(input, b, Event(1)));

    // One vote, for a, in one of the epochs: whether it bars another vote takes one read
    isman.WriteOwnInputVote(input, {Event(5000), a, 1000});
    const auto own{isman.GetOwnInputVotes(input)};
    BOOST_REQUIRE_EQUAL(own.size(), 1U);
    BOOST_CHECK_EQUAL(own[0].epoch, Event(5000));
    BOOST_CHECK(own[0].txid == a);
    // It bars a vote for another transaction in any other epoch, that of develop's locks included
    for (const uint32_t epoch : {Event(0), Event(9999), instantsend::EPOCH_DEVELOP, instantsend::EPOCH_ECDSA_RETIREMENT}) {
        BOOST_CHECK(bars(input, b, epoch));
    }
    // not one in its own epoch (that is the vote on the same request id), nor one for a itself
    BOOST_CHECK(!bars(input, b, Event(5000)));
    BOOST_CHECK(!bars(input, a, Event(7)));
    // A later vote for a in an epoch whose votes no longer count keeps the earlier one, which still bars
    isman.WriteOwnInputVote(input, {Event(LIVE_EPOCHS), a, 2000});
    BOOST_CHECK_EQUAL(isman.GetOwnInputVotes(input).size(), 2U);
    BOOST_CHECK(bars(input, b, Event(7)));
    // A vote only in such an epoch bars nothing
    const COutPoint other_input{GetRandHash(), 0};
    const instantsend::OwnInputVote uncast{Event(LIVE_EPOCHS + 1), a, 2000};
    isman.WriteOwnInputVote(other_input, uncast);
    BOOST_CHECK(!bars(other_input, b, Event(7)));
    // A vote that was recorded but not cast goes
    isman.EraseOwnInputVote(other_input, uncast);
    BOOST_CHECK(isman.GetOwnInputVotes(other_input).empty());

    // The votes go as the masternode's votes do, by when they were cast, each by itself
    isman.CleanupOwnInputVotes(1500);
    BOOST_REQUIRE_EQUAL(isman.GetOwnInputVotes(input).size(), 1U);
    BOOST_CHECK(!bars(input, b, Event(7)));
    isman.CleanupOwnInputVotes(2500);
    BOOST_CHECK(isman.GetOwnInputVotes(input).empty());
}

BOOST_AUTO_TEST_SUITE_END()
