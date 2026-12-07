// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <instantsend/epochs.h>

#include <algorithm>
#include <cassert>
#include <utility>

namespace instantsend {

void LockRules::Register(std::shared_ptr<const LockEpochRule> rule, std::shared_ptr<const ForgetRule> forget)
{
    assert(rule && forget);
    LOCK(m_mutex);
    m_rules.push_back({std::move(rule), std::move(forget)});
}

std::vector<LockRules::Registered> LockRules::GetRules() const
{
    LOCK(m_mutex);
    return m_rules;
}

std::vector<std::shared_ptr<const ForgetView>> LockRules::GetViews() const
{
    LOCK(m_mutex);
    return m_views;
}

bool LockRules::EpochsPossible() const
{
    return std::ranges::any_of(GetRules(), [](const auto& r) { return r.rule->CanGiveEpochs(); });
}

bool LockRules::Admits(uint32_t epoch) const
{
    if (epoch == EPOCH_DEVELOP) return true;
    return std::ranges::any_of(GetRules(), [&](const auto& r) { return r.rule->CanGiveEpochs() && r.rule->Admits(epoch); });
}

bool LockRules::Binds(const InstantSendLock& lock, const CBlockIndex* pindexPrev) const
{
    return std::ranges::all_of(GetRules(), [&](const auto& r) EXCLUSIVE_LOCKS_REQUIRED(::cs_main) {
        return !r.rule->CanGiveEpochs() || r.rule->Binds(lock, pindexPrev);
    });
}

LockRules::DisregardLock LockRules::BindsNothingAfter(const CBlockIndex* pindexPrev) const
{
    if (!EpochsPossible()) return {};
    return [this, pindexPrev](const InstantSendLock& lock) EXCLUSIVE_LOCKS_REQUIRED(::cs_main) { return !Binds(lock, pindexPrev); };
}

std::vector<EpochCandidate> LockRules::SignEpochs(const CTransaction& tx, const CBlockIndex* tip) const
{
    std::vector<std::shared_ptr<const LockEpochRule>> rules;
    for (const auto& r : GetRules()) {
        if (r.rule->CanGiveEpochs()) rules.push_back(r.rule);
    }
    if (rules.empty()) return {{EPOCH_DEVELOP, {}}};
    std::vector<EpochCandidate> candidates;
    bool said{false};
    for (const auto& rule : rules) {
        auto own{rule->SignEpochs(tx, tip)};
        if (!own) continue;
        if (own->empty()) return {};
        said = true;
        for (auto& candidate : *own) {
            const auto same{std::ranges::find(candidates, candidate.epoch, &EpochCandidate::epoch)};
            if (same == candidates.end()) {
                candidates.push_back(std::move(candidate));
            } else if (candidate.quorum_ok) {
                same->quorum_ok = [a = std::move(same->quorum_ok), b = std::move(candidate.quorum_ok)](const llmq::CQuorum& quorum) {
                    return (!a || a(quorum)) && b(quorum);
                };
            }
        }
    }
    if (!said) candidates.push_back({EPOCH_DEVELOP, {}});
    // An event epoch a rule gives the transaction is the epoch it is signed under: it does not fall
    // back to a fixed one, whose quorums another rule lets sign it, when that epoch's may not
    if (std::ranges::any_of(candidates, [](const EpochCandidate& c) { return IsEventEpoch(c.epoch); })) {
        std::erase_if(candidates, [](const EpochCandidate& c) { return !IsEventEpoch(c.epoch); });
    }
    // (event epochs, then fixed ones, then develop's)
    std::ranges::sort(candidates, {}, [](const EpochCandidate& c) {
        return std::pair{IsEventEpoch(c.epoch) ? 0 : c.epoch != EPOCH_DEVELOP ? 1 : 2, c.epoch};
    });
    // (asked when a quorum is selected, with cs_main held then: the tip is that of this call)
    for (auto& candidate : candidates) {
        candidate.quorum_ok = [rules, tip, epoch = candidate.epoch, own = std::move(candidate.quorum_ok)](const llmq::CQuorum& quorum) {
            if (own && !own(quorum)) return false;
            LOCK(::cs_main);
            return std::ranges::all_of(rules, [&](const auto& rule) EXCLUSIVE_LOCKS_REQUIRED(::cs_main) {
                return rule->QuorumMaySign(epoch, quorum, tip);
            });
        };
    }
    return candidates;
}

uint8_t LockRules::Era(const CBlockIndex* tip) const
{
    return std::ranges::any_of(GetRules(), [&](const auto& r) EXCLUSIVE_LOCKS_REQUIRED(::cs_main) {
        return r.rule->CanGiveEpochs() && r.rule->Era(tip) != 0;
    }) ? 1 : 0;
}

bool LockRules::Refresh(const CBlockIndex* tip, const CBlockIndex* best_chainlocked)
{
    std::vector<std::shared_ptr<const ForgetView>> views;
    std::vector<uint256> states;
    for (const auto& r : GetRules()) {
        if (!r.rule->CanGiveEpochs()) continue;
        views.push_back(r.forget->MakeView(tip, best_chainlocked));
        states.push_back(views.back()->SigningState());
    }
    LOCK(m_mutex);
    const bool changed{states != m_signing_states};
    m_views = std::move(views);
    m_signing_states = std::move(states);
    return changed;
}

bool LockRules::Forgotten(const InstantSendLock& lock) const
{
    return std::ranges::any_of(GetViews(), [&](const auto& view) { return view->Forgotten(lock); });
}

bool LockRules::BindsNext(const InstantSendLock& lock) const
{
    return std::ranges::all_of(GetViews(), [&](const auto& view) { return view->BindsNext(lock); });
}

bool LockRules::EpochForgotten(uint32_t epoch) const
{
    return std::ranges::any_of(GetViews(), [&](const auto& view) { return view->EpochForgotten(epoch); });
}

bool LockRules::SettlesForChainLock(const InstantSendLock& lock) const
{
    return std::ranges::all_of(GetViews(), [&](const auto& view) { return view->SettlesForChainLock(lock); });
}

bool LockRules::TakeForgetScan()
{
    const auto views{GetViews()};
    if (std::ranges::none_of(views, [](const auto& view) { return view->CanForgetAnything(); })) {
        // (a view may forget again in a state it scanned in before: that is a change too)
        WITH_LOCK(m_mutex, m_scanned_forget_states.reset());
        return false;
    }
    std::vector<std::optional<uint256>> states;
    states.reserve(views.size());
    for (const auto& view : views) states.push_back(view->ForgetState());
    const bool known{std::ranges::all_of(states, [](const auto& state) { return state.has_value(); })};
    LOCK(m_mutex);
    if (known && m_scanned_forget_states == states) return false;
    m_scanned_forget_states = std::move(states);
    return true;
}

bool LockRules::EpochLive(uint32_t epoch) const
{
    const auto views{GetViews()};
    if (std::ranges::any_of(views, [&](const auto& view) { return view->EpochForgotten(epoch); })) return false;
    return epoch == EPOCH_DEVELOP || std::ranges::any_of(views, [&](const auto& view) { return view->EpochLive(epoch); });
}

std::vector<uint32_t> LockRules::LiveEpochs() const
{
    const auto views{GetViews()};
    const auto forgotten = [&](uint32_t epoch) { return std::ranges::any_of(views, [&](const auto& view) { return view->EpochForgotten(epoch); }); };
    std::vector<uint32_t> epochs;
    if (!forgotten(EPOCH_DEVELOP)) epochs.push_back(EPOCH_DEVELOP);
    for (const auto& view : views) {
        for (const uint32_t epoch : view->LiveEpochs()) {
            if (epoch != EPOCH_DEVELOP && !forgotten(epoch) && std::ranges::find(epochs, epoch) == epochs.end()) epochs.push_back(epoch);
        }
    }
    return epochs;
}
} // namespace instantsend
