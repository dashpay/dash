// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <instantsend/lockrules.h>

#include <algorithm>
#include <cassert>
#include <utility>

namespace instantsend {

void LockRules::Register(std::shared_ptr<const LockRule> rule)
{
    assert(rule);
    LOCK(m_mutex);
    m_rules.push_back(std::move(rule));
    m_scanned_forget_states.reset();
}

std::vector<std::shared_ptr<const LockRule>> LockRules::GetRules() const
{
    LOCK(m_mutex);
    return m_rules;
}

std::vector<std::shared_ptr<const LockView>> LockRules::GetViews() const
{
    LOCK(m_mutex);
    return m_views;
}

bool LockRules::CanApply() const
{
    return std::ranges::any_of(GetRules(), [](const auto& rule) { return rule->CanApply(); });
}

bool LockRules::Binds(const InstantSendLock& lock, const CBlockIndex* pindexPrev) const
{
    return std::ranges::all_of(GetRules(), [&](const auto& rule) EXCLUSIVE_LOCKS_REQUIRED(::cs_main) {
        return !rule->CanApply() || rule->Binds(lock, pindexPrev);
    });
}

LockRules::DisregardLock LockRules::BindsNothingAfter(const CBlockIndex* pindexPrev) const
{
    if (!CanApply()) return {};
    return [this, pindexPrev](const InstantSendLock& lock) EXCLUSIVE_LOCKS_REQUIRED(::cs_main) { return !Binds(lock, pindexPrev); };
}

void LockRules::Refresh(const CBlockIndex* tip, const CBlockIndex* best_chainlocked)
{
    std::vector<std::shared_ptr<const LockView>> views;
    for (const auto& rule : GetRules()) {
        if (rule->CanApply()) views.push_back(rule->MakeView(tip, best_chainlocked));
    }
    LOCK(m_mutex);
    m_views = std::move(views);
}

bool LockRules::Forgotten(const InstantSendLock& lock) const
{
    return std::ranges::any_of(GetViews(), [&](const auto& view) { return view->Forgotten(lock); });
}

bool LockRules::BindsNext(const InstantSendLock& lock) const
{
    return std::ranges::all_of(GetViews(), [&](const auto& view) { return view->BindsNext(lock); });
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
} // namespace instantsend
