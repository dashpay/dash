// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <bls/bls24_enabled.h>

#include <atomic>

namespace bls24 {
static std::atomic<bool> g_enabled{false};
static thread_local int t_without_curve{0};
bool Enabled() { return t_without_curve == 0 && g_enabled.load(std::memory_order_relaxed); }
void SetEnabled(bool enabled) { g_enabled.store(enabled, std::memory_order_relaxed); }
WithoutCurve::WithoutCurve() { ++t_without_curve; }
WithoutCurve::~WithoutCurve() { --t_without_curve; }
} // namespace bls24
