// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <pqsig/rules.h>

#include <chain.h>
#include <consensus/params.h>
#include <deploymentstatus.h>
#include <hash.h>
#include <script/interpreter.h>
#include <script/solver.h>
#include <versionbits.h>

#include <atomic>

namespace pqsig {

PQState GetPQState(const CBlockIndex* pindexPrev, const Consensus::Params& params, VersionBitsCache& versionbitscache)
{
    PQState state;
    if (pindexPrev == nullptr) return state;
    state.pq_active = DeploymentActiveAfter(pindexPrev, params, Consensus::DEPLOYMENT_PQAI2, versionbitscache);
    // (without post-quantum outputs a frozen coin would have nowhere to go)
    if (!state.pq_active) return state;
    const ThresholdState freeze{versionbitscache.State(pindexPrev, params, Consensus::DEPLOYMENT_ECDSA_FREEZE)};
    state.freeze_active = freeze == ThresholdState::ACTIVE;
    state.freeze_locked_in = state.freeze_active || freeze == ThresholdState::LOCKED_IN;
    return state;
}

bool MasternodePayoutsAllowed(const PQState& state, int height, const Consensus::Params& params)
{
    return state.pq_active && (height >= params.PQMasternodePayoutHeight ||
                               (params.fPQMasternodePayoutsWithFreeze && state.freeze_locked_in));
}

uint256 PQRulesParamsHash(const Consensus::Params& params)
{
    HashWriter hasher{};
    hasher << std::string{"DashPQ/rules params"} << PQRulesParamsOf(params);
    return hasher.GetSHA256();
}

static PQRulesParams::Deployment DeploymentOf(const Consensus::BIP9Deployment& d)
{
    return {d.bit, d.nStartTime, d.nTimeout, d.min_activation_height, d.nWindowSize, d.nThresholdStart, d.nThresholdMin,
            d.nFalloffCoeff, d.useEHF};
}

static void ApplyDeployment(Consensus::BIP9Deployment& d, const PQRulesParams::Deployment& from)
{
    d.bit = from.bit;
    d.nStartTime = from.start;
    d.nTimeout = from.timeout;
    d.min_activation_height = from.min_activation_height;
    d.nWindowSize = from.window;
    d.nThresholdStart = from.threshold_start;
    d.nThresholdMin = from.threshold_min;
    d.nFalloffCoeff = from.falloff;
    d.useEHF = from.use_ehf;
}

PQRulesParams PQRulesParamsOf(const Consensus::Params& params)
{
    return {PQ_RULES_REVISION, DeploymentOf(params.vDeployments[Consensus::DEPLOYMENT_PQAI2]),
            DeploymentOf(params.vDeployments[Consensus::DEPLOYMENT_ECDSA_FREEZE]), params.PQMasternodePayoutHeight,
            params.fPQMasternodePayoutsWithFreeze};
}

void ApplyPQRulesParams(Consensus::Params& params, const PQRulesParams& rules)
{
    ApplyDeployment(params.vDeployments[Consensus::DEPLOYMENT_PQAI2], rules.outputs);
    ApplyDeployment(params.vDeployments[Consensus::DEPLOYMENT_ECDSA_FREEZE], rules.freeze);
    params.PQMasternodePayoutHeight = rules.payout_height;
    params.fPQMasternodePayoutsWithFreeze = rules.payouts_with_freeze;
}

int FirstHeightJudgedOtherwise(const CChain& chain, const Consensus::Params& old_params, const Consensus::Params& new_params,
                               bool revision_changed)
{
    VersionBitsCache old_cache, new_cache;
    for (int height = 1; height <= chain.Height(); ++height) {
        const CBlockIndex* const prev{chain[height - 1]};
        const PQState was{GetPQState(prev, old_params, old_cache)};
        const PQState is{GetPQState(prev, new_params, new_cache)};
        if (revision_changed && (was.pq_active || is.pq_active)) return height;
        if (was.pq_active != is.pq_active || was.freeze_locked_in != is.freeze_locked_in || was.freeze_active != is.freeze_active ||
            MasternodePayoutsAllowed(was, height, old_params) != MasternodePayoutsAllowed(is, height, new_params)) {
            return height;
        }
    }
    return chain.Height() + 1;
}

bool CanTellWhereJudgedOtherwise(const PQRulesParams& recorded, const PQRulesParams& now)
{
    const auto readable{[](const PQRulesParams::Deployment& was, const PQRulesParams::Deployment& is) {
        return !was.use_ehf || was.start == Consensus::BIP9Deployment::NEVER_ACTIVE || (was.start == is.start && was.bit == is.bit);
    }};
    return readable(recorded.outputs, now.outputs) && readable(recorded.freeze, now.freeze);
}

unsigned int ScriptFlagsFor(const PQState& state)
{
    return state.pq_active ? SCRIPT_VERIFY_PQ : SCRIPT_VERIFY_NONE;
}

unsigned int PQScriptFlagsMask()
{
    return SCRIPT_VERIFY_PQ;
}

static std::atomic<bool> g_outputs_active_at_tip{false};
static std::atomic<bool> g_freeze_locked_in_at_tip{false};

bool AreOutputsActiveAtTip() { return g_outputs_active_at_tip; }
void SetOutputsActiveAtTip(bool active)
{
    g_outputs_active_at_tip = active;
    SetPQOutputsDescribed(active);
}
bool IsFreezeLockedInAtTip() { return g_freeze_locked_in_at_tip; }

void SetStateAtTip(const PQState& state)
{
    SetOutputsActiveAtTip(state.pq_active);
    g_freeze_locked_in_at_tip = state.freeze_locked_in;
}

static std::atomic<bool> g_tracks_pq_rules{true};

bool TracksPQRules() { return g_tracks_pq_rules; }
void SetTracksPQRules(bool tracks) { g_tracks_pq_rules = tracks; }

} // namespace pqsig
