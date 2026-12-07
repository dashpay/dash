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
    hasher << std::string{"DashPQ/rules params"} << PQ_RULES_REVISION;
    for (const Consensus::DeploymentPos pos : {Consensus::DEPLOYMENT_PQAI2, Consensus::DEPLOYMENT_ECDSA_FREEZE}) {
        const Consensus::BIP9Deployment& deployment{params.vDeployments[pos]};
        hasher << deployment.bit << deployment.nStartTime << deployment.nTimeout << deployment.min_activation_height
               << deployment.nWindowSize << deployment.nThresholdStart << deployment.nThresholdMin
               << deployment.nFalloffCoeff << deployment.useEHF;
    }
    hasher << params.PQMasternodePayoutHeight << params.fPQMasternodePayoutsWithFreeze;
    return hasher.GetSHA256();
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
