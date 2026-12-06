// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <pqsig/retirement.h>

#include <addresstype.h>
#include <chain.h>
#include <consensus/params.h>
#include <crypto/common.h>
#include <crypto/sha256.h>
#include <deploymentstatus.h>
#include <hash.h>
#include <instantsend/lock.h>
#include <script/interpreter.h>
#include <script/solver.h>
#include <versionbits.h>

#include <algorithm>
#include <atomic>
#include <cassert>

namespace pqsig {

const std::string TRIPWIRE_TAG{"Dash PQ tripwire: secp256k1 point with unknown discrete logarithm"};

CPubKey DeriveTripwirePubKey()
{
    for (uint32_t counter = 0;; ++counter) {
        unsigned char data[CPubKey::COMPRESSED_SIZE];
        unsigned char ser_counter[4];
        WriteBE32(ser_counter, counter);
        data[0] = 0x02;
        CSHA256().Write(reinterpret_cast<const unsigned char*>(TRIPWIRE_TAG.data()), TRIPWIRE_TAG.size()).Write(ser_counter, 4).Finalize(data + 1);
        const CPubKey key{data};
        if (key.IsFullyValid()) return key;
    }
}

const CPubKey& TripwirePubKey()
{
    static const CPubKey key{DeriveTripwirePubKey()};
    return key;
}

CPubKey TripwirePubKeyFor(const Consensus::Params& params)
{
    if (!params.pqTestTripwirePubKey.empty()) return CPubKey{params.pqTestTripwirePubKey};
    return TripwirePubKey();
}

CScript TripwireP2PK(const CPubKey& key)
{
    return GetScriptForRawPubKey(key);
}

CScript TripwireP2PKH(const CPubKey& key)
{
    return GetScriptForDestination(PKHash(key));
}

bool IsTripwireScript(const CScript& script, const CPubKey& key)
{
    // The sizes of the two scripts, before building them to compare
    if (script.size() != CPubKey::COMPRESSED_SIZE + 2 && script.size() != 25) return false;
    return script == TripwireP2PK(key) || script == TripwireP2PKH(key);
}

RetirementState GetRetirementState(const CBlockIndex* pindexPrev, const Consensus::Params& params,
                                   VersionBitsCache& versionbitscache, const std::set<const CBlockIndex*>& tripwire_blocks)
{
    RetirementState state;
    if (pindexPrev == nullptr) return state;

    state.pq_active = DeploymentActiveAfter(pindexPrev, params, Consensus::DEPLOYMENT_PQAI2, versionbitscache);
    if (!state.pq_active) return state;
    const int pq_height{versionbitscache.StateSinceHeight(pindexPrev, params, Consensus::DEPLOYMENT_PQAI2)};

    for (const CBlockIndex* marked : tripwire_blocks) {
        // A proof counts only in a block for which post-quantum outputs are active
        if (marked->nHeight < pq_height) continue;
        if (marked->nHeight > pindexPrev->nHeight || pindexPrev->GetAncestor(marked->nHeight) != marked) continue;
        if (!state.tripwire_height || marked->nHeight < *state.tripwire_height) state.tripwire_height = marked->nHeight;
    }

    state.retirement_foreseen = state.tripwire_height.has_value();
    if (state.tripwire_height) {
        assert(params.nPQRetirementGrace >= 1);
        state.retirement_height = *state.tripwire_height + params.nPQRetirementGrace;
        state.ecdsa_retired = pindexPrev->nHeight + 1 >= *state.retirement_height;
    }
    return state;
}

bool LockBinds(const RetirementState& state, uint32_t epoch, std::optional<int> cycle_height, int retirement_grace)
{
    if (!state.ecdsa_retired) return true;
    const bool old_era_epoch{epoch == instantsend::EPOCH_DEVELOP || (instantsend::IsEventEpoch(epoch) && !instantsend::EventEpochEra(epoch))};
    return !old_era_epoch && cycle_height.has_value() && state.retirement_height.has_value() &&
           *cycle_height >= *state.retirement_height - retirement_grace;
}

bool LockForgotten(const RetirementState& state, uint32_t epoch, std::optional<int> cycle_height, std::optional<int> chainlocked_height)
{
    if (!state.tripwire_height || !state.retirement_height || !chainlocked_height || *chainlocked_height < *state.retirement_height) {
        return false;
    }
    return epoch == instantsend::EPOCH_DEVELOP || (instantsend::IsEventEpoch(epoch) && !instantsend::EventEpochEra(epoch)) ||
           (cycle_height && *cycle_height < *state.tripwire_height);
}

bool MasternodePayoutsAllowed(const RetirementState& state, int height, const Consensus::Params& params)
{
    return state.pq_active && (height >= params.PQMasternodePayoutHeight ||
                               (params.fPQMasternodePayoutsWithRetirement && state.retirement_foreseen));
}

uint256 TripwireMarkParamsHash(const Consensus::Params& params)
{
    HashWriter hasher{};
    hasher << std::string{"DashPQ/tripwire marks"} << PQ_RULES_REVISION << Span{TripwirePubKeyFor(params)};
    {
        const Consensus::BIP9Deployment& deployment{params.vDeployments[Consensus::DEPLOYMENT_PQAI2]};
        hasher << deployment.bit << deployment.nStartTime << deployment.nTimeout << deployment.min_activation_height
               << deployment.nWindowSize << deployment.nThresholdStart << deployment.nThresholdMin
               << deployment.nFalloffCoeff << deployment.useEHF;
    }
    hasher << params.nPQRetirementGrace << params.PQMasternodePayoutHeight << params.fPQMasternodePayoutsWithRetirement;
    return hasher.GetSHA256();
}

unsigned int ScriptFlagsFor(const RetirementState& state)
{
    unsigned int flags{SCRIPT_VERIFY_NONE};
    if (state.pq_active) flags |= SCRIPT_VERIFY_PQ;
    if (state.ecdsa_retired) flags |= SCRIPT_VERIFY_ECDSA_RETIRED;
    return flags;
}

unsigned int PQScriptFlagsMask()
{
    return SCRIPT_VERIFY_PQ | SCRIPT_VERIFY_ECDSA_RETIRED;
}

static std::atomic<bool> g_outputs_active_at_tip{false};

static std::atomic<bool> g_instantsend_cutoff_at_tip{false};
static std::atomic<bool> g_ecdsa_retired_at_tip{false};

bool AreOutputsActiveAtTip() { return g_outputs_active_at_tip; }
void SetOutputsActiveAtTip(bool active)
{
    g_outputs_active_at_tip = active;
    SetPQOutputsDescribed(active);
}
bool IsInstantSendCutoffAtTip() { return g_instantsend_cutoff_at_tip; }
bool IsEcdsaRetiredAtTip() { return g_ecdsa_retired_at_tip; }

void SetStateAtTip(const RetirementState& state)
{
    SetOutputsActiveAtTip(state.pq_active);
    g_instantsend_cutoff_at_tip = state.retirement_foreseen;
    g_ecdsa_retired_at_tip = state.ecdsa_retired;
}

static std::atomic<bool> g_tracks_tripwire{true};

bool TracksTripwire() { return g_tracks_tripwire; }
void SetTracksTripwire(bool tracks) { g_tracks_tripwire = tracks; }

} // namespace pqsig
