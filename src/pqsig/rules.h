// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_PQSIG_RULES_H
#define BITCOIN_PQSIG_RULES_H

#include <consensus/amount.h>
#include <serialize.h>
#include <uint256.h>

#include <cstdint>

class CBlockIndex;
class CChain;
class VersionBitsCache;
namespace Consensus {
struct Params;
} // namespace Consensus

/**
 * The post-quantum rules of a block: whether post-quantum outputs are active (DEPLOYMENT_PQAI2),
 * and the ECDSA freeze (DEPLOYMENT_ECDSA_FREEZE), which applies only where the outputs are active.
 * Once the freeze is active, an input that spends
 * an output worth more than ECDSA_FREEZE_MIN_EXCLUSIVE, and whose scripts check an ECDSA signature
 * and no post-quantum one, is invalid (SCRIPT_VERIFY_ECDSA_FROZEN, set per input by
 * CheckInputScripts). An input that a rule exempts, such as a masternode collateral that can go
 * to its withdrawal address only, is not frozen.
 */
namespace pqsig {
/** An input that spends more than this is frozen if it rests on ECDSA alone. */
inline constexpr CAmount ECDSA_FREEZE_MIN_EXCLUSIVE{100 * COIN};
inline constexpr bool IsFreezeAmount(CAmount value) { return value > ECDSA_FREEZE_MIN_EXCLUSIVE; }

struct PQState {
    //! Whether post-quantum outputs are active for the next block.
    bool pq_active{false};
    //! Whether the freeze is locked in or active for the next block: masternodes lock no transaction that it makes invalid, and wallets create no output that it freezes.
    bool freeze_locked_in{false};
    //! Whether the freeze applies to the next block.
    bool freeze_active{false};
};

/** The state that applies to the block built on pindexPrev. */
PQState GetPQState(const CBlockIndex* pindexPrev, const Consensus::Params& params, VersionBitsCache& versionbitscache);

/**
 * Whether, in the block at `height` that `state` applies to, a masternode may be paid at a
 * post-quantum output and hold its collateral in one. From the height set for that. Where the
 * chain says so, also from the moment the freeze is locked in, whatever that height is: owners
 * move their payouts to scripts that will not be frozen. A chain whose Dash Platform cannot parse
 * such a payout does not say so.
 */
bool MasternodePayoutsAllowed(const PQState& state, int height, const Consensus::Params& params);

/**
 * The revision of the post-quantum rules a block is connected under. It goes up with every
 * change to what these rules accept in a block, so that a node connects again the blocks that
 * a version with other rules connected.
 */
inline constexpr int32_t PQ_RULES_REVISION{15}; // a change here needs a new row in the table of pq_script_tests.cpp

/**
 * Identifies everything besides the chain that the post-quantum rules read when a block is
 * connected: the revision of the rules, the deployments of the outputs and the freeze, and the
 * two parameters that say from when a masternode payout may be a post-quantum output. That this
 * version connected a block under one value says nothing under another. Nothing else is in it: a
 * parameter that these rules do not read changes no answer.
 */
uint256 PQRulesParamsHash(const Consensus::Params& params);

/** What PQRulesParamsHash identifies, as kept with the record of which blocks were connected under it. */
struct PQRulesParams {
    struct Deployment {
        int bit{0};
        int64_t start{0};
        int64_t timeout{0};
        int min_activation_height{0};
        int64_t window{0};
        int64_t threshold_start{0};
        int64_t threshold_min{0};
        int64_t falloff{0};
        bool use_ehf{false};

        SERIALIZE_METHODS(Deployment, obj)
        {
            READWRITE(obj.bit, obj.start, obj.timeout, obj.min_activation_height, obj.window, obj.threshold_start,
                      obj.threshold_min, obj.falloff, obj.use_ehf);
        }
        bool operator==(const Deployment&) const = default;
    };
    int32_t revision{0};
    Deployment outputs;
    Deployment freeze;
    int payout_height{0};
    bool payouts_with_freeze{false};

    SERIALIZE_METHODS(PQRulesParams, obj) { READWRITE(obj.revision, obj.outputs, obj.freeze, obj.payout_height, obj.payouts_with_freeze); }
    bool operator==(const PQRulesParams&) const = default;
};
PQRulesParams PQRulesParamsOf(const Consensus::Params& params);
/** Put the parameters of the post-quantum rules in `rules` into `params`. */
void ApplyPQRulesParams(Consensus::Params& params, const PQRulesParams& rules);
/**
 * The first height of `chain` whose block the post-quantum rules judge otherwise under `old_params`
 * than under `new_params`, and one above the tip where there is none: a change that takes effect
 * above the tip judges no block of it otherwise. A change of the revision of the rules
 * (`revision_changed`) changes the judgement of every block for which the outputs are active.
 */
int FirstHeightJudgedOtherwise(const CChain& chain, const Consensus::Params& old_params, const Consensus::Params& new_params,
                               bool revision_changed);
/**
 * Whether FirstHeightJudgedOtherwise can tell what `recorded` said. Not where a deployment that
 * counts masternode signals (EHF) could start under `recorded`, and starts at another time or on
 * another bit now: which signals count is read under the parameters in force.
 */
bool CanTellWhereJudgedOtherwise(const PQRulesParams& recorded, const PQRulesParams& now);

/** The script verification flags a state adds to every input (the freeze is per input). */
unsigned int ScriptFlagsFor(const PQState& state);
/** Every flag ScriptFlagsFor can return. */
unsigned int PQScriptFlagsMask();

/**
 * What the active chain's tip says about the next block, for code that has no chain at hand
 * and whose answer is not a consensus rule. Updated when the tip changes.
 */
bool AreOutputsActiveAtTip();
void SetOutputsActiveAtTip(bool active);
/** Whether the freeze is locked in or active at the tip. Follows the tip. */
bool IsFreezeLockedInAtTip();
/** Record what the questions above answer for the block that follows the one state is for. */
void SetStateAtTip(const PQState& state);

/**
 * Whether this node records which blocks it connected under the post-quantum rules, which it
 * always does. A test switches it off to stand in for a version that does not have this code.
 */
bool TracksPQRules();
void SetTracksPQRules(bool tracks);
} // namespace pqsig

#endif // BITCOIN_PQSIG_RULES_H
