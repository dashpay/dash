// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_PQSIG_RETIREMENT_H
#define BITCOIN_PQSIG_RETIREMENT_H

#include <pubkey.h>
#include <script/script.h>
#include <uint256.h>

#include <optional>
#include <set>
#include <string>

class CBlockIndex;
class VersionBitsCache;
namespace Consensus {
struct Params;
} // namespace Consensus

/**
 * The retirement of ECDSA-only spending.
 *
 * Once post-quantum outputs are active, a block that spends an output locked
 * to the tripwire key, which proves that secp256k1 ECDSA signatures can be
 * forged, starts it. A grace period later, an input whose script rests on
 * ECDSA signatures alone is invalid.
 */
namespace pqsig {

/** What the tripwire key is derived from, so that anyone can check nobody knows its private key. */
extern const std::string TRIPWIRE_TAG;

/**
 * The tripwire key: 0x02 followed by SHA256(TRIPWIRE_TAG || counter), for the
 * smallest 32-bit big-endian counter that gives the X coordinate of a
 * secp256k1 point.
 */
CPubKey DeriveTripwirePubKey();
const CPubKey& TripwirePubKey();

/** The tripwire key of a chain: TripwirePubKey(), unless the chain is a devnet or regtest that replaced it. */
CPubKey TripwirePubKeyFor(const Consensus::Params& params);

/** The two scripts whose spending is a tripwire proof: pay-to-pubkey and pay-to-pubkey-hash of the tripwire key. */
CScript TripwireP2PK(const CPubKey& key);
CScript TripwireP2PKH(const CPubKey& key);
bool IsTripwireScript(const CScript& script, const CPubKey& key);

struct RetirementState {
    //! Whether post-quantum outputs are active for the next block.
    bool pq_active{false};
    //! Height of the first block of this chain that holds a tripwire proof.
    std::optional<int> tripwire_height;
    //! Height of the first block in which an ECDSA-only spend is invalid.
    std::optional<int> retirement_height;
    //! Whether an ECDSA-only spend is invalid in the next block.
    bool ecdsa_retired{false};
    //! A retirement is scheduled.
    bool retirement_foreseen{false};
};

/**
 * The state that applies to the block built on pindexPrev.
 *
 * tripwire_blocks are the blocks known to hold a tripwire proof. A block is
 * marked when it is connected, and a block is connected before any block
 * built on it, so every marked ancestor of pindexPrev is among them.
 */
RetirementState GetRetirementState(const CBlockIndex* pindexPrev, const Consensus::Params& params,
                                   VersionBitsCache& versionbitscache, const std::set<const CBlockIndex*>& tripwire_blocks);

/**
 * Whether, in the block at `height` that `state` applies to, a masternode may be paid at a
 * post-quantum output and hold its collateral in one. From the height set for that. Where the
 * chain says so, also from the moment a retirement is foreseen, whatever that height is: the
 * grace period is when owners move their payouts to scripts that will not be frozen. A chain
 * whose Dash Platform cannot parse such a payout does not say so, and its payouts are frozen by
 * a retirement that comes first.
 */
bool MasternodePayoutsAllowed(const RetirementState& state, int height, const Consensus::Params& params);

/**
 * Whether the retirement lets an InstantSend lock of an epoch (instantsend/lock.h) bind the block
 * that `state` applies to, by the height at which the cycle of the quorum that signed it began in
 * that block's chain (nothing if it did not begin there). Every lock binds a block for which
 * ECDSA is not retired. Where it is retired, only a lock of the new era of a quorum of the new era
 * does. Its epoch is neither 0 nor an event epoch of era 0 (instantsend::EventEpochEra): it is the
 * retirement epoch, instantsend::EPOCH_ECDSA_RETIREMENT, or one another rule gives from the
 * tripwire proof on. Its quorum's cycle began at or after retirement_height minus the grace
 * period, the proof, and its masternodes lock no transaction that the retirement makes invalid.
 * Another rule may ask more of a lock of its own epochs.
 */
bool LockBinds(const RetirementState& state, uint32_t epoch, std::optional<int> cycle_height, int retirement_grace);

/**
 * Whether a lock is forgotten where `state` is the tip's and the best ChainLock in the active chain
 * is at `chainlocked_height`: once that ChainLock is at or above the retirement, every lock that a
 * quorum of the old era signed, one whose cycle began before the tripwire proof. That is every lock
 * of epoch 0 and of an event epoch of era 0 (instantsend::EventEpochEra), which only such quorums
 * sign, and every other whose quorum's cycle began at `cycle_height` in the active chain, if that
 * is below the proof (nothing if it is not known). Every block that a chain extending that
 * ChainLock adds has ECDSA retired, so such a lock binds none of them (LockBinds).
 */
bool LockForgotten(const RetirementState& state, uint32_t epoch, std::optional<int> cycle_height, std::optional<int> chainlocked_height);

/**
 * The revision of the post-quantum rules a block is connected under. It goes up with every
 * change to what these rules accept in a block, so that a node connects again the blocks that
 * a version with other rules connected.
 */
inline constexpr int32_t PQ_RULES_REVISION{14}; // a change here needs a new row in the table of pq_script_tests.cpp

/**
 * Identifies everything besides the chain that the post-quantum rules read when a block is
 * connected: the revision of the rules, the tripwire key, the deployment of the outputs, the
 * grace period, and the two parameters that say from when a masternode
 * payout may be a post-quantum output. What is recorded of a block under one value (that this
 * version connected it, and whether it holds a tripwire proof) says nothing under another.
 * Nothing else is in it: a parameter that these rules do not read changes no answer.
 */
uint256 TripwireMarkParamsHash(const Consensus::Params& params);

/** The script verification flags a state adds. */
unsigned int ScriptFlagsFor(const RetirementState& state);

/** Every flag ScriptFlagsFor can return. */
unsigned int PQScriptFlagsMask();

/**
 * What the active chain's tip says about the next block, for code that has no chain at hand
 * and whose answer is not a consensus rule. Updated when the tip changes.
 */
bool AreOutputsActiveAtTip();
void SetOutputsActiveAtTip(bool active);

/**
 * Whether a retirement of ECDSA-only spending is foreseen at the tip or has come: from then on a
 * transaction the retirement makes invalid gets no InstantSend lock any more. Follows the tip.
 */
bool IsInstantSendCutoffAtTip();
/** Whether a spend that rests on ECDSA alone is invalid in the block after the tip. Follows the tip. */
bool IsEcdsaRetiredAtTip();
/** Record what the questions above answer for the block that follows the one state is for. */
void SetStateAtTip(const RetirementState& state);

/**
 * Whether this node records which blocks hold a tripwire proof, which it always does. A test
 * switches it off to stand in for a version that does not have this code.
 */
bool TracksTripwire();
void SetTracksTripwire(bool tracks);

} // namespace pqsig

#endif // BITCOIN_PQSIG_RETIREMENT_H
