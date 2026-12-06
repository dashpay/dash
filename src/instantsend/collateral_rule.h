// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_INSTANTSEND_COLLATERAL_RULE_H
#define BITCOIN_INSTANTSEND_COLLATERAL_RULE_H

#include <instantsend/epochs.h>

#include <memory>

class ChainstateManager;
class COutPoint;
namespace chainlock {
class Chainlocks;
} // namespace chainlock
namespace llmq {
class CInstantSendManager;
} // namespace llmq

namespace instantsend {

/**
 * The InstantSend rule of the predefined withdrawal address (DEPLOYMENT_PQAI): a lock with an input
 * that is a masternode collateral whose address is in force at a block, or whose address a block
 * of the same chain ended while in force, binds nothing in that block.
 *
 * Where pqai is active, a transaction that spends the collateral of one listed masternode is
 * signed under the epoch of that collateral (CollateralEpoch()), one that spends more than one
 * under none; the rule has no say for the others. Once a collateral's locks bind nothing after the
 * final block, its epoch is no longer live and the masternodes' votes in it no longer keep
 * another spend of those locks' other inputs from being signed. Its kept lock of a mined
 * withdrawal settles that transaction for the ChainLock of its block, and for nothing else.
 */
//! The epoch a spend of this collateral is signed under in an era: the event epoch of rule
//! EVENT_RULE_COLLATERAL whose value is the low 28 bits of SHA256d(collateral), read as a
//! little-endian 32-bit number
[[nodiscard]] uint32_t CollateralEpoch(const COutPoint& collateral, bool era);

//! Registers the rule where pqai can activate; elsewhere every lock stays develop's
void RegisterCollateralLockRule(llmq::CInstantSendManager& isman, const ChainstateManager& chainman,
                                const chainlock::Chainlocks& chainlocks);

//! How many blocks below the tip are read for transactions of blocks that are not final: as deep as
//! InstantSend keeps the locks of mined transactions on mainnet
constexpr int MAX_UNSETTLED_BLOCKS_READ{24};

/** The block below which no chain this node can take differs: the best ChainLocked block in the
 *  active chain, and with ChainLocks off also the block nInstantSendKeepLock deep, whichever is
 *  higher; nullptr if there is none */
[[nodiscard]] const CBlockIndex* FinalBlock(const CBlockIndex* tip, const CBlockIndex* best_chainlocked,
                                            bool chainlocks_on, int keep_depth);
} // namespace instantsend

#endif // BITCOIN_INSTANTSEND_COLLATERAL_RULE_H
