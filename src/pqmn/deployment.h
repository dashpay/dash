// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_PQMN_DEPLOYMENT_H
#define BITCOIN_PQMN_DEPLOYMENT_H

#include <consensus/params.h>

#include <optional>

class CBlockIndex;
class ChainstateManager;

/** Whether DEPLOYMENT_PQAI, which activates the post-quantum masternode rules, is active for the
 *  block after pindexPrev. Defined in validation.cpp, next to the other deployment queries that
 *  need the chainstate manager. */
bool IsPqmnActiveAfter(const CBlockIndex* pindexPrev, const ChainstateManager& chainman);
/** The heights of the rules for the block after pindexPrev, where pqai is active for it */
std::optional<Consensus::PqmnSchedule> PqmnScheduleAfter(const CBlockIndex* pindexPrev, const ChainstateManager& chainman);

#endif // BITCOIN_PQMN_DEPLOYMENT_H
