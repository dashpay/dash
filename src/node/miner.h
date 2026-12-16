// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-2022 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_NODE_MINER_H
#define BITCOIN_NODE_MINER_H

#include <policy/policy.h>
#include <primitives/block.h>
#include <txmempool.h>

#include <memory>
#include <optional>
#include <stdint.h>

#include <boost/multi_index/identity.hpp>
#include <boost/multi_index/indexed_by.hpp>
#include <boost/multi_index/ordered_index.hpp>
#include <boost/multi_index/tag.hpp>
#include <boost/multi_index_container.hpp>

class ArgsManager;
class CBlockIndex;
class CChainParams;
class CDeterministicMNManager;
class CEvoDB;
class CMNListBuilder;
class CScript;
class Chainstate;
class ChainstateManager;

namespace chainlock
{
class Chainlocks;
class ChainlockHandler;
} // namespace chainlock
namespace Consensus { struct Params; };
namespace llmq {
class CQuorumBlockProcessor;
} // namespace llmq

namespace node {
struct NodeContext;

static const bool DEFAULT_PRINT_MODIFIED_FEE = false;

struct CBlockTemplate
{
    CBlock block;
    std::vector<CAmount> vTxFees;
    std::vector<int64_t> vTxSigOps;
    uint32_t nPrevBits; // nBits of previous block (for subsidy calculation)
    std::vector<CTxOut> voutMasternodePayments; // masternode payment
    std::vector<CTxOut> voutSuperblockPayments; // superblock payment
};

// Container for tracking updates to ancestor feerate as we include (parent)
// transactions in a block
struct CTxMemPoolModifiedEntry {
    explicit CTxMemPoolModifiedEntry(CTxMemPool::txiter entry)
    {
        iter = entry;
        nSizeWithAncestors = entry->GetSizeWithAncestors();
        nModFeesWithAncestors = entry->GetModFeesWithAncestors();
        nSigOpCountWithAncestors = entry->GetSigOpCountWithAncestors();
    }

    CAmount GetModifiedFee() const { return iter->GetModifiedFee(); }
    uint64_t GetSizeWithAncestors() const { return nSizeWithAncestors; }
    CAmount GetModFeesWithAncestors() const { return nModFeesWithAncestors; }
    size_t GetTxSize() const { return iter->GetTxSize(); }
    const CTransaction& GetTx() const { return iter->GetTx(); }

    CTxMemPool::txiter iter;
    uint64_t nSizeWithAncestors;
    CAmount nModFeesWithAncestors;
    unsigned int nSigOpCountWithAncestors;
};

/** Comparator for CTxMemPool::txiter objects.
 *  It simply compares the internal memory address of the CTxMemPoolEntry object
 *  pointed to. This means it has no meaning, and is only useful for using them
 *  as key in other indexes.
 */
struct CompareCTxMemPoolIter {
    bool operator()(const CTxMemPool::txiter& a, const CTxMemPool::txiter& b) const
    {
        return &(*a) < &(*b);
    }
};

struct modifiedentry_iter {
    typedef CTxMemPool::txiter result_type;
    result_type operator() (const CTxMemPoolModifiedEntry &entry) const
    {
        return entry.iter;
    }
};

// A comparator that sorts transactions based on number of ancestors.
// This is sufficient to sort an ancestor package in an order that is valid
// to appear in a block.
struct CompareTxIterByAncestorCount {
    bool operator()(const CTxMemPool::txiter& a, const CTxMemPool::txiter& b) const
    {
        if (a->GetCountWithAncestors() != b->GetCountWithAncestors()) {
            return a->GetCountWithAncestors() < b->GetCountWithAncestors();
        }
        return CompareIteratorByHash()(a, b);
    }
};

typedef boost::multi_index_container<
    CTxMemPoolModifiedEntry,
    boost::multi_index::indexed_by<
        boost::multi_index::ordered_unique<
            modifiedentry_iter,
            CompareCTxMemPoolIter
        >,
        // sorted by modified ancestor fee rate
        boost::multi_index::ordered_non_unique<
            // Reuse same tag from CTxMemPool's similar index
            boost::multi_index::tag<ancestor_score>,
            boost::multi_index::identity<CTxMemPoolModifiedEntry>,
            CompareTxMemPoolEntryByAncestorFee
        >
    >
> indexed_modified_transaction_set;

typedef indexed_modified_transaction_set::nth_index<0>::type::iterator modtxiter;
typedef indexed_modified_transaction_set::index<ancestor_score>::type::iterator modtxscoreiter;

struct update_for_parent_inclusion
{
    explicit update_for_parent_inclusion(CTxMemPool::txiter it) : iter(it) {}

    void operator() (CTxMemPoolModifiedEntry &e)
    {
        e.nModFeesWithAncestors -= iter->GetModifiedFee();
        e.nSizeWithAncestors -= iter->GetTxSize();
        e.nSigOpCountWithAncestors -= iter->GetSigOpCount();
    }

    CTxMemPool::txiter iter;
};

/** Generate a new block, without valid proof-of-work */
class BlockAssembler
{
private:
    // The constructed block template
    std::unique_ptr<CBlockTemplate> pblocktemplate;

    // Information on the current status of the block
    uint64_t nBlockSize;
    uint64_t nBlockWitnessSize;
    uint64_t nBlockTx;
    unsigned int nBlockSigOps;
    //! What the checks of the keys of the block's provider transactions cost (PqKeyCheckCost())
    int64_t nBlockPqKeyCheckCost;
    CAmount nFees;
    std::unordered_set<uint256, SaltedTxidHasher> inBlock;

    // Chain context for the block
    int nHeight;
    int64_t m_lock_time_cutoff;
    //! Whether witnesses are active for the block, and what the witnesses of its transactions
    //! may add up to
    bool m_witness_active{false};
    uint64_t m_max_witness_size{0};
    //! What the header, the count of transactions and the coinbase take of the block before a
    //! transaction is chosen for it: at least what is set aside for a coinbase of any kind
    uint64_t m_skeleton_size{1000};
    unsigned int m_skeleton_sigops{100};

    Chainstate& m_chainstate;
    CEvoDB& m_evoDb;
    CDeterministicMNManager& m_dmnman;
    const chainlock::Chainlocks& m_chainlocks;
    chainlock::ChainlockHandler& m_clhandler;
    const CChainParams& chainparams;
    const CTxMemPool* const m_mempool;
    const llmq::CQuorumBlockProcessor& m_quorum_block_processor;

public:
    struct Options {
        // Configuration parameters for the block size
        mutable size_t nBlockMaxSize{DEFAULT_BLOCK_MAX_SIZE};
        //! Whether nBlockMaxSize is the operator's own cap. Without one, block assembly follows
        //! the block size limit where the adaptive block size rules are in force.
        bool block_max_size_set{false};
        mutable size_t nBlockMaxSigOps{0};
        CFeeRate blockMinFeeRate{DEFAULT_BLOCK_MIN_TX_FEE};
        // Whether to call TestBlockValidity() at the end of CreateNewBlock().
        bool test_block_validity{true};
        //! Whether the block may have transactions with witnesses, where witnesses are active for it
        bool include_witnesses{true};
        bool print_modified_fee{DEFAULT_PRINT_MODIFIED_FEE};
    };

    explicit BlockAssembler(Chainstate& chainstate, const node::NodeContext& node, const CTxMemPool* mempool, const Options& options);

    /** Construct a new block template with coinbase to scriptPubKeyIn */
    std::unique_ptr<CBlockTemplate> CreateNewBlock(const CScript& scriptPubKeyIn);

    inline static std::optional<int64_t> m_last_block_num_txs{};
    inline static std::optional<int64_t> m_last_block_size{};

private:
    const Options m_options;

    // utility functions
    /** Clear the block's state and prepare for assembling a new block */
    void resetBlock();
    /** Add a tx to the block */
    void AddToBlock(CTxMemPool::txiter iter);
    /** Append the masternode payments and, when a superblock is triggered,
     *  the superblock payments to the coinbase. */
    void FillBlockPayments(CMutableTransaction& txNew, const CBlockIndex* pindexPrev, CAmount blockSubsidy,
                           CAmount feeReward, bool log_payments = true) EXCLUSIVE_LOCKS_REQUIRED(::cs_main);

    // Methods for how to add transactions to a block.
    /** Add transactions based on feerate including unconfirmed ancestors
      * Increments nPackagesSelected / nDescendantsUpdated with corresponding
      * statistics from the package selection (for logging statistics).
      * Provider transactions are applied to mn_list_builder (if set) and packages that do not
      * apply are skipped. */
    void addPackageTxs(const CTxMemPool& mempool, int& nPackagesSelected, int& nDescendantsUpdated,
                       const CBlockIndex* pindexPrev, CMNListBuilder* mn_list_builder)
        EXCLUSIVE_LOCKS_REQUIRED(::cs_main, mempool.cs);

    // helper functions for addPackageTxs()
    /** Take for the header, the count of transactions and this coinbase their part of the block.
     *  Returns whether that is more than was taken for them before. */
    bool ReserveSkeleton(const CMutableTransaction& coinbase);
    /** Remove confirmed (inBlock) entries from given set */
    void onlyUnconfirmed(CTxMemPool::setEntries& testSet);
    /** Test if a new package would "fit" in the block */
    bool TestPackage(uint64_t packageSize, unsigned int packageSigOps, uint64_t package_witness_size = 0) const;
    //! What the checks of the keys of the transactions of `package` that are not in `counted` cost
    [[nodiscard]] static int64_t KeyCheckCostOf(const CTxMemPool::setEntries& package,
                                                const CTxMemPool::setEntries& counted = {});
    [[nodiscard]] bool FitsKeyCheckBudget(int64_t packageKeyCheckCost) const;
    /** Perform checks on each transaction in a package:
      * locktime
      * These checks should always succeed, and they're here
      * only as an extra check in case of suboptimal node configuration.
      * A transaction with witnesses fails where the block may have none. */
    bool TestPackageTransactions(const CTxMemPool::setEntries& package) const EXCLUSIVE_LOCKS_REQUIRED(::cs_main);
    /** Sort the package in an order that is valid to appear in a block */
    void SortForBlock(const CTxMemPool::setEntries& package, std::vector<CTxMemPool::txiter>& sortedEntries);
};

int64_t UpdateTime(CBlockHeader* pblock, const Consensus::Params& consensusParams, const CBlockIndex* pindexPrev);

/** Apply -blockmintxfee and -blockmaxsize options from ArgsManager to BlockAssembler options. */
void ApplyArgsManOptions(const ArgsManager& gArgs, BlockAssembler::Options& options);
} // namespace node

#endif // BITCOIN_NODE_MINER_H
