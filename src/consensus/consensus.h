// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-2022 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_CONSENSUS_CONSENSUS_H
#define BITCOIN_CONSENSUS_CONSENSUS_H

/** The maximum allowed size for a serialized block, in bytes (network rule) */
static const unsigned int MAX_LEGACY_BLOCK_SIZE = 1000000;
static const unsigned int MAX_DIP0001_BLOCK_SIZE = 2000000;
constexpr unsigned int MaxBlockSize(bool fDIP0001Active = true)
{
    return fDIP0001Active ? MAX_DIP0001_BLOCK_SIZE : MAX_LEGACY_BLOCK_SIZE;
}
/** The maximum allowed number of signature check operations in a block (network rule) */
inline unsigned int MaxBlockSigOps(bool fDIP0001Active = true)
{
    return MaxBlockSize(fDIP0001Active) / 50;
}
/** What a byte of a transaction outside its witnesses weighs, a witness byte weighing 1 (network rule) */
static const int WITNESS_SCALE_FACTOR = 4;
/** The bytes that the witnesses of a block may add up to: a multiple of the block size limit, and
 *  at most a fixed number of bytes, which a later deployment may raise (network rules) */
static const int MAX_BLOCK_WITNESS_SIZE_FACTOR = 2;
static const unsigned int MAX_BLOCK_WITNESS_SIZE = 4000000;
/** The maximum allowed size of a transaction without its witnesses, and the weight it may have with them (network rules) */
static const unsigned int MAX_TX_BASE_SIZE = 100000;
static const unsigned int MAX_TX_WEIGHT = MAX_TX_BASE_SIZE * WITNESS_SCALE_FACTOR;

/** What a block may cost once transactions have witnesses. */
struct BlockCostLimits {
    //! The most a block may weigh: WITNESS_SCALE_FACTOR - 1 times its size without witnesses plus its size with them
    unsigned int max_weight;
    //! The most the witnesses of a block may add up to, in bytes
    unsigned int max_witness_size;
};
/**
 * The cost limits of a block whose size limit is max_block_size. A block that keeps both has
 * at most max_block_size bytes outside its witnesses.
 */
constexpr BlockCostLimits BlockCostLimitsForSize(unsigned int max_block_size)
{
    const unsigned int witness_size{max_block_size * MAX_BLOCK_WITNESS_SIZE_FACTOR};
    return {max_block_size * WITNESS_SCALE_FACTOR, witness_size < MAX_BLOCK_WITNESS_SIZE ? witness_size : MAX_BLOCK_WITNESS_SIZE};
}
/** The size of the largest block that keeps the cost limits of a block whose size limit is max_block_size. */
constexpr unsigned int MaxBlockTotalSize(unsigned int max_block_size)
{
    const BlockCostLimits limits{BlockCostLimitsForSize(max_block_size)};
    return (limits.max_weight - limits.max_witness_size) / WITNESS_SCALE_FACTOR + limits.max_witness_size;
}

/** The maximum allowed size of version 3 extra payload */
static const unsigned int MAX_TX_EXTRA_PAYLOAD = 10000;
/** The same for a lattice key update (special transaction type 19) where pqai
 *  is active. Its largest payload is 20,029 bytes: three ML-DSA keys and the BLS24-509 operator
 *  key with proofs of possession (14,600), a withdrawal address with the collateral's consent,
 *  and the signature of the lattice owner key. */
static const unsigned int MAX_TX_EXTRA_PAYLOAD_PQMN = 20100;
/** What a masternode registration (type 1) may carry behind the fields it always had where
 *  pqai is active: a count, four keys with proofs of possession, and the signature
 *  of the lattice owner key a collateral is taken over from (1 + 14,600 + 5,267 bytes). What is
 *  in front of it stays under MAX_TX_EXTRA_PAYLOAD, which CheckProRegTx checks. */
static const unsigned int MAX_PROREG_PQMN_SECTION = 19868;
/** Coinbase transaction outputs can only be spent after this number of new blocks (network rule) */
static const int COINBASE_MATURITY = 100;

/** Flags for nSequence and nLockTime locks */
/** Interpret sequence numbers as relative lock-time constraints. */
static constexpr unsigned int LOCKTIME_VERIFY_SEQUENCE = (1 << 0);

#endif // BITCOIN_CONSENSUS_CONSENSUS_H
