// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-2022 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_CONSENSUS_CONSENSUS_H
#define BITCOIN_CONSENSUS_CONSENSUS_H

#include <cstdint>

/** The maximum allowed size for a serialized block, in bytes (network rule) */
static const unsigned int MAX_LEGACY_BLOCK_SIZE = 1000000;
static const unsigned int MAX_DIP0001_BLOCK_SIZE = 2000000;
/** The fixed block size limit, which applies until the adaptive one (consensus/blocksize.h) is in
 *  force (network rule) */
constexpr unsigned int FixedMaxBlockSize(bool fDIP0001Active)
{
    return fDIP0001Active ? MAX_DIP0001_BLOCK_SIZE : MAX_LEGACY_BLOCK_SIZE;
}
/** The maximum allowed number of signature check operations in a block under the fixed block
 *  size limit (network rule) */
inline unsigned int FixedMaxBlockSigOps(bool fDIP0001Active)
{
    return FixedMaxBlockSize(fDIP0001Active) / 50;
}
/** What a byte of a transaction outside its witnesses weighs; a witness byte weighs 1 (network rule) */
static const int WITNESS_SCALE_FACTOR = 4;
/** The witnesses of a block may add up to this multiple of the block size limit, and to no more
 *  than this number of bytes (network rules) */
static const unsigned int MAX_BLOCK_WITNESS_SIZE_FACTOR = 2;
static const unsigned int MAX_BLOCK_WITNESS_SIZE = 4000000;
/** The maximum allowed weight of a transaction (network rule) */
static const unsigned int MAX_TX_WEIGHT = 400000;
/** The maximum allowed size of an item of a witness and serialized size of a witness (network rules) */
static const unsigned int MAX_WITNESS_ITEM_SIZE = 16225;
static const unsigned int MAX_WITNESS_SIZE = 100000;

/** What a block may cost where transactions have witnesses. */
struct BlockCostLimits {
    //! WITNESS_SCALE_FACTOR - 1 times the size without witnesses plus the size with them
    uint64_t max_weight;
    //! bytes of witnesses
    uint64_t max_witness_size;
};
/** The cost limits of a block whose size limit is max_block_size. A block that keeps them has at
 *  most max_block_size bytes without its witnesses. */
constexpr BlockCostLimits BlockCostLimitsForSize(uint64_t max_block_size)
{
    const uint64_t witness_size{max_block_size * MAX_BLOCK_WITNESS_SIZE_FACTOR};
    return {max_block_size * WITNESS_SCALE_FACTOR, witness_size < MAX_BLOCK_WITNESS_SIZE ? witness_size : MAX_BLOCK_WITNESS_SIZE};
}
/** The most bytes a block that keeps the cost limits of max_block_size has with its witnesses:
 *  each byte of witness takes a quarter of a byte from what the rest of the block may have. */
constexpr uint64_t MaxBlockSerializedSize(uint64_t max_block_size)
{
    return max_block_size + BlockCostLimitsForSize(max_block_size).max_witness_size * (WITNESS_SCALE_FACTOR - 1) / WITNESS_SCALE_FACTOR;
}
/** The maximum allowed size of version 3 extra payload */
static const unsigned int MAX_TX_EXTRA_PAYLOAD = 10000;
/** The same for a post-quantum key update (special transaction type 19) where pqai is active.
 *  Its largest payload is 21,567 bytes: four key entries with proofs of possession, a withdrawal
 *  address with the collateral's consent, and the signature of the lattice owner key. */
static const unsigned int MAX_TX_EXTRA_PAYLOAD_PQMN = 21600;
/** What a masternode registration (type 1) may carry behind the fields it always had where
 *  pqai is active: a count, four key entries, and the signature of the lattice owner key a
 *  collateral is taken over from. What is in front of it stays under MAX_TX_EXTRA_PAYLOAD. */
static const unsigned int MAX_PROREG_PQMN_SECTION = 21397;
/** Coinbase transaction outputs can only be spent after this number of new blocks (network rule) */
static const int COINBASE_MATURITY = 100;

/** Flags for nSequence and nLockTime locks */
/** Interpret sequence numbers as relative lock-time constraints. */
static constexpr unsigned int LOCKTIME_VERIFY_SEQUENCE = (1 << 0);

#endif // BITCOIN_CONSENSUS_CONSENSUS_H
