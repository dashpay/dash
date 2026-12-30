// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-2022 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_CONSENSUS_CONSENSUS_H
#define BITCOIN_CONSENSUS_CONSENSUS_H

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
/** The witness discount: what a byte of a transaction outside its witnesses weighs, where a witness
 *  byte weighs 1. The limits that follow from it are multiples of it (network rule) */
static const int WITNESS_SCALE_FACTOR = 16;
/** The most items a witness may have; a parser refuses more at the count (network rule) */
static const unsigned int MAX_WITNESS_ITEMS = 100;
/** The maximum allowed weight of a transaction: that of 100,000 bytes without a witness (network rule) */
static const unsigned int MAX_TX_WEIGHT = 100000 * WITNESS_SCALE_FACTOR;
/** The witness bytes read for one transaction: more than a transaction within MAX_TX_WEIGHT has */
static const unsigned int MAX_TX_WITNESS_BYTES = MAX_TX_WEIGHT;
/** The maximum allowed size of an item of a witness and serialized size of a witness (network rules) */
static const unsigned int MAX_WITNESS_ITEM_SIZE = 16225;
static const unsigned int MAX_WITNESS_SIZE = 100000;
/** A witness counts as one signature operation for each this many bytes of its serialization: 100
 *  virtual bytes, half of what the block size limit gives a signature operation (network rule) */
static const unsigned int WITNESS_BYTES_PER_SIGOP = 100 * WITNESS_SCALE_FACTOR;
/** The maximum allowed size of version 3 extra payload */
static const unsigned int MAX_TX_EXTRA_PAYLOAD = 10000;
/** Coinbase transaction outputs can only be spent after this number of new blocks (network rule) */
static const int COINBASE_MATURITY = 100;

/** Flags for nSequence and nLockTime locks */
/** Interpret sequence numbers as relative lock-time constraints. */
static constexpr unsigned int LOCKTIME_VERIFY_SEQUENCE = (1 << 0);

#endif // BITCOIN_CONSENSUS_CONSENSUS_H
