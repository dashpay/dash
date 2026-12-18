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
