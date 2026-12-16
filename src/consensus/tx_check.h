// Copyright (c) 2017-2019 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_CONSENSUS_TX_CHECK_H
#define BITCOIN_CONSENSUS_TX_CHECK_H

/**
 * Context-independent transaction checking code that can be called outside the
 * bitcoin server and doesn't depend on chain or mempool state. Transaction
 * verification code that does call server functions or depend on server state
 * belongs in tx_verify.h/cpp instead.
 */

class CTransaction;
class TxValidationState;

/** Context-independent validity checks */
bool CheckTransaction(const CTransaction& tx, TxValidationState& state);

/**
 * The limits on the witnesses of a transaction and on its weight (network rules): at most
 * MAX_WITNESS_ITEMS items, MAX_WITNESS_ITEM_SIZE bytes an item and MAX_WITNESS_SIZE bytes serialized
 * for a witness, and MAX_TX_WEIGHT for the transaction. A transaction read from bytes cannot have
 * more items; one built in memory can.
 */
bool CheckTransactionWitness(const CTransaction& tx, TxValidationState& state);

#endif // BITCOIN_CONSENSUS_TX_CHECK_H
