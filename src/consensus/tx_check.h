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

class CScript;
class CTransaction;
class TxValidationState;
class uint256;
struct CScriptWitness;

/** Context-independent validity checks */
/** `pqmn_payload`: whether a lattice key update (special transaction type 19) may carry up to
 *  MAX_TX_EXTRA_PAYLOAD_PQMN bytes of payload, and a masternode registration (type 1)
 *  MAX_PROREG_PQMN_SECTION bytes more than it always could. True only where the caller knows
 *  that pqai is active for the transaction, or cannot know and checks again
 *  where it can. */
bool CheckTransaction(const CTransaction& tx, TxValidationState& state, bool pqmn_payload = false);

/** The hash by which the scriptSig of an input commits to its witness. */
uint256 ComputeWitnessHash(const CScriptWitness& witness);

/** The scriptSig of an input that has this witness: OP_RETURN <hash of the witness>. */
CScript WitnessCommitmentScript(const CScriptWitness& witness);

/** How the witnesses of a transaction compare with the commitments in its inputs. */
enum class WitnessForm {
    COMPLETE,  //!< every input that commits to a witness has that witness, and no other input has one
    STRIPPED,  //!< an input commits to a witness that is not there; nothing else is wrong
    //! a witness does not match its commitment, is on an input that commits to none or in a transaction
    //! that cannot have one
    MALFORMED,
    //! an input commits to a witness without items, which no copy of the transaction has: this is
    //! said of the transaction, whatever else is wrong with the copy
    EMPTY_COMMITMENT,
};

/** A function of the transaction alone. A stripped copy has the txid of the complete transaction. */
WitnessForm GetWitnessForm(const CTransaction& tx);

/**
 * The rules about the witnesses of a transaction that need nothing of the coins it spends, given
 * whether witnesses are active for the block it is in or would be in. A stripped copy fails with
 * TX_WITNESS_STRIPPED, a malformed one and a witness before witnesses are active with
 * TX_WITNESS_MUTATED: the transaction may be valid under the same id with other witnesses or
 * none, so the id must not be remembered as invalid.
 */
bool CheckTransactionWitness(const CTransaction& tx, TxValidationState& state, bool witness_active);

#endif // BITCOIN_CONSENSUS_TX_CHECK_H
