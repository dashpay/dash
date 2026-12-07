// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-2022 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// The Solver functions are used by policy and the wallet, but not consensus.

#ifndef BITCOIN_SCRIPT_SOLVER_H
#define BITCOIN_SCRIPT_SOLVER_H

#include <script/script.h>

#include <string>
#include <vector>

class CPubKey;

enum class TxoutType {
    NONSTANDARD,
    // 'standard' transaction types:
    PUBKEY,
    PUBKEYHASH,
    SCRIPTHASH,
    MULTISIG,
    NULL_DATA, //!< unspendable OP_RETURN script that carries data
    PQ_MERKLEROOT, //!< post-quantum output committing to a Merkle root of scripts
};

/**
 * Whether Solver() knows post-quantum outputs. It does on a chain whose rules schedule them.
 * On any other chain such a script is what it was before: one of the many that mean nothing.
 * Set when the chain is selected. With it goes whether transactions are read with witnesses
 * (SetTxWitnessKnown): the outputs are spent through them.
 */
void SetPQOutputsKnown(bool known);
bool ArePQOutputsKnown();

/**
 * Whether a post-quantum output is described as one to whoever asks about a script. Until the
 * outputs are active on the node's chain, a script of that form in the chain can be spent by
 * anyone, and is described as it is by a version without this code: with no type and no
 * address. What a script is to the node itself does not change with the chain's tip: that is
 * ArePQOutputsKnown(). Follows the tip (pqsig::SetOutputsActiveAtTip).
 */
void SetPQOutputsDescribed(bool described);
bool ArePQOutputsDescribed();

/** Get the name of a TxoutType as a string */
std::string GetTxnOutputType(TxoutType t);

constexpr bool IsPushdataOp(opcodetype opcode)
{
    return opcode > OP_FALSE && opcode <= OP_PUSHDATA4;
}

/**
 * Parse a scriptPubKey and identify script type for standard scripts. If
 * successful, returns script type and parsed pubkeys or hashes, depending on
 * the type. For example, for a P2SH script, vSolutionsRet will contain the
 * script hash, for P2PKH it will contain the key hash, etc.
 *
 * @param[in]   scriptPubKey   Script to parse
 * @param[out]  vSolutionsRet  Vector of parsed pubkeys and hashes
 * @return                     The script type. TxoutType::NONSTANDARD represents a failed solve.
 */
TxoutType Solver(const CScript& scriptPubKey, std::vector<std::vector<unsigned char>>& vSolutionsRet);

/** Generate a P2PK script for the given pubkey. */
CScript GetScriptForRawPubKey(const CPubKey& pubkey);

/** Generate a multisig script. */
CScript GetScriptForMultisig(int nRequired, const std::vector<CPubKey>& keys);

#endif // BITCOIN_SCRIPT_SOLVER_H
