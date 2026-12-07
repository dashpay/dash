// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-2022 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_POLICY_POLICY_H
#define BITCOIN_POLICY_POLICY_H

#include <consensus/amount.h>
#include <consensus/consensus.h>
#include <primitives/transaction.h>
#include <script/interpreter.h>
#include <script/solver.h>

#include <cstdint>
#include <optional>
#include <string>
#include <vector>

class CCoinsViewCache;
class CFeeRate;
class CScript;

/** Default for -blockmaxsize, which controls the maximum size of block the mining code will create **/
static constexpr unsigned int DEFAULT_BLOCK_MAX_SIZE{2000000};
/** Default for -blockmintxfee, which sets the minimum feerate for a transaction in blocks created by mining code **/
static constexpr unsigned int DEFAULT_BLOCK_MIN_TX_FEE{1000};
/** The maximum size for transactions we're willing to relay/mine */
static constexpr unsigned int MAX_STANDARD_TX_SIZE{100000};
/** The maximum weight for transactions we're willing to relay/mine */
static constexpr int32_t MAX_STANDARD_TX_WEIGHT{MAX_STANDARD_TX_SIZE * WITNESS_SCALE_FACTOR};
/** The minimum size for transactions we're willing to relay/mine: one larger than 64  */
static constexpr unsigned int MIN_STANDARD_TX_SIZE{65};
/** Maximum number of signature check operations in an IsStandard() P2SH script */
static constexpr unsigned int MAX_P2SH_SIGOPS{15};
/** The maximum number of sigops we're willing to relay/mine in a single tx */
static constexpr unsigned int MAX_STANDARD_TX_SIGOPS{4000};
/** Default for -incrementalrelayfee, which sets the minimum feerate increase for mempool limiting **/
static constexpr unsigned int DEFAULT_INCREMENTAL_RELAY_FEE{1000};
/** Default for -bytespersigop */
static constexpr unsigned int DEFAULT_BYTES_PER_SIGOP{20};
/** Default for -permitbaremultisig */
static constexpr bool DEFAULT_PERMIT_BAREMULTISIG{true};
/** Default for -allowcreatepubkeyoutputs */
static constexpr bool DEFAULT_ALLOW_CREATE_PUBKEY_OUTPUTS{false};
/** The maximum size of a standard ScriptSig */
static constexpr unsigned int MAX_STANDARD_SCRIPTSIG_SIZE{1650};
/** Min feerate for defining dust.
 * Changing the dust limit changes which transactions are
 * standard and should be done with care and ideally rarely. It makes sense to
 * only increase the dust limit after prior releases were already not creating
 * outputs below the new threshold */
static constexpr unsigned int DUST_RELAY_TX_FEE{3000};
/** Default for -minrelaytxfee, minimum relay fee for transactions, until the EHF signal of relay_fee is mined */
static constexpr unsigned int DEFAULT_MIN_RELAY_TX_FEE{1000};
/** Default for -minrelaytxfee from the block on that has the EHF signal of relay_fee */
static constexpr unsigned int DEFAULT_SIGNALLED_MIN_RELAY_TX_FEE{100000};
/** A masternode signs InstantSend locks for mempool transactions paying -agedcoinrelayfee until
 *  locked transactions take up this many bytes of its mempool's memory (for a small payment almost
 *  five times its serialized size, for a large transaction a little more than it)... */
static constexpr uint64_t MEMPOOL_LOCK_FEE_START_BYTES{24'000'000};
/** ...then the feerate it asks doubles, and again every time they take up this many more... */
static constexpr uint64_t MEMPOOL_LOCK_FEE_STEP_BYTES{24'000'000};
/** ...up to this many times */
static constexpr uint64_t MEMPOOL_LOCK_FEE_MAX_DOUBLINGS{10};
/** Default for -agedcoinrelayfee, the lowest fee rate coin age discounts -minrelaytxfee to */
static constexpr unsigned int DEFAULT_COIN_AGE_RELAY_TX_FEE{1000};
/** A spent coin earns its own value in fee credit over this many confirmations. 1 DASH earns 22,500 duffs per day
 *  (576 blocks), which is the discount of one payment with one input and two outputs. */
static constexpr int64_t COIN_AGE_CREDIT_BLOCKS{2560000};
/** The bytes of an output worth less than this are discounted only in proportion to its value */
static constexpr CAmount COIN_AGE_FULL_OUTPUT_VALUE{COIN / 1000};
/** The fee a CoinJoin collateral pays, CoinJoin::GetCollateralAmount() */
static constexpr CAmount COINJOIN_COLLATERAL_FEE{10000};
/** The most the input of a CoinJoin collateral is worth, CoinJoin::GetMaxCollateralAmount() */
static constexpr CAmount MAX_COINJOIN_COLLATERAL_VALUE{4 * COINJOIN_COLLATERAL_FEE};
/** Default for -limitancestorcount, max number of in-mempool ancestors */
static constexpr unsigned int DEFAULT_ANCESTOR_LIMIT{25};
/** Default for -limitancestorsize, maximum kilobytes of tx + all in-mempool ancestors */
static constexpr unsigned int DEFAULT_ANCESTOR_SIZE_LIMIT_KVB{101};
/** Default for -limitdescendantcount, max number of in-mempool descendants */
static constexpr unsigned int DEFAULT_DESCENDANT_LIMIT{25};
/** Default for -limitdescendantsize, maximum kilobytes of in-mempool descendants */
static constexpr unsigned int DEFAULT_DESCENDANT_SIZE_LIMIT_KVB{101};
/** Default for -datacarrier */
static const bool DEFAULT_ACCEPT_DATACARRIER = true;
/**
 * Default setting for -datacarriersize. 80 bytes of data, +1 for OP_RETURN,
 * +2 for the pushdata opcodes.
 */
static const unsigned int MAX_OP_RETURN_RELAY = 83;
/**
 * An extra transaction can be added to a package, as long as it only has one
 * ancestor and is no larger than this. Not really any reason to make this
 * configurable as it doesn't materially change DoS parameters.
 */
static constexpr unsigned int EXTRA_DESCENDANT_TX_SIZE_LIMIT{10000};


/**
 * Mandatory script verification flags that all new transactions must comply with for
 * them to be valid. Failing one of these tests may trigger a DoS ban;
 * see CheckInputScripts() for details.
 *
 * Note that this does not affect consensus validity; see GetBlockScriptFlags()
 * for that.
 */
static constexpr unsigned int MANDATORY_SCRIPT_VERIFY_FLAGS{SCRIPT_VERIFY_P2SH |
                                                             SCRIPT_VERIFY_DERSIG |
                                                             SCRIPT_VERIFY_NULLDUMMY |
                                                             SCRIPT_VERIFY_CHECKLOCKTIMEVERIFY |
                                                             SCRIPT_VERIFY_CHECKSEQUENCEVERIFY};

/**
 * Standard script verification flags that standard transactions will comply
 * with. However we do not ban/disconnect nodes that forward txs violating
 * the additional (non-mandatory) rules here, to improve forwards and
 * backwards compatability.
 */
static constexpr unsigned int STANDARD_SCRIPT_VERIFY_FLAGS{MANDATORY_SCRIPT_VERIFY_FLAGS |
                                                             SCRIPT_VERIFY_STRICTENC |
                                                             SCRIPT_VERIFY_MINIMALDATA |
                                                             SCRIPT_VERIFY_DISCOURAGE_UPGRADABLE_NOPS |
                                                             SCRIPT_VERIFY_CLEANSTACK |
                                                             SCRIPT_VERIFY_NULLFAIL |
                                                             SCRIPT_VERIFY_LOW_S |
                                                             SCRIPT_VERIFY_CONST_SCRIPTCODE};

/**
 * Flags for checking a spend outside block and mempool validation, where the
 * state of the post-quantum deployment is not at hand: signing, PSBTs. They add
 * the post-quantum rules, which only bear on post-quantum outputs.
 */
static constexpr unsigned int STANDARD_PQ_SCRIPT_VERIFY_FLAGS{STANDARD_SCRIPT_VERIFY_FLAGS |
                                                                SCRIPT_VERIFY_PQ |
                                                                SCRIPT_VERIFY_DISCOURAGE_UPGRADABLE_PQ};

/** The maximum serialized size of a standard witness that spends a post-quantum output:
 *  three SLH-DSA-SHA2-128s signatures, a leaf script and a control block */
static constexpr unsigned int MAX_STANDARD_PQ_WITNESS_SIZE{25000};
/** What spending a post-quantum output is assumed to add to the virtual size of a transaction
 *  when deciding whether the output is dust: an input of 75 bytes with a witness of 607, which
 *  is one first-use SHRINCS signature, a single-key leaf and its control block */
static constexpr unsigned int PQ_DUST_SPEND_SIZE{227};

/** For convenience, standard but not mandatory verify flags. */
static constexpr unsigned int STANDARD_NOT_MANDATORY_VERIFY_FLAGS{(STANDARD_SCRIPT_VERIFY_FLAGS & ~MANDATORY_SCRIPT_VERIFY_FLAGS) |
                                                                    SCRIPT_VERIFY_DISCOURAGE_UPGRADABLE_PQ |
                                                                    SCRIPT_VERIFY_DISCOURAGE_DENSE_PQ_CHECKS};

/** Used as the flags parameter to sequence and nLocktime checks in non-consensus code. */
static constexpr unsigned int STANDARD_LOCKTIME_VERIFY_FLAGS{LOCKTIME_VERIFY_SEQUENCE};

CAmount GetDustThreshold(const CTxOut& txout, const CFeeRate& dustRelayFee);

bool IsDust(const CTxOut& txout, const CFeeRate& dustRelayFee);

bool IsStandard(const CScript& scriptPubKey, const std::optional<unsigned>& max_datacarrier_bytes, TxoutType& whichType, bool pq_active = false);

/** "p2pk" or "bare-multisig" if the script is an output that shows its public keys before it is spent */
std::optional<std::string> GetPubKeyOutputType(const CScript& script);
/** The type of the first output of tx that shows its public keys before it is spent, if any */
std::optional<std::string> GetPubKeyOutputType(const CTransaction& tx);

/** Fee credit a spent coin has earned: value * confirmations / COIN_AGE_CREDIT_BLOCKS, at most MAX_MONEY. */
CAmount GetCoinAgeCredit(CAmount value, int confirmations);

/** Sum of GetCoinAgeCredit() over the coins vin spends. Coins that are missing or still in the mempool earn nothing. */
CAmount GetCoinAgeCredit(const std::vector<CTxIn>& vin, const CCoinsViewCache& inputs, int tip_height);

/**
 * Lowest fee a transaction of tx_size bytes is relayed for.
 *
 * The fee at min_relay_feerate is reduced by the coin age credit of the inputs, but not below
 * the fee at coin_age_feerate. The bytes of outputs worth less than COIN_AGE_FULL_OUTPUT_VALUE
 * stay at min_relay_feerate in proportion to how far below it they are.
 */
CAmount GetMinRelayFee(const CFeeRate& min_relay_feerate, const CFeeRate& coin_age_feerate, uint32_t tx_size,
                       const std::vector<CTxOut>& vout, CAmount coin_age_credit);

/**
 * Whether tx is what CCoinJoinClientSession::CreateCollateralTransaction() builds: one input of at most
 * MAX_COINJOIN_COLLATERAL_VALUE, one output, a fee of COINJOIN_COLLATERAL_FEE or more. Such a transaction
 * is relayed at -agedcoinrelayfee whatever the age of its input.
 */
bool IsCoinJoinCollateral(const CTransaction& tx, const CCoinsViewCache& inputs);


// Changing the default transaction version requires a two step process: first
// adapting relay policy by bumping TX_MAX_STANDARD_VERSION, and then later
// allowing the new transaction version in the wallet/RPC.
static constexpr decltype(CTransaction::nVersion) TX_MAX_STANDARD_VERSION{3};

/**
* Check for standard transaction types
* @return True if all outputs (scriptPubKeys) use only standard transaction forms
*/
bool IsStandardTx(const CTransaction& tx, const std::optional<unsigned>& max_datacarrier_bytes, bool permit_bare_multisig, const CFeeRate& dust_relay_fee, std::string& reason, bool pq_active = false);
/**
 * Check for standard transaction types
 * @param[in] mapInputs    Map of previous transactions that have outputs we're spending
 * @param[in] pq_active    Whether post-quantum outputs are active for the next block
 * @return True if all inputs (scriptSigs) use only standard transaction forms
 */
bool AreInputsStandard(const CTransaction& tx, const CCoinsViewCache& mapInputs, bool pq_active = false);

/** Compute the virtual transaction size (weight reinterpreted as bytes). */
int64_t GetVirtualTransactionSize(int64_t nWeight, int64_t nSigOp, unsigned int bytes_per_sigop);
int64_t GetVirtualTransactionSize(const CTransaction& tx, int64_t nSigOp, unsigned int bytes_per_sigop);
int64_t GetVirtualTransactionInputSize(const CTxIn& tx, int64_t nSigOp, unsigned int bytes_per_sigop);

static inline int64_t GetVirtualTransactionSize(const CTransaction& tx)
{
    return GetVirtualTransactionSize(tx, 0, 0);
}

static inline int64_t GetVirtualTransactionInputSize(const CTxIn& tx)
{
    return GetVirtualTransactionInputSize(tx, 0, 0);
}

/** The multiple of -agedcoinrelayfee a mempool transaction has to pay to be InstantSend-locked while
 *  locked transactions take up pinned_usage bytes of the mempool: 1 below start_bytes, then doubling at
 *  start_bytes and every step_bytes after it, at most MEMPOOL_LOCK_FEE_MAX_DOUBLINGS times. */
uint64_t GetLockFeeMultiplier(uint64_t pinned_usage, uint64_t start_bytes, uint64_t step_bytes);

#endif // BITCOIN_POLICY_POLICY_H
