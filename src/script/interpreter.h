// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-2022 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_SCRIPT_INTERPRETER_H
#define BITCOIN_SCRIPT_INTERPRETER_H

#include <consensus/amount.h>
#include <primitives/transaction.h>
#include <script/script_error.h> // IWYU pragma: export
#include <span.h>
#include <uint256.h>

#include <cstddef>
#include <cstdint>
#include <vector>

class CPubKey;
class CScript;
class CScriptNum;
class XOnlyPubKey;

/** Signature hash types/flags */
enum
{
    SIGHASH_ALL = 1,
    SIGHASH_NONE = 2,
    SIGHASH_SINGLE = 3,
    SIGHASH_ANYONECANPAY = 0x80,
};

/** Script verification flags.
 *
 *  All flags are intended to be soft forks: the set of acceptable scripts under
 *  flags (A | B) is a subset of the acceptable scripts under flag (A).
 */
enum : uint32_t {
    SCRIPT_VERIFY_NONE      = 0,

    // Evaluate P2SH subscripts (BIP16).
    SCRIPT_VERIFY_P2SH      = (1U << 0),

    // Passing a non-strict-DER signature or one with undefined hashtype to a checksig operation causes script failure.
    // Evaluating a pubkey that is not (0x04 + 64 bytes) or (0x02 or 0x03 + 32 bytes) by checksig causes script failure.
    // (not used or intended as a consensus rule).
    SCRIPT_VERIFY_STRICTENC = (1U << 1),

    // Passing a non-strict-DER signature to a checksig operation causes script failure (BIP62 rule 1)
    SCRIPT_VERIFY_DERSIG    = (1U << 2),

    // Passing a non-strict-DER signature or one with S > order/2 to a checksig operation causes script failure
    // (BIP62 rule 5).
    SCRIPT_VERIFY_LOW_S     = (1U << 3),

    // verify dummy stack item consumed by CHECKMULTISIG is of zero-length (BIP62 rule 7).
    SCRIPT_VERIFY_NULLDUMMY = (1U << 4),

    // Using a non-push operator in the scriptSig causes script failure (BIP62 rule 2).
    SCRIPT_VERIFY_SIGPUSHONLY = (1U << 5),

    // Require minimal encodings for all push operations (OP_0... OP_16, OP_1NEGATE where possible, direct
    // pushes up to 75 bytes, OP_PUSHDATA up to 255 bytes, OP_PUSHDATA2 for anything larger). Evaluating
    // any other push causes the script to fail (BIP62 rule 3).
    // In addition, whenever a stack element is interpreted as a number, it must be of minimal length (BIP62 rule 4).
    SCRIPT_VERIFY_MINIMALDATA = (1U << 6),

    // Discourage use of NOPs reserved for upgrades (NOP1-10)
    //
    // Provided so that nodes can avoid accepting or mining transactions
    // containing executed NOP's whose meaning may change after a soft-fork,
    // thus rendering the script invalid; with this flag set executing
    // discouraged NOPs fails the script. This verification flag will never be
    // a mandatory flag applied to scripts in a block. NOPs that are not
    // executed, e.g.  within an unexecuted IF ENDIF block, are *not* rejected.
    // NOPs that have associated forks to give them new meaning (CLTV, CSV)
    // are not subject to this rule.
    SCRIPT_VERIFY_DISCOURAGE_UPGRADABLE_NOPS  = (1U << 7),

    // Require that only a single stack element remains after evaluation. This changes the success criterion from
    // "At least one stack element must remain, and when interpreted as a boolean, it must be true" to
    // "Exactly one stack element must remain, and when interpreted as a boolean, it must be true".
    // (BIP62 rule 6)
    // Note: CLEANSTACK should never be used without P2SH.
    SCRIPT_VERIFY_CLEANSTACK = (1U << 8),

    // Verify CHECKLOCKTIMEVERIFY
    //
    // See BIP65 for details.
    SCRIPT_VERIFY_CHECKLOCKTIMEVERIFY = (1U << 9),

    // support CHECKSEQUENCEVERIFY opcode
    //
    // See BIP112 for details
    SCRIPT_VERIFY_CHECKSEQUENCEVERIFY = (1U << 10),

    // Signature(s) must be empty vector if a CHECK(MULTI)SIG operation failed
    //
    SCRIPT_VERIFY_NULLFAIL = (1U << 14),

    // DIP0020_OPCODES - ignored.
    // Was used to enable the opcodes listed in DIP0020
    // (OP_CAT, OP_AND, OP_OR, OP_XOR, OP_DIV, OP_MOD, OP_SPLIT, OP_BIN2NUM,
    // OP_NUM2BIN, OP_CHECKDATASIG, OP_CHECKDATASIGVERIFY).
    // SCRIPT_ENABLE_DIP0020_OPCODES = (1U << 15),

    // Making OP_CODESEPARATOR and FindAndDelete fail
    //
    SCRIPT_VERIFY_CONST_SCRIPTCODE = (1U << 16),

    // Evaluate post-quantum (pay-to-Merkle-root) outputs: OP_2 <32-byte root>.
    // Unlike the flags above this one is not a soft fork: a spend it accepts
    // may carry stack elements over 520 bytes, which fail without it.
    SCRIPT_VERIFY_PQ = (1U << 17),

    // The ECDSA freeze applies to this input: if its script executed at least
    // one successful ECDSA signature check and no successful post-quantum
    // signature check, it fails. Set per input, never for a whole block.
    SCRIPT_VERIFY_ECDSA_FROZEN = (1U << 18),

    // Discourage post-quantum leaf versions and public key types reserved for
    // upgrades. Never a mandatory flag.
    SCRIPT_VERIFY_DISCOURAGE_UPGRADABLE_PQ = (1U << 19),

    // Discourage a post-quantum spend whose leaf verified more ECDSA signatures than an input
    // of its weight verifies under the rules before witnesses (PQ_STANDARD_WEIGHT_PER_ECDSA_CHECK).
    // Never a mandatory flag.
    SCRIPT_VERIFY_DISCOURAGE_DENSE_PQ_CHECKS = (1U << 21),

    // Constants to point to the highest flag in use. Add new flags above this line.
    //
    SCRIPT_VERIFY_END_MARKER
};

bool CheckSignatureEncoding(const std::vector<unsigned char> &vchSig, unsigned int flags, ScriptError* serror);

struct PrecomputedTransactionData
{
    uint256 hashPrevouts, hashSequence, hashOutputs;
    bool m_ready = false;
    std::vector<CTxOut> m_spent_outputs;

    //! Single-SHA256 hashes the post-quantum signature hash commits to. Set
    //! when the spent outputs of every input were given to Init().
    bool m_pq_ready = false;
    uint256 m_prevouts_single_hash;
    uint256 m_sequences_single_hash;
    uint256 m_outputs_single_hash;
    uint256 m_spent_amounts_single_hash;
    uint256 m_spent_scripts_single_hash;
    uint256 m_extra_payload_single_hash;

    PrecomputedTransactionData() = default;

    template <class T>
    void Init(const T& tx, std::vector<CTxOut>&& spent_outputs, bool force = false);

    template <class T>
    explicit PrecomputedTransactionData(const T& tx);
};

enum class SigVersion
{
    BASE = 0,
    PQ_LEAF = 1, //!< A leaf script of a post-quantum output
};

/** State of one input's script evaluation that outlives a single EvalScript call. */
struct ScriptExecutionData
{
    //! Whether m_leaf_hash is set, which it is while a post-quantum leaf executes.
    bool m_leaf_hash_init = false;
    uint256 m_leaf_hash;

    //! What signature checks in a post-quantum leaf may still cost.
    bool m_validation_budget_init = false;
    int64_t m_validation_budget = 0;

    //! Successful signature checks so far, for the ECDSA freeze.
    unsigned int m_ecdsa_sig_checks = 0;
    unsigned int m_pq_sig_checks = 0;
};

/** The hash of an input's witness that its scriptSig, and so the txid, commits to. */
uint256 ComputeWitnessHash(const CScriptWitness& witness);
/** The scriptSig of an input with the given witness: OP_RETURN <hash of the witness>. */
CScript WitnessCommitmentScript(const uint256& witness_hash);
CScript WitnessCommitmentScript(const CScriptWitness& witness);

/** Hash of a leaf of a post-quantum output's script tree: BIP 341's construction under this output type's own tag. */
uint256 ComputePQLeafHash(uint8_t leaf_version, const CScript& script);
/** Hash of the parent of two nodes, which are ordered before hashing. */
uint256 ComputePQBranchHash(Span<const unsigned char> a, Span<const unsigned char> b);
/** The Merkle root a control block proves leaf_hash under. The control block must be well-formed. */
uint256 ComputePQMerkleRoot(Span<const unsigned char> control, const uint256& leaf_hash);

/**
 * The signature hash for checks in a post-quantum leaf. Fails if the hash type
 * is undefined, if SIGHASH_SINGLE has no matching output, or if the spent
 * outputs are missing from cache.
 */
template <class T>
bool SignatureHashPQ(uint256& hash_out, const ScriptExecutionData& execdata, const T& tx_to, uint32_t in_pos, uint8_t hash_type, uint8_t key_type, const PrecomputedTransactionData& cache);

template <class T>
uint256 SignatureHash(const CScript& scriptCode, const T& txTo, unsigned int nIn, int nHashType, const CAmount& amount, SigVersion sigversion, const PrecomputedTransactionData* cache = nullptr);

class BaseSignatureChecker
{
public:
    virtual bool CheckSig(const std::vector<unsigned char>& scriptSig, const std::vector<unsigned char>& vchPubKey, const CScript& scriptCode, SigVersion sigversion) const
    {
        return false;
    }

    virtual bool CheckLockTime(const CScriptNum& nLockTime) const
    {
         return false;
    }

    virtual bool CheckSequence(const CScriptNum& nSequence) const
    {
         return false;
    }

    /** Verify vchSig as an ECDSA signature by vchPubKey over SHA256(vchMessage), as CHECKDATASIG does */
    virtual bool CheckDataSig(const std::vector<unsigned char>& vchSig, const std::vector<unsigned char>& vchMessage,
                              const std::vector<unsigned char>& vchPubKey) const;

    /**
     * Verify a signature in a post-quantum leaf. sig ends with its hash type
     * byte and pubkey starts with a known key type byte; the caller has
     * checked their sizes and, for ECDSA, the signature encoding.
     */
    virtual bool CheckPQLeafSig(Span<const unsigned char> sig, Span<const unsigned char> pubkey, const ScriptExecutionData& execdata) const
    {
        return false;
    }

    virtual ~BaseSignatureChecker() {}
};

/** Enum to specify what *TransactionSignatureChecker's behavior should be
 *  when dealing with missing transaction data.
 */
enum class MissingDataBehavior
{
    ASSERT_FAIL,  //!< Abort execution through assertion failure (for consensus code)
    FAIL,         //!< Just act as if the signature was invalid
};

template <class T>
class GenericTransactionSignatureChecker : public BaseSignatureChecker
{
private:
    const T* txTo;
    const MissingDataBehavior m_mdb;
    unsigned int nIn;
    const CAmount amount;
    const PrecomputedTransactionData* txdata;

protected:
    virtual bool VerifySignature(const std::vector<unsigned char>& vchSig, const CPubKey& vchPubKey, const uint256& sighash) const;
    /** Verify a SHRINCS, SLH-DSA or ML-DSA signature; pubkey excludes its key type byte. */
    virtual bool VerifyPQSignature(uint8_t key_type, Span<const unsigned char> sig, Span<const unsigned char> pubkey, const uint256& sighash) const;

public:
    GenericTransactionSignatureChecker(const T* txToIn, unsigned int nInIn, const CAmount& amountIn, MissingDataBehavior mdb) : txTo(txToIn), m_mdb(mdb), nIn(nInIn), amount(amountIn), txdata(nullptr) {}
    GenericTransactionSignatureChecker(const T* txToIn, unsigned int nInIn, const CAmount& amountIn, const PrecomputedTransactionData& txdataIn, MissingDataBehavior mdb) : txTo(txToIn), m_mdb(mdb), nIn(nInIn), amount(amountIn), txdata(&txdataIn) {}
    bool CheckSig(const std::vector<unsigned char>& scriptSig, const std::vector<unsigned char>& vchPubKey, const CScript& scriptCode, SigVersion sigversion) const override;
    bool CheckLockTime(const CScriptNum& nLockTime) const override;
    bool CheckSequence(const CScriptNum& nSequence) const override;
    bool CheckDataSig(const std::vector<unsigned char>& vchSig, const std::vector<unsigned char>& vchMessage,
                      const std::vector<unsigned char>& vchPubKey) const override;
    bool CheckPQLeafSig(Span<const unsigned char> sig, Span<const unsigned char> pubkey, const ScriptExecutionData& execdata) const override;
};

using TransactionSignatureChecker = GenericTransactionSignatureChecker<CTransaction>;
using MutableTransactionSignatureChecker = GenericTransactionSignatureChecker<CMutableTransaction>;

class DeferringSignatureChecker : public BaseSignatureChecker
{
protected:
    const BaseSignatureChecker& m_checker;

public:
    DeferringSignatureChecker(const BaseSignatureChecker& checker) : m_checker(checker) {}

    bool CheckSig(const std::vector<unsigned char>& scriptSig, const std::vector<unsigned char>& vchPubKey, const CScript& scriptCode, SigVersion sigversion) const override
    {
        return m_checker.CheckSig(scriptSig, vchPubKey, scriptCode, sigversion);
    }
    bool CheckLockTime(const CScriptNum& nLockTime) const override
    {
        return m_checker.CheckLockTime(nLockTime);
    }
    bool CheckSequence(const CScriptNum& nSequence) const override
    {
        return m_checker.CheckSequence(nSequence);
    }
    bool CheckDataSig(const std::vector<unsigned char>& vchSig, const std::vector<unsigned char>& vchMessage,
                      const std::vector<unsigned char>& vchPubKey) const override
    {
        return m_checker.CheckDataSig(vchSig, vchMessage, vchPubKey);
    }
    bool CheckPQLeafSig(Span<const unsigned char> sig, Span<const unsigned char> pubkey, const ScriptExecutionData& execdata) const override
    {
        return m_checker.CheckPQLeafSig(sig, pubkey, execdata);
    }
};

bool EvalScript(std::vector<std::vector<unsigned char> >& stack, const CScript& script, unsigned int flags, const BaseSignatureChecker& checker, SigVersion sigversion, ScriptExecutionData& execdata, ScriptError* error = nullptr);
bool EvalScript(std::vector<std::vector<unsigned char> >& stack, const CScript& script, unsigned int flags, const BaseSignatureChecker& checker, SigVersion sigversion, ScriptError* error = nullptr);
/**
 * rests_on_ecdsa_alone, if given, is told whether the scripts checked an ECDSA signature
 * successfully and no post-quantum one. It means something only for a spend that is valid.
 */
bool VerifyScript(const CScript& scriptSig, const CScript& scriptPubKey, const CScriptWitness* witness, unsigned int flags, const BaseSignatureChecker& checker, ScriptError* error = nullptr, bool* rests_on_ecdsa_alone = nullptr);

int FindAndDelete(CScript& script, const CScript& b);

#endif // BITCOIN_SCRIPT_INTERPRETER_H
