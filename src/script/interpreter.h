// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-2022 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_SCRIPT_INTERPRETER_H
#define BITCOIN_SCRIPT_INTERPRETER_H

#include <consensus/amount.h>
#include <hash.h>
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

    SIGHASH_OUTPUT_MASK = 3,
    SIGHASH_INPUT_MASK = 0x80,
};

/** Script verification flags.
 *
 *  All flags are intended to be soft forks: the set of acceptable scripts under
 *  flags (A | B) is a subset of the acceptable scripts under flag (A). The one exception is
 *  SCRIPT_VERIFY_PQ_OUTPUTS, the rule of a hard fork.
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

    // Refuse a witness on an input whose spent output is not spent through one (BIP 141). Only an
    // output OP_2 <32 bytes> under SCRIPT_VERIFY_PQ_OUTPUTS is.
    //
    SCRIPT_VERIFY_WITNESS = (1U << 11),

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

    // An output OP_2 <32 bytes> is spent only through the witness of its input, by a leaf script of
    // the tree it commits to (dashpay/dips#202). Unlike the flags above, this one makes scripts
    // valid that are invalid without it: the deployment that sets it is a hard fork.
    //
    SCRIPT_VERIFY_PQ_OUTPUTS = (1U << 21),

    // Relay policy for spends of post-quantum outputs: fail a leaf version other than 0xd0 and an
    // OP_SUCCESSx, which are upgrade hooks, and a leaf that verifies more ECDSA signatures than its
    // witness pays for (dashpay/dips#202, dashpay/dips#203)
    //
    SCRIPT_VERIFY_DISCOURAGE_UPGRADABLE_LEAF_VERSION = (1U << 22),
    SCRIPT_VERIFY_DISCOURAGE_OP_SUCCESS = (1U << 23),
    SCRIPT_VERIFY_LEAF_ECDSA_DENSITY = (1U << 24),

    // Constants to point to the highest flag in use. Add new flags above this line.
    //
    SCRIPT_VERIFY_END_MARKER
};

bool CheckSignatureEncoding(const std::vector<unsigned char> &vchSig, unsigned int flags, ScriptError* serror);

struct PrecomputedTransactionData
{
    uint256 hashPrevouts, hashSequence, hashOutputs;
    bool m_ready = false;

    // BIP341 precomputed data.
    // These are single-SHA256, see https://github.com/bitcoin/bips/blob/master/bip-0341.mediawiki#cite_note-15.
    uint256 m_prevouts_single_hash;
    uint256 m_sequences_single_hash;
    uint256 m_outputs_single_hash;
    uint256 m_spent_amounts_single_hash;
    uint256 m_spent_scripts_single_hash;
    //! Single-SHA256 of the special transaction payload as the transaction serializes it, with its
    //! length: of an empty payload for a transaction that has none.
    uint256 m_payload_single_hash;
    //! Whether the 6 fields above are initialized.
    bool m_bip341_taproot_ready = false;

    std::vector<CTxOut> m_spent_outputs;
    //! Whether m_spent_outputs is initialized.
    bool m_spent_outputs_ready = false;

    PrecomputedTransactionData() = default;

    template <class T>
    void Init(const T& tx, std::vector<CTxOut>&& spent_outputs, bool force = false);

    template <class T>
    explicit PrecomputedTransactionData(const T& tx);
};

enum class SigVersion
{
    BASE = 0, //!< Bare scripts and BIP16 P2SH-wrapped redeemscripts
    LEAF = 4,   //!< A leaf script of a post-quantum output, leaf version 0xd0 (dashpay/dips#202), built on BIP 342
};

struct ScriptExecutionData
{
    //! Whether m_tapleaf_hash is initialized.
    bool m_tapleaf_hash_init = false;
    //! The tapleaf hash.
    uint256 m_tapleaf_hash;

    //! Whether m_validation_weight_left is initialized.
    bool m_validation_weight_left_init = false;
    //! How much validation weight is left (decremented by its scheme's cost for every non-empty signature).
    int64_t m_validation_weight_left;

    //! The ECDSA signatures a leaf script has verified
    int64_t m_leaf_ecdsa_checks{0};
};

/** Under SCRIPT_VERIFY_LEAF_ECDSA_DENSITY a leaf script verifies at most one ECDSA signature per
 *  LEAF_ECDSA_DENSITY_UNIT of LEAF_ECDSA_DENSITY_BASE plus the size of its witness: the density of
 *  the densest standard input without a witness */
static constexpr int64_t LEAF_ECDSA_DENSITY_BASE{300};
static constexpr int64_t LEAF_ECDSA_DENSITY_UNIT{168};

/** The scheme of a signature check in a leaf script of a post-quantum output, which is the
 *  key_version of its signature message (dashpay/dips#202). */
enum class LeafKeyVersion : uint8_t {
    ECDSA = 0x00,
    MLDSA65 = 0x01,
    SLHDSA128S = 0x02,
};

/** The script tree of a post-quantum output (dashpay/dips#202) is BIP 341's, with its own leaf
 *  version and no internal key: a control block is its first byte, the leaf version with its
 *  lowest bit set, and a path of up to 128 nodes. Upstream's TAPROOT_LEAF_TAPSCRIPT is 0xc0 and its
 *  TAPROOT_CONTROL_BASE_SIZE is 33. */
static constexpr uint8_t PQ_LEAF_VERSION = 0xd0;
static constexpr uint8_t PQ_LEAF_MASK = 0xfe;
static constexpr size_t PQ_CONTROL_BASE_SIZE = 1;
static constexpr size_t PQ_CONTROL_NODE_SIZE = 32;
static constexpr size_t PQ_CONTROL_MAX_NODE_COUNT = 128;
static constexpr size_t PQ_CONTROL_MAX_SIZE = PQ_CONTROL_BASE_SIZE + PQ_CONTROL_NODE_SIZE * PQ_CONTROL_MAX_NODE_COUNT;

extern const HashWriter HASHER_TAPSIGHASH; //!< Hasher with tag "TapSighash" pre-fed to it.
extern const HashWriter HASHER_TAPLEAF;    //!< Hasher with tag "TapLeaf" pre-fed to it.
extern const HashWriter HASHER_TAPBRANCH;  //!< Hasher with tag "TapBranch" pre-fed to it.

template <class T>
uint256 SignatureHash(const CScript& scriptCode, const T& txTo, unsigned int nIn, int nHashType, const CAmount& amount, SigVersion sigversion, const PrecomputedTransactionData* cache = nullptr);

class BaseSignatureChecker
{
public:
    virtual bool CheckECDSASignature(const std::vector<unsigned char>& scriptSig, const std::vector<unsigned char>& vchPubKey, const CScript& scriptCode, SigVersion sigversion) const
    {
        return false;
    }

    /** Verify a signature of a leaf script: `sig` is non-empty and ends in its hash type byte,
     *  `pubkey` has the size of its scheme's keys. On failure `serror` says why. */
    virtual bool CheckLeafSignature(Span<const unsigned char> sig, Span<const unsigned char> pubkey,
                                    LeafKeyVersion key_version, const ScriptExecutionData& execdata,
                                    ScriptError* serror) const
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

/** The message that a signature check in a leaf script of a post-quantum output signs
 *  (dashpay/dips#202): BIP 342's, for the leaf of `execdata` and `key_version`, followed by the
 *  hash of the special transaction payload. False for a hash type other than ALL, NONE or SINGLE,
 *  with or without ANYONECANPAY, and for SINGLE without an output at the index of the input. Where
 *  `cache` has no BIP 341 hashes (it was not given the spent outputs, or none of them is such an
 *  output and the precomputation was not forced), `mdb` decides. */
template<typename T>
bool SignatureHashLeaf(uint256& hash_out, const ScriptExecutionData& execdata, const T& tx_to, uint32_t in_pos, uint8_t hash_type, LeafKeyVersion key_version, const PrecomputedTransactionData& cache, MissingDataBehavior mdb);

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
    virtual bool VerifyECDSASignature(const std::vector<unsigned char>& vchSig, const CPubKey& vchPubKey, const uint256& sighash) const;

public:
    GenericTransactionSignatureChecker(const T* txToIn, unsigned int nInIn, const CAmount& amountIn, MissingDataBehavior mdb) : txTo(txToIn), m_mdb(mdb), nIn(nInIn), amount(amountIn), txdata(nullptr) {}
    GenericTransactionSignatureChecker(const T* txToIn, unsigned int nInIn, const CAmount& amountIn, const PrecomputedTransactionData& txdataIn, MissingDataBehavior mdb) : txTo(txToIn), m_mdb(mdb), nIn(nInIn), amount(amountIn), txdata(&txdataIn) {}
    bool CheckECDSASignature(const std::vector<unsigned char>& scriptSig, const std::vector<unsigned char>& vchPubKey, const CScript& scriptCode, SigVersion sigversion) const override;
    bool CheckLeafSignature(Span<const unsigned char> sig, Span<const unsigned char> pubkey, LeafKeyVersion key_version,
                            const ScriptExecutionData& execdata, ScriptError* serror) const override;
    bool CheckLockTime(const CScriptNum& nLockTime) const override;
    bool CheckSequence(const CScriptNum& nSequence) const override;
    bool CheckDataSig(const std::vector<unsigned char>& vchSig, const std::vector<unsigned char>& vchMessage,
                      const std::vector<unsigned char>& vchPubKey) const override;
};

using TransactionSignatureChecker = GenericTransactionSignatureChecker<CTransaction>;
using MutableTransactionSignatureChecker = GenericTransactionSignatureChecker<CMutableTransaction>;

class DeferringSignatureChecker : public BaseSignatureChecker
{
protected:
    const BaseSignatureChecker& m_checker;

public:
    DeferringSignatureChecker(const BaseSignatureChecker& checker) : m_checker(checker) {}

    bool CheckECDSASignature(const std::vector<unsigned char>& scriptSig, const std::vector<unsigned char>& vchPubKey, const CScript& scriptCode, SigVersion sigversion) const override
    {
        return m_checker.CheckECDSASignature(scriptSig, vchPubKey, scriptCode, sigversion);
    }
    bool CheckLeafSignature(Span<const unsigned char> sig, Span<const unsigned char> pubkey, LeafKeyVersion key_version,
                            const ScriptExecutionData& execdata, ScriptError* serror) const override
    {
        return m_checker.CheckLeafSignature(sig, pubkey, key_version, execdata, serror);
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
};

/** Compute the BIP341 tapleaf hash from leaf version & script. */
uint256 ComputeTapleafHash(uint8_t leaf_version, Span<const unsigned char> script);
/** Compute the BIP341 tapbranch hash from two branches.
  * Spans must be 32 bytes each. */
uint256 ComputeTapbranchHash(Span<const unsigned char> a, Span<const unsigned char> b);
/** Compute the root of the script tree of a post-quantum output from control block and leaf hash.
 *  Requires control block to have valid length (1 + k*32, with k in {0,1,..,128}). */
uint256 ComputeScriptTreeRoot(Span<const unsigned char> control, const uint256& tapleaf_hash);

bool EvalScript(std::vector<std::vector<unsigned char> >& stack, const CScript& script, unsigned int flags, const BaseSignatureChecker& checker, SigVersion sigversion, ScriptExecutionData& execdata, ScriptError* error = nullptr);
bool EvalScript(std::vector<std::vector<unsigned char> >& stack, const CScript& script, unsigned int flags, const BaseSignatureChecker& checker, SigVersion sigversion, ScriptError* error = nullptr);
/** Verify an input: `witness` is the input's witness, which a spend of a post-quantum output reads
 *  (nullptr: an input without one) */
bool VerifyScript(const CScript& scriptSig, const CScript& scriptPubKey, const CScriptWitness* witness, unsigned int flags, const BaseSignatureChecker& checker, ScriptError* error = nullptr);
bool VerifyScript(const CScript& scriptSig, const CScript& scriptPubKey, unsigned int flags, const BaseSignatureChecker& checker, ScriptError* error = nullptr);

int FindAndDelete(CScript& script, const CScript& b);

#endif // BITCOIN_SCRIPT_INTERPRETER_H
