// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-2022 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_PRIMITIVES_TRANSACTION_H
#define BITCOIN_PRIMITIVES_TRANSACTION_H

#include <attributes.h>
#include <bls/bls24_enabled.h>
#include <consensus/amount.h>
#include <crypto/common.h>
#include <script/script.h>
#include <serialize.h>
#include <uint256.h>
#include <util/transaction_identifier.h> // IWYU pragma: export

#include <algorithm>
#include <cstdint>
#include <ios>
#include <iterator>
#include <limits>
#include <memory>
#include <numeric>
#include <string>
#include <utility>
#include <string_view>
#include <type_traits>
#include <vector>

/** Transaction types */
enum {
    TRANSACTION_NORMAL = 0,
    TRANSACTION_PROVIDER_REGISTER = 1,
    TRANSACTION_PROVIDER_UPDATE_SERVICE = 2,
    TRANSACTION_PROVIDER_UPDATE_REGISTRAR = 3,
    TRANSACTION_PROVIDER_UPDATE_REVOKE = 4,
    TRANSACTION_COINBASE = 5,
    TRANSACTION_QUORUM_COMMITMENT = 6,
    TRANSACTION_MNHF_SIGNAL = 7,
    TRANSACTION_ASSET_LOCK = 8,
    TRANSACTION_ASSET_UNLOCK = 9,
    TRANSACTION_PROVIDER_DISSOLVE = 10,
    TRANSACTION_PROVIDER_UPDATE_SHARE = 11,
    TRANSACTION_PROVIDER_UPDATE_SHARED_REGISTRAR = 12,
    // 17 is never to be used: a test build gave it an operator key on BLS24-509
    TRANSACTION_PROVIDER_UPDATE_PQ = 19,
};

/** Size of the trailing payload fields holding the quorum signing info (requestedHeight,
 *  quorumHash, quorumSig) - the only fields Platform changes when it re-signs an expired
 *  withdrawal. */
static constexpr size_t ASSET_UNLOCK_QUORUM_INFO_SIZE{4 + 32 + 96};
/** Serialized size of the asset unlock (credit withdrawal) special transaction payload:
 *  version (1) + index (8) + fee (4) + the quorum signing info. */
static constexpr size_t ASSET_UNLOCK_PAYLOAD_SIZE{1 + 8 + 4 + ASSET_UNLOCK_QUORUM_INFO_SIZE};
/** First asset unlock payload version whose transaction hash excludes the quorum signing info,
 *  so that every re-signed instance of one withdrawal shares one txid. */
static constexpr uint8_t ASSET_UNLOCK_STABLE_TXID_VERSION{2};
/** The asset unlock payload version whose quorum signing info names a scheme and carries its proof
 *  as a byte string: requestedHeight, quorumHash, a scheme id and the proof. Its transaction hash
 *  is over the transaction with the payload cut down to version, index and fee. */
static constexpr uint8_t ASSET_UNLOCK_SCHEME_VERSION{3};
/** Size of the payload fields ahead of the quorum signing info: version, index and fee. */
static constexpr size_t ASSET_UNLOCK_PREFIX_SIZE{1 + 8 + 4};
/** Bounds of a version 3 payload: an empty proof, and the longest proof of a scheme known here,
 *  which is a signature of BLS24-509. Every size in between is shorter than a payload of versions
 *  1 and 2, so the size alone tells the two layouts apart. */
static constexpr size_t ASSET_UNLOCK_SCHEME_PAYLOAD_MIN_SIZE{ASSET_UNLOCK_PREFIX_SIZE + 4 + 32 + 1 + 1};
static constexpr size_t ASSET_UNLOCK_SCHEME_PAYLOAD_MAX_SIZE{ASSET_UNLOCK_SCHEME_PAYLOAD_MIN_SIZE + 64};
static_assert(ASSET_UNLOCK_SCHEME_PAYLOAD_MAX_SIZE < ASSET_UNLOCK_PAYLOAD_SIZE);
/** DIP-27 signing request id prefix; the request id SHA256d(prefix ‖ index) identifies a
 *  withdrawal across every instance and version of its asset unlock transaction. */
static constexpr std::string_view ASSET_UNLOCK_REQUESTID_PREFIX{"plwdtx"};

/** An outpoint - a combination of a transaction hash and an index n into its vout */
class COutPoint
{
public:
    uint256 hash;
    uint32_t n;

    static constexpr uint32_t NULL_INDEX = std::numeric_limits<uint32_t>::max();

    COutPoint(): n(NULL_INDEX) { }
    COutPoint(const uint256& hashIn, uint32_t nIn): hash(hashIn), n(nIn) { }

    SERIALIZE_METHODS(COutPoint, obj) { READWRITE(obj.hash, obj.n); }

    void SetNull() { hash.SetNull(); n = NULL_INDEX; }
    bool IsNull() const { return (hash.IsNull() && n == NULL_INDEX); }

    friend bool operator<(const COutPoint& a, const COutPoint& b)
    {
        int cmp = a.hash.Compare(b.hash);
        return cmp < 0 || (cmp == 0 && a.n < b.n);
    }

    friend bool operator==(const COutPoint& a, const COutPoint& b)
    {
        return (a.hash == b.hash && a.n == b.n);
    }

    friend bool operator!=(const COutPoint& a, const COutPoint& b)
    {
        return !(a == b);
    }

    std::string ToString() const;
    std::string ToStringShort() const;
};

/** An input of a transaction.  It contains the location of the previous
 * transaction's output that it claims and a signature that matches the
 * output's public key.
 */
class CTxIn
{
public:
    COutPoint prevout;
    CScript scriptSig;
    uint32_t nSequence;
    CScriptWitness scriptWitness; //!< Only serialized through CTransaction

    /**
     * Setting nSequence to this value for every input in a transaction
     * disables nLockTime/IsFinalTx().
     * It fails OP_CHECKLOCKTIMEVERIFY/CheckLockTime() for any input that has
     * it set (BIP 65).
     * It has SEQUENCE_LOCKTIME_DISABLE_FLAG set (BIP 68/112).
     */
    static const uint32_t SEQUENCE_FINAL = 0xffffffff;
    /**
     * This is the maximum sequence number that enables both nLockTime and
     * OP_CHECKLOCKTIMEVERIFY (BIP 65).
     * It has SEQUENCE_LOCKTIME_DISABLE_FLAG set (BIP 68/112).
     */
    static const uint32_t MAX_SEQUENCE_NONFINAL{SEQUENCE_FINAL - 1};

    // Below flags apply in the context of BIP 68. BIP 68 requires the tx
    // version to be set to 2, or higher.
    /**
     * If this flag is set, CTxIn::nSequence is NOT interpreted as a
     * relative lock-time.
     * It skips SequenceLocks() for any input that has it set (BIP 68).
     * It fails OP_CHECKSEQUENCEVERIFY/CheckSequence() for any input that has
     * it set (BIP 112).
     */
    static const uint32_t SEQUENCE_LOCKTIME_DISABLE_FLAG = (1U << 31);

    /**
     * If CTxIn::nSequence encodes a relative lock-time and this flag
     * is set, the relative lock-time has units of 512 seconds,
     * otherwise it specifies blocks with a granularity of 1. */
    static const uint32_t SEQUENCE_LOCKTIME_TYPE_FLAG = (1 << 22);

    /**
     * If CTxIn::nSequence encodes a relative lock-time, this mask is
     * applied to extract that lock-time from the sequence field. */
    static const uint32_t SEQUENCE_LOCKTIME_MASK = 0x0000ffff;

    /**
     * In order to use the same number of bits to encode roughly the
     * same wall-clock duration, and because blocks are naturally
     * limited to occur every 600s on average, the minimum granularity
     * for time-based relative lock-time is fixed at 512 seconds.
     * Converting from CTxIn::nSequence to seconds is performed by
     * multiplying by 512 = 2^9, or equivalently shifting up by
     * 9 bits. */
    static const int SEQUENCE_LOCKTIME_GRANULARITY = 9;

    CTxIn()
    {
        nSequence = SEQUENCE_FINAL;
    }

    explicit CTxIn(COutPoint prevoutIn, CScript scriptSigIn=CScript(), uint32_t nSequenceIn=SEQUENCE_FINAL);
    CTxIn(uint256 hashPrevTx, uint32_t nOut, CScript scriptSigIn=CScript(), uint32_t nSequenceIn=SEQUENCE_FINAL);

    SERIALIZE_METHODS(CTxIn, obj) { READWRITE(obj.prevout, obj.scriptSig, obj.nSequence); }

    friend bool operator==(const CTxIn& a, const CTxIn& b)
    {
        return (a.prevout   == b.prevout &&
                a.scriptSig == b.scriptSig &&
                a.nSequence == b.nSequence);
    }

    friend bool operator!=(const CTxIn& a, const CTxIn& b)
    {
        return !(a == b);
    }

    friend bool operator<(const CTxIn& a, const CTxIn& b)
    {
        return a.prevout<b.prevout;
    }

    std::string ToString() const;
};

/** An output of a transaction.  It contains the public key that the next input
 * must be able to sign with to claim it.
 */
class CTxOut
{
public:
    CAmount nValue;
    CScript scriptPubKey;

    CTxOut()
    {
        SetNull();
    }

    CTxOut(const CAmount& nValueIn, CScript scriptPubKeyIn);

    SERIALIZE_METHODS(CTxOut, obj) { READWRITE(obj.nValue, obj.scriptPubKey); }

    void SetNull()
    {
        nValue = -1;
        scriptPubKey.clear();
    }

    bool IsNull() const
    {
        return (nValue == -1);
    }

    friend bool operator==(const CTxOut& a, const CTxOut& b)
    {
        return (a.nValue       == b.nValue &&
                a.scriptPubKey == b.scriptPubKey);
    }

    friend bool operator!=(const CTxOut& a, const CTxOut& b)
    {
        return !(a == b);
    }

    std::string ToString() const;
};

struct CMutableTransaction;

struct TransactionSerParams {
    const bool allow_witness;
    //! Read the extended serialization whatever chain the process is on (see IsTxWitnessKnown)
    const bool any_chain{false};
    SER_PARAMS_OPFUNC
};
static constexpr TransactionSerParams TX_WITH_WITNESS{.allow_witness = true};
static constexpr TransactionSerParams TX_NO_WITNESS{.allow_witness = false};
/**
 * For transactions that this software stored itself, in a file that says nothing of the chain
 * it was written on: a wallet. A transaction is in such a file with witnesses only if it was
 * valid with them, and the file is read by tools that are not told the chain's schedule.
 */
static constexpr TransactionSerParams TX_WITH_WITNESS_STORED{.allow_witness = true, .any_chain = true};

/**
 * Whether the extended transaction serialization is read. It is on a chain whose rules
 * schedule witnesses, and on no other: there a zero where the number of inputs stands is the
 * number of inputs, as it always was. Set when the chain is selected.
 */
void SetTxWitnessKnown(bool known);
bool IsTxWitnessKnown();

namespace tx_ser_detail {
template <typename T>
struct FindParams {
    static constexpr bool found{false};
};
template <typename SubStream, typename Params>
struct FindParams<ParamsStream<SubStream, Params>> {
    static constexpr bool found{std::is_convertible_v<Params, TransactionSerParams> ||
                                FindParams<std::remove_cv_t<std::remove_reference_t<SubStream>>>::found};
};
} // namespace tx_ser_detail

/** The parameters a stream carries for transactions. A stream that carries none serializes
 *  a transaction whole, with its witnesses. */
template <typename Stream>
TransactionSerParams GetTxSerParams(const Stream& s)
{
    if constexpr (tx_ser_detail::FindParams<Stream>::found) {
        return s.template GetParams<TransactionSerParams>();
    } else {
        return TX_WITH_WITNESS;
    }
}

template<typename TxType>
inline CAmount CalculateOutputValue(const TxType& tx)
{
    return std::accumulate(tx.vout.cbegin(), tx.vout.cend(), CAmount{0}, [](CAmount sum, const auto& txout) { return sum + txout.nValue; });
}


/** nVersion and nType share one 32-bit wire field. nVersion fills the low half as raw bits:
 *  sign-extending a negative nVersion would overwrite nType. */
constexpr int32_t PackVersionAndType(int16_t nVersion, uint16_t nType)
{
    return static_cast<int32_t>(static_cast<uint16_t>(nVersion) | (static_cast<uint32_t>(nType) << 16));
}

/** Whether a transaction of this version and type carries an extra payload after its lock time. */
constexpr bool TxHasExtraPayloadField(int16_t nVersion, uint16_t nType)
{
    return nVersion >= 3 && nType != TRANSACTION_NORMAL;
}

/**
 * Whether a transaction of this type can be in the extended serialization. A coinbase, a
 * quorum commitment, an EHF signal and an asset unlock cannot: none of them has an input that
 * spends anything, so none has a witness, and an asset unlock with one output begins in its
 * basic serialization with the two bytes that mark the extended one.
 *
 * By the type field alone, whatever the version, as CheckTransaction allows a transaction
 * without inputs by the type field alone: below DIP0003 nothing asks the version of such a
 * transaction to be 3, and a block with one must be read as every version read it.
 */
constexpr bool TxMayHaveWitness(uint16_t nType)
{
    return nType != TRANSACTION_COINBASE && nType != TRANSACTION_QUORUM_COMMITMENT &&
           nType != TRANSACTION_MNHF_SIGNAL && nType != TRANSACTION_ASSET_UNLOCK;
}

/**
 * Read the witness of one input. A witness of more items than a script may have on its stack
 * is in no valid transaction (VerifyPQMerkleRootSpend refuses it whatever the leaf), so it is
 * refused here, before memory is taken for it: an empty item is one byte in a message and a
 * vector in memory.
 */
template <typename Stream>
void UnserializeWitnessStack(Stream& s, std::vector<std::vector<unsigned char>>& stack)
{
    const uint64_t count{ReadCompactSize(s)};
    if (count > MAX_STACK_SIZE) throw std::ios_base::failure("Witness has more items than a script stack may");
    stack.clear();
    stack.resize(count);
    for (std::vector<unsigned char>& item : stack) s >> item;
}

/**
 * Basic transaction serialization format:
 * - int32_t nVersion | nType << 16
 * - std::vector<CTxIn> vin
 * - std::vector<CTxOut> vout
 * - uint32_t nLockTime
 * - if (nVersion >= 3 && nType != 0): std::vector<uint8_t> vExtraPayload
 *
 * Extended transaction serialization format (BIP 144, with Dash's payload behind it):
 * - int32_t nVersion | nType << 16
 * - unsigned char dummy = 0x00
 * - unsigned char flags (!= 0)
 * - std::vector<CTxIn> vin
 * - std::vector<CTxOut> vout
 * - if (flags & 1):
 *   - CScriptWitness scriptWitness; (deserialized into CTxIn)
 * - uint32_t nLockTime
 * - if (nVersion >= 3 && nType != 0): std::vector<uint8_t> vExtraPayload
 */
template<typename Stream, typename TxType>
void UnserializeTransaction(TxType& tx, Stream& s, const TransactionSerParams& params)
{
    int32_t n32bitVersion;
    s >> n32bitVersion;
    tx.nVersion = static_cast<int16_t>(n32bitVersion & 0xffff);
    tx.nType = static_cast<uint16_t>((n32bitVersion >> 16) & 0xffff);
    const bool fAllowWitness = params.allow_witness && TxMayHaveWitness(tx.nType) && (params.any_chain || IsTxWitnessKnown());

    unsigned char flags = 0;
    tx.vin.clear();
    tx.vout.clear();
    /* Try to read the vin. In case the dummy is there, this will be read as an empty vector. */
    s >> tx.vin;
    if (tx.vin.size() == 0 && fAllowWitness) {
        /* We read a dummy or an empty vin. */
        s >> flags;
        if (flags != 0) {
            s >> tx.vin;
            s >> tx.vout;
        }
    } else {
        /* We read a non-empty vin. Assume a normal vout follows. */
        s >> tx.vout;
    }
    if ((flags & 1) && fAllowWitness) {
        /* The witness flag is present, and we support witnesses. */
        flags ^= 1;
        for (size_t i = 0; i < tx.vin.size(); i++) {
            UnserializeWitnessStack(s, tx.vin[i].scriptWitness.stack);
        }
        if (!tx.HasWitness()) {
            /* It's illegal to encode witnesses when all witness stacks are empty. */
            throw std::ios_base::failure("Superfluous witness record");
        }
    }
    if (flags) {
        /* Unknown flag in the serialization */
        throw std::ios_base::failure("Unknown transaction optional data");
    }
    s >> tx.nLockTime;
    tx.vExtraPayload.clear();
    if (TxHasExtraPayloadField(tx.nVersion, tx.nType)) {
        s >> tx.vExtraPayload;
    }
}

template<typename Stream, typename TxType>
void SerializeTransaction(const TxType& tx, Stream& s, const TransactionSerParams& params)
{
    const bool fAllowWitness = params.allow_witness && TxMayHaveWitness(tx.nType);

    s << PackVersionAndType(tx.nVersion, tx.nType);
    unsigned char flags = 0;
    // Consistency check
    if (fAllowWitness) {
        /* Check whether witnesses need to be serialized. */
        if (tx.HasWitness()) {
            flags |= 1;
        }
    }
    if (flags) {
        /* Use extended format in case witnesses are to be serialized. */
        std::vector<CTxIn> vinDummy;
        s << vinDummy;
        s << flags;
    }
    s << tx.vin;
    s << tx.vout;
    if (flags & 1) {
        for (size_t i = 0; i < tx.vin.size(); i++) {
            s << tx.vin[i].scriptWitness.stack;
        }
    }
    s << tx.nLockTime;
    if (TxHasExtraPayloadField(tx.nVersion, tx.nType)) {
        s << tx.vExtraPayload;
    }
}

/** The basic transaction that is broadcasted on the network and contained in
 * blocks.  A transaction can contain multiple inputs and outputs.
 */
class CTransaction
{
public:
    // Default transaction version.
    static const int32_t CURRENT_VERSION=2;
    // Special transaction version
    static const int32_t SPECIAL_VERSION = 3;

    // The local variables are made const to prevent unintended modification
    // without updating the cached hash value. However, CTransaction is not
    // actually immutable; deserialization and assignment are implemented,
    // and bypass the constness. This is safe, as they update the entire
    // structure, including the hash.
    const std::vector<CTxIn> vin;
    const std::vector<CTxOut> vout;
    const int16_t nVersion;
    const uint16_t nType;
    const uint32_t nLockTime;
    const std::vector<uint8_t> vExtraPayload; // only available for special transaction types

private:
    /** Memory only. */
    const bool m_has_witness;
    const Txid hash;

    Txid ComputeHash() const;

    bool ComputeHasWitness() const;

public:
    /** Convert a CMutableTransaction into a CTransaction. */
    explicit CTransaction(const CMutableTransaction& tx);
    explicit CTransaction(CMutableTransaction&& tx);

    template <typename Stream>
    inline void Serialize(Stream& s) const {
        SerializeTransaction(*this, s, GetTxSerParams(s));
    }

    /** This deserializing constructor is provided instead of an Unserialize method.
     *  Unserialize is not possible, since it would require overwriting const fields. */
    template <typename Stream>
    CTransaction(deserialize_type, Stream& s) : CTransaction(CMutableTransaction(deserialize, s)) {}
    template <typename Stream>
    CTransaction(deserialize_type, const TransactionSerParams& params, Stream& s) : CTransaction(CMutableTransaction(deserialize, params, s)) {}

    bool IsNull() const {
        return vin.empty() && vout.empty();
    }

    const Txid& GetHash() const LIFETIMEBOUND { return hash; }

    /** The full-serialization hash. For version 2+ asset unlocks GetHash() excludes the quorum
     *  signing info, so this hash distinguishes the re-signed instances of one withdrawal; it is
     *  used for their relay and for the coinbase asset unlock commitment. Computed on demand for
     *  those transactions and equal to GetHash() for all others, so it adds no per-transaction
     *  memory (which the mempool accounts for). */
    uint256 GetInstanceHash() const;

    // Return sum of txouts.
    CAmount GetValueOut() const;

    /**
     * Get the total transaction size in bytes, including witness data.
     * "Total Size" defined in BIP141 and BIP144.
     * @return Total transaction size in bytes
     */
    unsigned int GetTotalSize() const;

    /** The size of the transaction without its witnesses, which is what its hash covers. */
    unsigned int GetBaseSize() const;

    bool IsCoinBase() const
    {
        return (vin.size() == 1 && vin[0].prevout.IsNull());
    }

    friend bool operator==(const CTransaction& a, const CTransaction& b)
    {
        return a.hash == b.hash;
    }

    friend bool operator!=(const CTransaction& a, const CTransaction& b)
    {
        return a.hash != b.hash;
    }

    std::string ToString() const;

    bool IsSpecialTxVersion() const noexcept
    {
        return nVersion >= SPECIAL_VERSION;
    }

    bool IsPlatformTransfer() const noexcept
    {
        return IsSpecialTxVersion() && nType == TRANSACTION_ASSET_UNLOCK;
    }

    bool HasExtraPayloadField() const noexcept
    {
        return IsSpecialTxVersion() && nType != TRANSACTION_NORMAL;
    }

    bool HasWitness() const { return m_has_witness; }
};

/** A mutable version of CTransaction. */
struct CMutableTransaction
{
    std::vector<CTxIn> vin;
    std::vector<CTxOut> vout;
    int16_t nVersion;
    uint16_t nType;
    uint32_t nLockTime;
    std::vector<uint8_t> vExtraPayload; // only available for special transaction types

    explicit CMutableTransaction();
    explicit CMutableTransaction(const CTransaction& tx);

    template <typename Stream>
    inline void Serialize(Stream& s) const {
        SerializeTransaction(*this, s, GetTxSerParams(s));
    }

    template <typename Stream>
    inline void Unserialize(Stream& s) {
        UnserializeTransaction(*this, s, GetTxSerParams(s));
    }

    template <typename Stream>
    CMutableTransaction(deserialize_type, Stream& s) {
        Unserialize(s);
    }

    template <typename Stream>
    CMutableTransaction(deserialize_type, const TransactionSerParams& params, Stream& s) {
        UnserializeTransaction(*this, s, params);
    }

    /** Compute the hash of this CMutableTransaction. This is computed on the
     * fly, as opposed to GetHash() in CTransaction, which uses a cached result.
     */
    Txid GetHash() const;

    bool HasWitness() const
    {
        for (size_t i = 0; i < vin.size(); i++) {
            if (!vin[i].scriptWitness.IsNull()) {
                return true;
            }
        }
        return false;
    }

    std::string ToString() const;
};

/** Whether this (mutable or immutable) transaction is an asset unlock carrying a well-formed
 *  payload. Judged from the raw payload bytes because hashing happens before payload validation. */
template <typename TxType>
inline bool IsAssetUnlockPayload(const TxType& tx)
{
    if (tx.nVersion < CTransaction::SPECIAL_VERSION || tx.nType != TRANSACTION_ASSET_UNLOCK) return false;
    const size_t size{tx.vExtraPayload.size()};
    // The payload of the version that names a scheme, on a network that has BLS24-509. On one
    // that has not there is one size of payload, as there always was.
    if (bls24::Enabled() && size >= ASSET_UNLOCK_SCHEME_PAYLOAD_MIN_SIZE &&
        tx.vExtraPayload[0] == ASSET_UNLOCK_SCHEME_VERSION) {
        return size <= ASSET_UNLOCK_SCHEME_PAYLOAD_MAX_SIZE;
    }
    return size == ASSET_UNLOCK_PAYLOAD_SIZE;
}

/** Whether this asset unlock's hash is computed with the quorum signing info zeroed (payload
 *  version 2 or higher). */
template <typename TxType>
inline bool IsAssetUnlockWithStableTxid(const TxType& tx)
{
    return IsAssetUnlockPayload(tx) && tx.vExtraPayload[0] >= ASSET_UNLOCK_STABLE_TXID_VERSION;
}

/** The withdrawal index of an asset unlock for which IsAssetUnlockPayload() holds; the payload
 *  layout is version (1) | index (8) | ... */
template <typename TxType>
inline uint64_t GetAssetUnlockIndex(const TxType& tx)
{
    return ReadLE64(tx.vExtraPayload.data() + 1);
}

typedef std::shared_ptr<const CTransaction> CTransactionRef;
template <typename Tx> static inline CTransactionRef MakeTransactionRef(Tx&& txIn) { return std::make_shared<const CTransaction>(std::forward<Tx>(txIn)); }

/** Implementation of BIP69
 * https://github.com/bitcoin/bips/blob/master/bip-0069.mediawiki
 */
struct CompareInputBIP69
{
    inline bool operator()(const CTxIn& a, const CTxIn& b) const
    {
        if (a.prevout.hash == b.prevout.hash) return a.prevout.n < b.prevout.n;

        uint256 hasha = a.prevout.hash;
        uint256 hashb = b.prevout.hash;

        typedef std::reverse_iterator<const unsigned char*> rev_it;
        rev_it rita = rev_it(hasha.end());
        rev_it ritb = rev_it(hashb.end());

        return std::lexicographical_compare(rita, rita + hasha.size(), ritb, ritb + hashb.size());
    }
};

struct CompareOutputBIP69
{
    inline bool operator()(const CTxOut& a, const CTxOut& b) const
    {
        return a.nValue < b.nValue || (a.nValue == b.nValue && a.scriptPubKey < b.scriptPubKey);
    }
};

#endif // BITCOIN_PRIMITIVES_TRANSACTION_H
