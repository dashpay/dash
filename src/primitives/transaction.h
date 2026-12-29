// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-2022 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_PRIMITIVES_TRANSACTION_H
#define BITCOIN_PRIMITIVES_TRANSACTION_H

#include <attributes.h>
#include <consensus/amount.h>
#include <consensus/consensus.h>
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
/** DIP-27 signing request id prefix; the request id SHA256d(prefix ‖ index) identifies a
 *  withdrawal across every instance and version of its asset unlock transaction. */
static constexpr std::string_view ASSET_UNLOCK_REQUESTID_PREFIX{"plwdtx"};

/** An outpoint - a combination of a transaction hash and an index n into its vout */
class COutPoint
{
public:
    Txid hash;
    uint32_t n;

    static constexpr uint32_t NULL_INDEX = std::numeric_limits<uint32_t>::max();

    COutPoint(): n(NULL_INDEX) { }
    COutPoint(const Txid& hashIn, uint32_t nIn): hash(hashIn), n(nIn) { }

    SERIALIZE_METHODS(COutPoint, obj) { READWRITE(obj.hash, obj.n); }

    void SetNull() { hash.SetNull(); n = NULL_INDEX; }
    bool IsNull() const { return (hash.IsNull() && n == NULL_INDEX); }

    friend bool operator<(const COutPoint& a, const COutPoint& b)
    {
        return std::tie(a.hash, a.n) < std::tie(b.hash, b.n);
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
    CTxIn(Txid hashPrevTx, uint32_t nOut, CScript scriptSigIn=CScript(), uint32_t nSequenceIn=SEQUENCE_FINAL);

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
    //! The serialized bytes of witnesses a reader may still take, lowered as witnesses are read,
    //! also by a read that fails. A transaction whose witnesses need more does not decode. The
    //! marker and the flag of a transaction are not counted. Null where a reader sets no bound.
    uint64_t* const witness_budget{nullptr};
    SER_PARAMS_OPFUNC
};
static constexpr TransactionSerParams TX_WITH_WITNESS{.allow_witness = true};
static constexpr TransactionSerParams TX_NO_WITNESS{.allow_witness = false};

namespace tx_ser_detail {
template <typename Stream>
constexpr bool HAS_PARAMS{false};
template <typename SubStream, typename Params>
constexpr bool HAS_PARAMS<ParamsStream<SubStream, Params>>{
    std::is_convertible_v<Params, TransactionSerParams> || HAS_PARAMS<std::remove_cvref_t<SubStream>>};
} // namespace tx_ser_detail

/** The form a stream asks for. A stream that names none gets the form without witnesses. */
template <typename Stream>
TransactionSerParams GetTxSerParams(const Stream& s)
{
    if constexpr (tx_ser_detail::HAS_PARAMS<Stream>) {
        return s.template GetParams<TransactionSerParams>();
    } else {
        return TX_NO_WITNESS;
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

template <typename Stream, typename TxType>
void UnserializeTransaction(TxType& tx, Stream& s, const TransactionSerParams& params);
template <typename Stream, typename TxType>
void SerializeTransaction(const TxType& tx, Stream& s, const TransactionSerParams& params);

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
    const Txid hash;
    const Wtxid m_witness_hash;

    Txid ComputeHash() const;
    Wtxid ComputeWitnessHash() const;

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

    /** The wtxid: the hash of the transaction as serialized with its witnesses. It differs from
     *  GetHash() for a transaction that has a witness and for a version 2+ asset unlock, whose
     *  txid excludes the quorum signing info: there it distinguishes the re-signed instances of
     *  one withdrawal and is used for their relay and for the coinbase asset unlock commitment. */
    const Wtxid& GetWitnessHash() const LIFETIMEBOUND { return m_witness_hash; }

    // Return sum of txouts.
    CAmount GetValueOut() const;

    /**
     * Get the total transaction size in bytes, including witness data.
     * "Total Size" defined in BIP141 and BIP144.
     * @return Total transaction size in bytes
     */
    unsigned int GetTotalSize() const;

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

    bool HasWitness() const
    {
        return std::any_of(vin.begin(), vin.end(), [](const CTxIn& txin) { return !txin.scriptWitness.IsNull(); });
    }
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

    bool HasExtraPayloadField() const noexcept
    {
        return nVersion >= CTransaction::SPECIAL_VERSION && nType != TRANSACTION_NORMAL;
    }

    bool HasWitness() const
    {
        return std::any_of(vin.begin(), vin.end(), [](const CTxIn& txin) { return !txin.scriptWitness.IsNull(); });
    }

    std::string ToString() const;
};

/**
 * A coinbase, a quorum commitment, an EHF signal and an asset unlock are never in the extended
 * serialization: none has an input that spends an output, and an asset unlock with one output
 * begins, after its version and type, with the two bytes that mark the extended serialization.
 * By the type alone, as the rule that lets a transaction have no inputs goes by the type alone.
 */
constexpr bool TxMayHaveWitness(uint16_t nType)
{
    return nType != TRANSACTION_COINBASE && nType != TRANSACTION_QUORUM_COMMITMENT &&
           nType != TRANSACTION_MNHF_SIGNAL && nType != TRANSACTION_ASSET_UNLOCK;
}

/**
 * Reads the witness of one input. Where the reader bounds the witness bytes it takes, what the
 * witness serializes to comes off the bound before memory is taken for it: an item count with one
 * byte for each item before the items, and the declared length of an item before its bytes.
 */
template <typename Stream>
void UnserializeWitness(Stream& s, std::vector<std::vector<unsigned char>>& stack, uint64_t* budget)
{
    const auto take = [budget](uint64_t size) {
        if (budget == nullptr) return;
        if (size > *budget) throw std::ios_base::failure("Witness size limit exceeded");
        *budget -= size;
    };
    stack.clear();
    const auto count{static_cast<size_t>(ReadCompactSize(s))};
    if (count > MAX_WITNESS_ITEMS) throw std::ios_base::failure("Vector length limit exceeded");
    take(GetSizeOfCompactSize(count) + count);
    stack.resize(count);
    for (std::vector<unsigned char>& item : stack) {
        const auto size{static_cast<size_t>(ReadCompactSize(s))};
        take(GetSizeOfCompactSize(size) - 1 + size);
        for (size_t read{0}; read < size;) {
            const size_t chunk{std::min<size_t>(size - read, MAX_VECTOR_ALLOCATE)};
            item.resize(read + chunk);
            s.read(AsWritableBytes(Span{&item[read], chunk}));
            read += chunk;
        }
    }
}

/**
 * Basic transaction serialization format:
 * - int32_t nVersion | nType << 16
 * - std::vector<CTxIn> vin
 * - std::vector<CTxOut> vout
 * - uint32_t nLockTime
 * - if (nVersion >= 3 && nType != 0): std::vector<uint8_t> vExtraPayload
 *
 * Extended transaction serialization format (BIP 144, with the extra payload after the lock time):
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
template <typename Stream, typename TxType>
void UnserializeTransaction(TxType& tx, Stream& s, const TransactionSerParams& params)
{
    int32_t n32bitVersion;
    s >> n32bitVersion;
    tx.nVersion = static_cast<int16_t>(n32bitVersion & 0xffff);
    tx.nType = static_cast<uint16_t>((n32bitVersion >> 16) & 0xffff);
    const bool fAllowWitness = params.allow_witness && TxMayHaveWitness(tx.nType);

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
        for (CTxIn& txin : tx.vin) {
            UnserializeWitness(s, txin.scriptWitness.stack, params.witness_budget);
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
    if (tx.HasExtraPayloadField()) {
        s >> tx.vExtraPayload;
    }
}

template <typename Stream, typename TxType>
void SerializeTransaction(const TxType& tx, Stream& s, const TransactionSerParams& params)
{
    const bool fAllowWitness = params.allow_witness && TxMayHaveWitness(tx.nType);

    s << PackVersionAndType(tx.nVersion, tx.nType);
    unsigned char flags = 0;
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
        for (const CTxIn& txin : tx.vin) {
            s << txin.scriptWitness.stack;
        }
    }
    s << tx.nLockTime;
    if (tx.HasExtraPayloadField()) {
        s << tx.vExtraPayload;
    }
}

/**
 * The entry of one transaction in the witnesses of a block, which are sent and stored apart from
 * the block (dashpay/dips#203): no witness for a transaction that has none, otherwise one for each
 * input, in the order of the inputs, at least one of them with an item. It is serialized as a count
 * and that many witnesses, which are what the extended form of the transaction has between its
 * outputs and its lock time. A reader refuses a count of witnesses that are all empty, so that a
 * set has one encoding, and takes the witnesses off its bound on witness bytes.
 */
struct TxWitnessEntry {
    std::vector<CScriptWitness> witnesses;

    template <typename Stream>
    void Serialize(Stream& s) const
    {
        WriteCompactSize(s, witnesses.size());
        for (const CScriptWitness& witness : witnesses) {
            s << witness.stack;
        }
    }

    template <typename Stream>
    void Unserialize(Stream& s)
    {
        const uint64_t count{ReadCompactSize(s)};
        // The count is charged to the reader's bound, which each witness then takes at least a byte of
        if (uint64_t* const budget{GetTxSerParams(s).witness_budget}) {
            const uint64_t size{GetSizeOfCompactSize(count)};
            if (size > *budget || count > *budget - size) throw std::ios_base::failure("Witness size limit exceeded");
            *budget -= size;
        }
        witnesses.clear();
        for (uint64_t i{0}; i < count; ++i) {
            UnserializeWitness(s, witnesses.emplace_back().stack, GetTxSerParams(s).witness_budget);
        }
        if (count > 0 && std::all_of(witnesses.begin(), witnesses.end(), [](const CScriptWitness& w) { return w.IsNull(); })) {
            throw std::ios_base::failure("Superfluous witness record");
        }
    }
};

/** Whether this (mutable or immutable) transaction is an asset unlock carrying a well-formed
 *  payload. Judged from the raw payload bytes because hashing happens before payload validation. */
template <typename TxType>
inline bool IsAssetUnlockPayload(const TxType& tx)
{
    return tx.nVersion >= CTransaction::SPECIAL_VERSION && tx.nType == TRANSACTION_ASSET_UNLOCK &&
           tx.vExtraPayload.size() == ASSET_UNLOCK_PAYLOAD_SIZE;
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
