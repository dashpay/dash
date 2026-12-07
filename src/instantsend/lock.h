// Copyright (c) 2019-2025 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_INSTANTSEND_LOCK_H
#define BITCOIN_INSTANTSEND_LOCK_H

#include <bls/bls.h>
#include <consensus/consensus.h>
#include <llmq/params.h>
#include <serialize.h>
#include <uint256.h>
#include <util/check.h>

#include <cstdint>
#include <memory>
#include <type_traits>
#include <vector>

class CBlockIndex;
class COutPoint;
class DataStream;
class CTransaction;

namespace instantsend {
/**
 * Lock epochs. A lock of epoch 0 is develop's (ISDLOCK version 1). A lock of any other epoch is
 * version 2 and carries its epoch; a lock signed by a quorum on BLS24-509 is version 3 and carries
 * its epoch, whichever it is. Every request id of a lock (its inputs' and its own) includes the
 * epoch: votes, recovered signatures, signing sessions and the lock indexes of one epoch never
 * meet those of another. The numbers are consensus-visible and partitioned:
 *  - 0: develop's locks;
 *  - 1 to 0x7fffffff: fixed epochs, each owned by one rule (EPOCH_ECDSA_RETIREMENT);
 *  - bit 31 set: per-event epochs (EventEpoch). Bits 30-29 name the rule that owns the epoch (0 is
 *    reserved), bit 28 is the era the lock was signed in (LockRules::Era), and bits 27-0 are the
 *    rule's own.
 * Whether a lock of an epoch other than 0 is accepted, and whether it binds a block, is decided
 * by the rules registered with the InstantSend manager (instantsend/epochs.h).
 */
constexpr uint32_t EPOCH_DEVELOP{0};
constexpr uint32_t EPOCH_ECDSA_RETIREMENT{1};
constexpr uint32_t EPOCH_EVENT_FLAG{uint32_t{1} << 31};
constexpr uint32_t EPOCH_ERA_FLAG{uint32_t{1} << 28};
constexpr uint32_t EPOCH_EVENT_VALUE_MASK{EPOCH_ERA_FLAG - 1};
constexpr int EPOCH_EVENT_RULE_SHIFT{29};
//! The rule ids of per-event epochs (bits 30-29)
constexpr uint8_t EVENT_RULE_COLLATERAL{1};
//! (a rule id outside 1-3, or a value wider than 28 bits, is a bug of the rule: it would name another rule's epoch)
constexpr uint32_t EventEpoch(uint8_t rule_id, bool era, uint32_t value)
{
    if (!std::is_constant_evaluated()) Assume(rule_id >= 1 && rule_id <= 3 && value <= EPOCH_EVENT_VALUE_MASK);
    return EPOCH_EVENT_FLAG | (uint32_t{rule_id & 3U} << EPOCH_EVENT_RULE_SHIFT) | (era ? EPOCH_ERA_FLAG : 0) |
           (value & EPOCH_EVENT_VALUE_MASK);
}
constexpr bool IsEventEpoch(uint32_t epoch) { return (epoch & EPOCH_EVENT_FLAG) != 0; }
constexpr uint8_t EventEpochRule(uint32_t epoch) { return (epoch >> EPOCH_EVENT_RULE_SHIFT) & 3; }
constexpr bool EventEpochEra(uint32_t epoch) { return (epoch & EPOCH_ERA_FLAG) != 0; }

struct InstantSendLock {
    static constexpr uint8_t CURRENT_VERSION{1};
    //! The version of a lock of an epoch other than 0
    static constexpr uint8_t EPOCH_VERSION{2};
    //! A lock signed by a quorum on BLS24-509: its epoch, whichever it is (0 included), then a signature of 64 bytes.
    //! Known only on a network with the curve; the version of every lock once the quorums on that curve sign.
    static constexpr uint8_t BLS24_VERSION{3};
    // An islock pins the same outpoints as the locked transaction's inputs, so it can
    // never carry more inputs than a consensus-valid transaction. Such a transaction must
    // fit in a block (MaxBlockSize()) and each transaction input (CTxIn) serializes to at
    // least 41 bytes (COutPoint 36 + scriptSig length 1 + nSequence 4), bounding it at
    // MaxBlockSize() / 41 inputs; the islock stores those inputs as 36-byte COutPoints.
    // Deriving from MaxBlockSize() keeps this cap in lockstep with any future block-size
    // change. The ceiling can never reject a valid islock, but it lets us drop oversized
    // locks before the O(n) hashing/dedup work and bounds each retained pending entry.
    static constexpr size_t MAX_INPUTS{MaxBlockSize() / 41};

    uint8_t nVersion{CURRENT_VERSION};
    std::vector<COutPoint> inputs;
    uint256 txid;
    uint256 cycleHash;
    CBLSLazySignature sig;
    //! Serialized in versions 2 and 3 (after the cycleHash); 0 in any other
    uint32_t epoch{EPOCH_DEVELOP};

    InstantSendLock() = default;

    SERIALIZE_METHODS(InstantSendLock, obj)
    {
        READWRITE(obj.nVersion);
        READWRITE(obj.inputs);
        READWRITE(obj.txid);
        READWRITE(obj.cycleHash);
        if (obj.nVersion == EPOCH_VERSION || obj.GetBLSScheme() == BLSScheme::Bls24) {
            READWRITE(obj.epoch);
        } else {
            SER_READ(obj, obj.epoch = EPOCH_DEVELOP);
        }
        READWRITE(BLSEncoded(const_cast<CBLSLazySignature&>(obj.sig), obj.GetBLSScheme()));
    }

    [[nodiscard]] BLSScheme GetBLSScheme() const
    {
        // On a network without BLS24-509 version 3 is read as an unknown version always was
        return bls24::Enabled() && nVersion == BLS24_VERSION ? BLSScheme::Bls24 : BLSScheme::Basic;
    }
    //! The version of a lock of this epoch signed by a quorum of this type
    [[nodiscard]] static uint8_t VersionFor(Consensus::LLMQType type, uint32_t epoch)
    {
        if (Consensus::IsBls24LLMQ(type)) return BLS24_VERSION;
        return epoch == EPOCH_DEVELOP ? CURRENT_VERSION : EPOCH_VERSION;
    }

    //! Version 1 with epoch 0, version 2 with another epoch, or version 3 with any on a network with BLS24-509
    bool HasKnownVersion() const
    {
        return (nVersion == CURRENT_VERSION && epoch == EPOCH_DEVELOP) || (nVersion == EPOCH_VERSION && epoch != EPOCH_DEVELOP) ||
               GetBLSScheme() == BLSScheme::Bls24;
    }

    uint256 GetRequestId() const;
    bool TriviallyValid() const;
};

/**
 * Reads a lock that a peer sent. Where no rule can give locks epochs (`epochs` false) every
 * version is read as develop reads it, with version 1's layout, and one other than 1 is then
 * dropped as an unknown version. Where one can, a version 2 lock carries its epoch, and one too
 * short or otherwise unreadable is no lock (false) rather than a parse error; a version 1 lock
 * that cannot be read fails as on develop.
 */
bool UnserializeNetworkLock(DataStream& s, InstantSendLock& lock, bool epochs);

/** The request id of an input in a lock of this epoch */
uint256 GenInputLockRequestId(const COutPoint& outpoint, uint32_t epoch = EPOCH_DEVELOP);

/** The cycleHash of a lock signed by the quorum with this base block: the hash of the first block of its DKG cycle. */
uint256 GetCycleHash(const CBlockIndex& quorum_base, int dkg_interval);

/** The outpoints an InstantSend lock on this transaction pins. These are the transaction's
 *  prevouts, except for asset unlock transactions, which have no inputs: an unlock's lock pins
 *  the synthetic outpoint {DIP-27 signing request id of its withdrawal index, 0}. Every
 *  instance of one withdrawal, whatever its version or txid, maps to that same outpoint, so a
 *  lock binds the withdrawal index to one txid and any other transaction claiming the index
 *  conflicts with it through the ordinary outpoint conflict handling. */
std::vector<COutPoint> GetLockInputs(const CTransaction& tx);

/** Whether GetLockInputs() is non-empty: the transaction spends outputs or is an asset unlock.
 *  Coinbase, quorum commitment and other input-less special transactions cannot be locked or
 *  conflict with a lock. */
bool HasLockInputs(const CTransaction& tx);

using InstantSendLockPtr = std::shared_ptr<InstantSendLock>;
} // namespace instantsend

#endif // BITCOIN_INSTANTSEND_LOCK_H
