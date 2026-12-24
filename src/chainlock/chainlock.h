// Copyright (c) 2019-2026 The Dash Core developers
// Distributed under the MIT/X11 software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_CHAINLOCK_CHAINLOCK_H
#define BITCOIN_CHAINLOCK_CHAINLOCK_H

#include <bls/bls.h>
#include <kernel/cs_main.h>
#include <serialize.h>
#include <sync.h>
#include <uint256.h>

#include <stdint.h>
#include <string>
#include <utility>

namespace gsl {
template <class T>
class not_null;
} // namespace gsl

class CBlockIndex;
class CChain;
class SporkReader;

namespace chainlock {

//! Depth of block including transactions before it's considered safe
static constexpr int32_t TX_CONFIRM_THRESHOLD{5};

struct ChainLockSig {
private:
    int32_t nHeight{-1};
    uint256 blockHash;
    CBLSSignature sig;

public:
    ChainLockSig();
    ~ChainLockSig();

    ChainLockSig(int32_t nHeight, const uint256& blockHash, const CBLSSignature& sig);

    [[nodiscard]] int32_t getHeight() const { return nHeight; }
    [[nodiscard]] const uint256& getBlockHash() const { return blockHash; }
    [[nodiscard]] const CBLSSignature& getSig() const { return sig; }
    [[nodiscard]] bool IsNull() const { return nHeight == -1 && blockHash == uint256(); }
    [[nodiscard]] std::string ToString() const;

    SERIALIZE_METHODS(ChainLockSig, obj)
    {
        READWRITE(obj.nHeight, obj.blockHash, obj.sig);
    }
};

class Chainlocks
{
private:
    const SporkReader& m_sporks;

    mutable Mutex cs;
    const CBlockIndex* bestChainLockBlockIndex GUARDED_BY(cs){nullptr};

    uint256 bestChainLockHash GUARDED_BY(cs);
    chainlock::ChainLockSig bestChainLock GUARDED_BY(cs);

    chainlock::ChainLockSig bestChainLockWithKnownBlock GUARDED_BY(cs);

public:
    explicit Chainlocks(const SporkReader& sporkman);

    [[nodiscard]] bool IsEnabled() const;
    [[nodiscard]] bool IsSigningEnabled() const;

    [[nodiscard]] chainlock::ChainLockSig GetBestChainLock() const EXCLUSIVE_LOCKS_REQUIRED(!cs);

    [[nodiscard]] int32_t GetBestChainLockHeight() const EXCLUSIVE_LOCKS_REQUIRED(!cs);

    [[nodiscard]] bool HasChainLock(int nHeight, const uint256& blockHash) const EXCLUSIVE_LOCKS_REQUIRED(!cs);

    [[nodiscard]] bool HasConflictingChainLock(int nHeight, const uint256& blockHash) const EXCLUSIVE_LOCKS_REQUIRED(!cs);

    //! Whether `index` is on another branch than the best ChainLock whose block is known. Unlike
    //! HasConflictingChainLock(), this also covers blocks above the locked height.
    [[nodiscard]] bool ConflictsWithBestChainLock(const CBlockIndex& index) const EXCLUSIVE_LOCKS_REQUIRED(!cs);

    //! Whether a new block on top of `tip` would be consistent with the best ChainLock.
    [[nodiscard]] bool CanBuildOn(const CBlockIndex& tip) const EXCLUSIVE_LOCKS_REQUIRED(!cs);

    //! The highest block of `chain` known to be final: the last one it shares with the best ChainLock whose block is
    //! known, or with `coinbase_locked`, the block that the ChainLock in the coinbase of its tip locks (null if none).
    //! The coinbase is what a node has at start-up and while it catches up, before any ChainLock message arrives.
    [[nodiscard]] const CBlockIndex* FindLockedBlock(const CChain& chain, const CBlockIndex* coinbase_locked) const
        EXCLUSIVE_LOCKS_REQUIRED(::cs_main, !cs);

    bool UpdateBestChainlock(const uint256& hash, const chainlock::ChainLockSig& clsig, const CBlockIndex* pindex)
        EXCLUSIVE_LOCKS_REQUIRED(!cs);

    std::pair<chainlock::ChainLockSig, const CBlockIndex*> GetBestChainlockWithPindex() const
        EXCLUSIVE_LOCKS_REQUIRED(!cs);

    bool GetChainLockByHash(const uint256& hash, chainlock::ChainLockSig& ret) const EXCLUSIVE_LOCKS_REQUIRED(!cs);

    void AcceptedBlockHeader(gsl::not_null<const CBlockIndex*> pindexNew) EXCLUSIVE_LOCKS_REQUIRED(!cs);

    void ResetChainlock() EXCLUSIVE_LOCKS_REQUIRED(!cs);
};

} // namespace chainlock

#endif // BITCOIN_CHAINLOCK_CHAINLOCK_H
