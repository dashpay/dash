// Copyright (c) 2019-2026 The Dash Core developers
// Distributed under the MIT/X11 software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_CHAINLOCK_CHAINLOCK_H
#define BITCOIN_CHAINLOCK_CHAINLOCK_H

#include <bls/bls.h>
#include <gsl/pointers.h>
#include <serialize.h>
#include <streams.h>
#include <sync.h>
#include <uint256.h>

class CBlockIndex;
class CSporkManager;
class uint256;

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

    //! What signed a ChainLock, as named on the wire and in RPC next to the proof
    static constexpr uint8_t SCHEME_BLS12_381{0};
    static constexpr uint8_t SCHEME_BLS24_509{1};
    [[nodiscard]] uint8_t GetScheme() const { return sig.IsBls24() ? SCHEME_BLS24_509 : SCHEME_BLS12_381; }

    //! Whether a node of a network with quorums on BLS24-509 leaves this ChainLock aside: one of BLS12-381 for a
    //! height at or below the last checkpoint of the release. There the chain is given by the release, and such a
    //! ChainLock is one that a forger of that curve can make for a block of another chain.
    [[nodiscard]] bool IsSupersededByCheckpoint(int checkpoint_height) const
    {
        return !sig.IsBls24() && nHeight <= checkpoint_height;
    }

    /**
     * A ChainLock of BLS12-381 is written as it always was: height, block hash and the 96 bytes of
     * the signature, which is what the "clsig" message carries. One of another scheme is written
     * with the scheme named: height, block hash, a scheme id and the proof as a byte string, which
     * is what the "clsigbls24" message carries. The hash of a ChainLock is over what is written.
     */
    template <typename Stream>
    void Serialize(Stream& s) const
    {
        s << nHeight << blockHash;
        if (sig.IsBls24()) {
            s << SCHEME_BLS24_509 << sig.ToByteVector();
        } else {
            s << sig;
        }
    }
    //! Reads the form of BLS12-381
    template <typename Stream>
    void Unserialize(Stream& s)
    {
        s >> nHeight >> blockHash >> sig;
    }
    //! Reads the form that names its scheme. Fails on a scheme or a proof that is not known here.
    template <typename Stream>
    void UnserializeWithScheme(Stream& s)
    {
        uint8_t scheme;
        std::vector<uint8_t> proof;
        s >> nHeight >> blockHash >> scheme >> LIMITED_VECTOR(proof, MAX_PROOF_SIZE);
        if (scheme != SCHEME_BLS24_509 || proof.size() != CBLSSignature::SizeFor(BLSScheme::Bls24)) {
            throw std::ios_base::failure("unknown ChainLock scheme or proof size");
        }
        SpanReader reader{proof};
        sig.Unserialize(reader, BLSScheme::Bls24);
        if (!sig.IsValid()) throw std::ios_base::failure("invalid ChainLock proof");
    }
    //! No scheme known here has a proof longer than a signature of BLS12-381
    static constexpr size_t MAX_PROOF_SIZE{96};
};

class Chainlocks
{
private:
    const CSporkManager& m_sporks;

    mutable Mutex cs;
    const CBlockIndex* bestChainLockBlockIndex GUARDED_BY(cs){nullptr};

    uint256 bestChainLockHash GUARDED_BY(cs);
    chainlock::ChainLockSig bestChainLock GUARDED_BY(cs);

    chainlock::ChainLockSig bestChainLockWithKnownBlock GUARDED_BY(cs);

public:
    explicit Chainlocks(const CSporkManager& sporkman);

    [[nodiscard]] bool IsEnabled() const;
    [[nodiscard]] bool IsSigningEnabled() const;

    [[nodiscard]] chainlock::ChainLockSig GetBestChainLock() const EXCLUSIVE_LOCKS_REQUIRED(!cs);

    [[nodiscard]] int32_t GetBestChainLockHeight() const EXCLUSIVE_LOCKS_REQUIRED(!cs);

    [[nodiscard]] bool HasChainLock(int nHeight, const uint256& blockHash) const EXCLUSIVE_LOCKS_REQUIRED(!cs);

    [[nodiscard]] bool HasConflictingChainLock(int nHeight, const uint256& blockHash) const EXCLUSIVE_LOCKS_REQUIRED(!cs);

    //! Whether a new block on top of `tip` would be consistent with the best ChainLock.
    [[nodiscard]] bool CanBuildOn(const CBlockIndex& tip) const EXCLUSIVE_LOCKS_REQUIRED(!cs);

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
