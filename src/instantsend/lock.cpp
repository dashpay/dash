// Copyright (c) 2019-2025 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <instantsend/lock.h>

#include <chain.h>
#include <hash.h>
#include <primitives/transaction.h>
#include <streams.h>
#include <util/hasher.h>

#include <ios>
#include <string_view>
#include <unordered_set>

static constexpr std::string_view INPUTLOCK_REQUESTID_PREFIX{"inlock"};
static constexpr std::string_view ISLOCK_REQUESTID_PREFIX{"islock"};

namespace instantsend {
uint256 InstantSendLock::GetRequestId() const
{
    HashWriter hw{};
    hw << ISLOCK_REQUESTID_PREFIX;
    hw << inputs;
    if (epoch != EPOCH_DEVELOP) hw << epoch;
    return hw.GetHash();
}

/**
 * Handles trivial ISLock verification
 * @return returns false if verification failed, otherwise true
 */
bool InstantSendLock::TriviallyValid() const
{
    if (txid.IsNull() || inputs.empty() || inputs.size() > MAX_INPUTS) {
        return false;
    }

    // Check that each input is unique
    const std::unordered_set<COutPoint, SaltedOutpointHasher> inputs_set{inputs.begin(), inputs.end()};
    return inputs_set.size() == inputs.size();
}

bool UnserializeNetworkLock(DataStream& s, InstantSendLock& lock, bool epochs)
{
    if (!epochs) {
        s >> lock.nVersion >> lock.inputs >> lock.txid >> lock.cycleHash >> lock.sig;
        lock.epoch = EPOCH_DEVELOP;
        return true;
    }
    try {
        s >> lock;
    } catch (const std::ios_base::failure&) {
        if (lock.nVersion != InstantSendLock::EPOCH_VERSION) throw;
        return false;
    }
    return true;
}

uint256 GenInputLockRequestId(const COutPoint& outpoint, uint32_t epoch)
{
    if (epoch == EPOCH_DEVELOP) return ::SerializeHash(std::make_pair(INPUTLOCK_REQUESTID_PREFIX, outpoint));
    return ::SerializeHash(std::make_tuple(INPUTLOCK_REQUESTID_PREFIX, outpoint, epoch));
}

uint256 GetCycleHash(const CBlockIndex& quorum_base, int dkg_interval)
{
    return quorum_base.GetAncestor(quorum_base.nHeight - quorum_base.nHeight % dkg_interval)->GetBlockHash();
}

std::vector<COutPoint> GetLockInputs(const CTransaction& tx)
{
    if (IsAssetUnlockPayload(tx)) {
        return {COutPoint{::SerializeHash(std::make_pair(ASSET_UNLOCK_REQUESTID_PREFIX, GetAssetUnlockIndex(tx))), 0}};
    }
    std::vector<COutPoint> inputs;
    inputs.reserve(tx.vin.size());
    for (const auto& in : tx.vin) {
        inputs.push_back(in.prevout);
    }
    return inputs;
}

bool HasLockInputs(const CTransaction& tx)
{
    return !tx.IsCoinBase() && (!tx.vin.empty() || IsAssetUnlockPayload(tx));
}
} // namespace instantsend
