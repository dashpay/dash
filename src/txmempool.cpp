// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-2022 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <txmempool.h>

#include <chain.h>
#include <coins.h>
#include <common/system.h>
#include <consensus/consensus.h>
#include <consensus/params.h>
#include <consensus/tx_verify.h>
#include <consensus/validation.h>
#include <hash.h>
#include <index/addressindex_util.h>
#include <logging.h>
#include <policy/policy.h>
#include <policy/settings.h>
#include <random.h>
#include <util/check.h>
#include <util/moneystr.h>
#include <util/overflow.h>
#include <util/result.h>
#include <util/time.h>
#include <util/trace.h>
#include <util/translation.h>
#include <validationinterface.h>

#include <evo/specialtx.h>
#include <evo/assetlocktx.h>
#include <evo/providertx.h>
#include <evo/deterministicmns.h>
#include <instantsend/instantsend.h>

#include <cmath>
#include <memory>
#include <numeric>
#include <optional>
#include <ranges>
#include <string_view>
#include <utility>

bool TestLockPointValidity(CChain& active_chain, const LockPoints& lp)
{
    AssertLockHeld(cs_main);
    // If there are relative lock times then the maxInputBlock will be set
    // If there are no relative lock times, the LockPoints don't depend on the chain
    if (lp.maxInputBlock) {
        // Check whether active_chain is an extension of the block at which the LockPoints
        // calculation was valid.  If not LockPoints are no longer valid
        if (!active_chain.Contains(lp.maxInputBlock)) {
            return false;
        }
    }

    // LockPoints still valid
    return true;
}

void CTxMemPool::UpdateForDescendants(txiter updateIt, cacheMap& cachedDescendants,
                                      const std::set<uint256>& setExclude, std::set<uint256>& descendants_to_remove)
{
    CTxMemPoolEntry::Children stageEntries, descendants;
    stageEntries = updateIt->GetMemPoolChildrenConst();

    while (!stageEntries.empty()) {
        const CTxMemPoolEntry& descendant = *stageEntries.begin();
        descendants.insert(descendant);
        stageEntries.erase(descendant);
        const CTxMemPoolEntry::Children& children = descendant.GetMemPoolChildrenConst();
        for (const CTxMemPoolEntry& childEntry : children) {
            cacheMap::iterator cacheIt = cachedDescendants.find(mapTx.iterator_to(childEntry));
            if (cacheIt != cachedDescendants.end()) {
                // We've already calculated this one, just add the entries for this set
                // but don't traverse again.
                for (txiter cacheEntry : cacheIt->second) {
                    descendants.insert(*cacheEntry);
                }
            } else if (!descendants.count(childEntry)) {
                // Schedule for later processing
                stageEntries.insert(childEntry);
            }
        }
    }
    // descendants now contains all in-mempool descendants of updateIt.
    // Update and add to cached descendant map
    int32_t modifySize = 0;
    CAmount modifyFee = 0;
    int64_t modifyCount = 0;
    for (const CTxMemPoolEntry& descendant : descendants) {
        if (!setExclude.count(descendant.GetTx().GetHash())) {
            modifySize += descendant.GetTxSize();
            modifyFee += descendant.GetModifiedFee();
            modifyCount++;
            cachedDescendants[updateIt].insert(mapTx.iterator_to(descendant));
            // Update ancestor state for each descendant
            mapTx.modify(mapTx.iterator_to(descendant), [=](CTxMemPoolEntry& e) {
                e.UpdateAncestorState(updateIt->GetTxSize(), updateIt->GetModifiedFee(), 1, updateIt->GetSigOpCount());
            });
            // Don't directly remove the transaction here -- doing so would
            // invalidate iterators in cachedDescendants. Mark it for removal
            // by inserting into descendants_to_remove.
            if (descendant.GetCountWithAncestors() > uint64_t(m_limits.ancestor_count) || descendant.GetSizeWithAncestors() > m_limits.ancestor_size_vbytes) {
                descendants_to_remove.insert(descendant.GetTx().GetHash());
            }
        }
    }
    mapTx.modify(updateIt, [=](CTxMemPoolEntry& e) { e.UpdateDescendantState(modifySize, modifyFee, modifyCount); });
}

void CTxMemPool::UpdateTransactionsFromBlock(const std::vector<uint256>& vHashesToUpdate)
{
    AssertLockHeld(cs);
    // For each entry in vHashesToUpdate, store the set of in-mempool, but not
    // in-vHashesToUpdate transactions, so that we don't have to recalculate
    // descendants when we come across a previously seen entry.
    cacheMap mapMemPoolDescendantsToUpdate;

    // Use a set for lookups into vHashesToUpdate (these entries are already
    // accounted for in the state of their ancestors)
    std::set<uint256> setAlreadyIncluded(vHashesToUpdate.begin(), vHashesToUpdate.end());

    std::set<uint256> descendants_to_remove;

    // Iterate in reverse, so that whenever we are looking at a transaction
    // we are sure that all in-mempool descendants have already been processed.
    // This maximizes the benefit of the descendant cache and guarantees that
    // CTxMemPoolEntry::m_children will be updated, an assumption made in
    // UpdateForDescendants.
    for (const uint256& hash : vHashesToUpdate | std::views::reverse) {
        // calculate children from mapNextTx
        txiter it = mapTx.find(hash);
        if (it == mapTx.end()) {
            continue;
        }
        auto iter = mapNextTx.lower_bound(COutPoint(Txid::FromUint256(hash), 0));
        // First calculate the children, and update CTxMemPoolEntry::m_children to
        // include them, and update their CTxMemPoolEntry::m_parents to include this tx.
        // we cache the in-mempool children to avoid duplicate updates
        {
            WITH_FRESH_EPOCH(m_epoch);
            for (; iter != mapNextTx.end() && iter->first->hash == hash; ++iter) {
                const uint256 &childHash = iter->second->GetHash();
                txiter childIter = mapTx.find(childHash);
                assert(childIter != mapTx.end());
                // We can skip updating entries we've encountered before or that
                // are in the block (which are already accounted for).
                if (!visited(childIter) && !setAlreadyIncluded.count(childHash)) {
                    UpdateChild(it, childIter, true);
                    UpdateParent(childIter, it, true);
                }
            }
        } // release epoch guard for UpdateForDescendants
        UpdateForDescendants(it, mapMemPoolDescendantsToUpdate, setAlreadyIncluded, descendants_to_remove);
    }

    for (const auto& txid : descendants_to_remove) {
        // This txid may have been removed already in a prior call to removeRecursive.
        // Therefore we ensure it is not yet removed already.
        if (const std::optional<txiter> txiter = GetIter(txid)) {
            removeRecursive((*txiter)->GetTx(), MemPoolRemovalReason::SIZELIMIT);
        }
    }
}

util::Result<CTxMemPool::setEntries> CTxMemPool::CalculateAncestorsAndCheckLimits(
    int64_t entry_size,
    size_t entry_count,
    CTxMemPoolEntry::Parents& staged_ancestors,
    const Limits& limits) const
{
    int64_t totalSizeWithAncestors = entry_size;
    setEntries ancestors;

    while (!staged_ancestors.empty()) {
        const CTxMemPoolEntry& stage = staged_ancestors.begin()->get();
        txiter stageit = mapTx.iterator_to(stage);

        ancestors.insert(stageit);
        staged_ancestors.erase(stage);
        totalSizeWithAncestors += stageit->GetTxSize();

        if (static_cast<int64_t>(stageit->GetSizeWithDescendants()) + entry_size > limits.descendant_size_vbytes) {
            return util::Error{Untranslated(strprintf("exceeds descendant size limit for tx %s [limit: %u]", stageit->GetTx().GetHash().ToString(), limits.descendant_size_vbytes))};
        } else if (stageit->GetCountWithDescendants() + entry_count > static_cast<uint64_t>(limits.descendant_count)) {
            return util::Error{Untranslated(strprintf("too many descendants for tx %s [limit: %u]", stageit->GetTx().GetHash().ToString(), limits.descendant_count))};
        } else if (totalSizeWithAncestors > limits.ancestor_size_vbytes) {
            return util::Error{Untranslated(strprintf("exceeds ancestor size limit [limit: %u]", limits.ancestor_size_vbytes))};
        }

        const CTxMemPoolEntry::Parents& parents = stageit->GetMemPoolParentsConst();
        for (const CTxMemPoolEntry& parent : parents) {
            txiter parent_it = mapTx.iterator_to(parent);

            // If this is a new ancestor, add it.
            if (ancestors.count(parent_it) == 0) {
                staged_ancestors.insert(parent);
            }
            if (staged_ancestors.size() + ancestors.size() + entry_count > static_cast<uint64_t>(limits.ancestor_count)) {
                return util::Error{Untranslated(strprintf("too many unconfirmed ancestors [limit: %u]", limits.ancestor_count))};
            }
        }
    }

    return ancestors;
}

util::Result<void> CTxMemPool::CheckPackageLimits(const Package& package,
                                                  const int64_t total_vsize) const
{
    size_t pack_count = package.size();

    // Package itself is busting mempool limits; should be rejected even if no staged_ancestors exist
    if (pack_count > static_cast<uint64_t>(m_limits.ancestor_count)) {
        return util::Error{Untranslated(strprintf("package count %u exceeds ancestor count limit [limit: %u]", pack_count, m_limits.ancestor_count))};
    } else if (pack_count > static_cast<uint64_t>(m_limits.descendant_count)) {
        return util::Error{Untranslated(strprintf("package count %u exceeds descendant count limit [limit: %u]", pack_count, m_limits.descendant_count))};
    } else if (total_vsize > m_limits.ancestor_size_vbytes) {
        return util::Error{Untranslated(strprintf("package size %u exceeds ancestor size limit [limit: %u]", total_vsize, m_limits.ancestor_size_vbytes))};
    } else if (total_vsize > m_limits.descendant_size_vbytes) {
        return util::Error{Untranslated(strprintf("package size %u exceeds descendant size limit [limit: %u]", total_vsize, m_limits.descendant_size_vbytes))};
    }

    CTxMemPoolEntry::Parents staged_ancestors;
    for (const auto& tx : package) {
        for (const auto& input : tx->vin) {
            std::optional<txiter> piter = GetIter(input.prevout.hash);
            if (piter) {
                staged_ancestors.insert(**piter);
                if (staged_ancestors.size() + package.size() > static_cast<uint64_t>(m_limits.ancestor_count)) {
                    return util::Error{Untranslated(strprintf("too many unconfirmed parents [limit: %u]", m_limits.ancestor_count))};
                }
            }
        }
    }
    // When multiple transactions are passed in, the ancestors and descendants of all transactions
    // considered together must be within limits even if they are not interdependent. This may be
    // stricter than the limits for each individual transaction.
    const auto ancestors{CalculateAncestorsAndCheckLimits(total_vsize, package.size(),
                                                          staged_ancestors, m_limits)};
    // It's possible to overestimate the ancestor/descendant totals.
    if (!ancestors.has_value()) return util::Error{Untranslated("possibly " + util::ErrorString(ancestors).original)};
    return {};
}

util::Result<CTxMemPool::setEntries> CTxMemPool::CalculateMemPoolAncestors(
    const CTxMemPoolEntry &entry,
    const Limits& limits,
    bool fSearchForParents /* = true */) const
{
    CTxMemPoolEntry::Parents staged_ancestors;
    const CTransaction &tx = entry.GetTx();

    if (fSearchForParents) {
        // Get parents of this transaction that are in the mempool
        // GetMemPoolParents() is only valid for entries in the mempool, so we
        // iterate mapTx to find parents.
        for (unsigned int i = 0; i < tx.vin.size(); i++) {
            std::optional<txiter> piter = GetIter(tx.vin[i].prevout.hash);
            if (piter) {
                staged_ancestors.insert(**piter);
                if (staged_ancestors.size() + 1 > static_cast<uint64_t>(limits.ancestor_count)) {
                    return util::Error{Untranslated(strprintf("too many unconfirmed parents [limit: %u]", limits.ancestor_count))};
                }
            }
        }
    } else {
        // If we're not searching for parents, we require this to already be an
        // entry in the mempool and use the entry's cached parents.
        txiter it = mapTx.iterator_to(entry);
        staged_ancestors = it->GetMemPoolParentsConst();
    }

    return CalculateAncestorsAndCheckLimits(entry.GetTxSize(), /*entry_count=*/1, staged_ancestors,
                                            limits);
}

CTxMemPool::setEntries CTxMemPool::AssumeCalculateMemPoolAncestors(
    std::string_view calling_fn_name,
    const CTxMemPoolEntry &entry,
    const Limits& limits,
    bool fSearchForParents /* = true */) const
{
    auto result{CalculateMemPoolAncestors(entry, limits, fSearchForParents)};
    if (!Assume(result)) {
        LogPrintLevel(BCLog::MEMPOOL, BCLog::Level::Error, "%s: CalculateMemPoolAncestors failed unexpectedly, continuing with empty ancestor set (%s)\n",
                      calling_fn_name, util::ErrorString(result).original);
    }
    return std::move(result).value_or(CTxMemPool::setEntries{});
}

void CTxMemPool::UpdateAncestorsOf(bool add, txiter it, setEntries &setAncestors)
{
    const CTxMemPoolEntry::Parents& parents = it->GetMemPoolParentsConst();
    // add or remove this tx as a child of each parent
    for (const CTxMemPoolEntry& parent : parents) {
        UpdateChild(mapTx.iterator_to(parent), it, add);
    }
    const int32_t updateCount = (add ? 1 : -1);
    const int32_t updateSize{updateCount * it->GetTxSize()};
    const CAmount updateFee = updateCount * it->GetModifiedFee();
    for (txiter ancestorIt : setAncestors) {
        mapTx.modify(ancestorIt, [=](CTxMemPoolEntry& e) { e.UpdateDescendantState(updateSize, updateFee, updateCount); });
    }
}

void CTxMemPool::UpdateEntryForAncestors(txiter it, const setEntries &setAncestors)
{
    int64_t updateCount = setAncestors.size();
    int64_t updateSize = 0;
    CAmount updateFee = 0;
    int updateSigOps = 0;
    for (txiter ancestorIt : setAncestors) {
        updateSize += ancestorIt->GetTxSize();
        updateFee += ancestorIt->GetModifiedFee();
        updateSigOps += ancestorIt->GetSigOpCount();
    }
    mapTx.modify(it, [=](CTxMemPoolEntry& e){ e.UpdateAncestorState(updateSize, updateFee, updateCount, updateSigOps); });
}

void CTxMemPool::UpdateChildrenForRemoval(txiter it)
{
    const CTxMemPoolEntry::Children& children = it->GetMemPoolChildrenConst();
    for (const CTxMemPoolEntry& updateIt : children) {
        UpdateParent(mapTx.iterator_to(updateIt), it, false);
    }
}

void CTxMemPool::UpdateForRemoveFromMempool(const setEntries &entriesToRemove, bool updateDescendants)
{
    // For each entry, walk back all ancestors and decrement size associated with this
    // transaction
    if (updateDescendants) {
        // updateDescendants should be true whenever we're not recursively
        // removing a tx and all its descendants, eg when a transaction is
        // confirmed in a block.
        // Here we only update statistics and not data in CTxMemPool::Parents
        // and CTxMemPoolEntry::Children (which we need to preserve until we're
        // finished with all operations that need to traverse the mempool).
        for (txiter removeIt : entriesToRemove) {
            setEntries setDescendants;
            CalculateDescendants(removeIt, setDescendants);
            setDescendants.erase(removeIt); // don't update state for self
            int32_t modifySize = -removeIt->GetTxSize();
            CAmount modifyFee = -removeIt->GetModifiedFee();
            int modifySigOps = -removeIt->GetSigOpCount();
            for (txiter dit : setDescendants) {
                mapTx.modify(dit, [=](CTxMemPoolEntry& e){ e.UpdateAncestorState(modifySize, modifyFee, -1, modifySigOps); });
            }
        }
    }
    for (txiter removeIt : entriesToRemove) {
        const CTxMemPoolEntry &entry = *removeIt;
        // Since this is a tx that is already in the mempool, we can call CMPA
        // with fSearchForParents = false.  If the mempool is in a consistent
        // state, then using true or false should both be correct, though false
        // should be a bit faster.
        // However, if we happen to be in the middle of processing a reorg, then
        // the mempool can be in an inconsistent state.  In this case, the set
        // of ancestors reachable via GetMemPoolParents()/GetMemPoolChildren()
        // will be the same as the set of ancestors whose packages include this
        // transaction, because when we add a new transaction to the mempool in
        // addUnchecked(), we assume it has no children, and in the case of a
        // reorg where that assumption is false, the in-mempool children aren't
        // linked to the in-block tx's until UpdateTransactionsFromBlock() is
        // called.
        // So if we're being called during a reorg, ie before
        // UpdateTransactionsFromBlock() has been called, then
        // GetMemPoolParents()/GetMemPoolChildren() will differ from the set of
        // mempool parents we'd calculate by searching, and it's important that
        // we use the cached notion of ancestor transactions as the set of
        // things to update for removal.
        auto ancestors{AssumeCalculateMemPoolAncestors(__func__, entry, Limits::NoLimits(), /*fSearchForParents=*/false)};
        // Note that UpdateAncestorsOf severs the child links that point to
        // removeIt in the entries for the parents of removeIt.
        UpdateAncestorsOf(false, removeIt, ancestors);
    }
    // After updating all the ancestor sizes, we can now sever the link between each
    // transaction being removed and any mempool children (ie, update CTxMemPoolEntry::m_parents
    // for each direct child of a transaction being removed).
    for (txiter removeIt : entriesToRemove) {
        UpdateChildrenForRemoval(removeIt);
    }
}

void CTxMemPoolEntry::UpdateDescendantState(int32_t modifySize, CAmount modifyFee, int64_t modifyCount)
{
    nSizeWithDescendants += modifySize;
    assert(nSizeWithDescendants > 0);
    nModFeesWithDescendants = SaturatingAdd(nModFeesWithDescendants, modifyFee);
    m_count_with_descendants += modifyCount;
    assert(m_count_with_descendants > 0);
}

void CTxMemPoolEntry::UpdateAncestorState(int32_t modifySize, CAmount modifyFee, int64_t modifyCount, int64_t modifySigOps)
{
    nSizeWithAncestors += modifySize;
    assert(nSizeWithAncestors > 0);
    nModFeesWithAncestors = SaturatingAdd(nModFeesWithAncestors, modifyFee);
    m_count_with_ancestors += modifyCount;
    assert(m_count_with_ancestors > 0);
    nSigOpCountWithAncestors += modifySigOps;
    assert(int(nSigOpCountWithAncestors) >= 0);
}

CTxMemPool::CTxMemPool(const Options& opts)
    : m_check_ratio{opts.check_ratio},
      m_dmnman{opts.dmnman},
      m_isman{*Assert(opts.isman)},
      m_max_size_bytes{opts.max_size_bytes},
      m_lock_fee_start_bytes{opts.lock_fee_start_bytes},
      m_lock_fee_step_bytes{opts.lock_fee_step_bytes},
      m_expiry{opts.expiry},
      m_incremental_relay_feerate{opts.incremental_relay_feerate},
      m_min_relay_feerate{opts.min_relay_feerate},
      m_signalled_min_relay_feerate{opts.signalled_min_relay_feerate},
      m_coin_age_relay_feerate{opts.coin_age_relay_feerate},
      m_dust_relay_feerate{opts.dust_relay_feerate},
      m_permit_bare_multisig{opts.permit_bare_multisig},
      m_max_datacarrier_bytes{opts.max_datacarrier_bytes},
      m_require_standard{opts.require_standard},
      m_address_index_enabled{opts.address_index_enabled},
      m_spent_index_enabled{opts.spent_index_enabled},
      m_limits{opts.limits},
      m_signals{opts.signals}
{
}

bool CTxMemPool::isSpent(const COutPoint& outpoint) const
{
    LOCK(cs);
    return mapNextTx.count(outpoint);
}

unsigned int CTxMemPool::GetTransactionsUpdated() const
{
    return nTransactionsUpdated;
}

void CTxMemPool::AddTransactionsUpdated(unsigned int n)
{
    nTransactionsUpdated += n;
}

void CTxMemPool::addUnchecked(const CTxMemPoolEntry &entry, setEntries &setAncestors)
{
    // Add to memory pool without checking anything.
    // Used by AcceptToMemoryPool(), which DOES do
    // all the appropriate checks.
    indexed_transaction_set::iterator newit = mapTx.emplace(CTxMemPoolEntry::ExplicitCopy, entry).first;

    // Update transaction for any feeDelta created by PrioritiseTransaction
    CAmount delta{0};
    ApplyDelta(entry.GetTx().GetHash(), delta);
    // The following call to UpdateModifiedFee assumes no previous fee modifications
    Assume(entry.GetFee() == entry.GetModifiedFee());
    if (delta) {
        mapTx.modify(newit, [&delta](CTxMemPoolEntry& e) { e.UpdateModifiedFee(delta); });
    }
    if (const uint256& hash{entry.GetTx().GetHash()}; m_isman.IsLocked(hash) || m_isman.IsWaitingForTx(hash)) {
        Pin(newit);
    }

    // Update cachedInnerUsage to include contained transaction's usage.
    // (When we update the entry for in-mempool parents, memory usage will be
    // further updated.)
    cachedInnerUsage += entry.DynamicMemoryUsage();

    const CTransaction& tx = newit->GetTx();
    std::set<uint256> setParentTransactions;
    for (unsigned int i = 0; i < tx.vin.size(); i++) {
        mapNextTx.insert(std::make_pair(&tx.vin[i].prevout, &tx));
        setParentTransactions.insert(tx.vin[i].prevout.hash);
    }
    // Don't bother worrying about child transactions of this one.
    // Normal case of a new transaction arriving is that there can't be any
    // children, because such children would be orphans.
    // An exception to that is if a transaction enters that used to be in a block.
    // In that case, our disconnect block logic will call UpdateTransactionsFromBlock
    // to clean up the mess we're leaving here.

    // Update ancestors with information about this tx
    for (const auto& pit : GetIterSet(setParentTransactions)) {
            UpdateParent(newit, pit, true);
    }
    UpdateAncestorsOf(true, newit, setAncestors);
    UpdateEntryForAncestors(newit, setAncestors);

    nTransactionsUpdated++;
    totalTxSize += entry.GetTxSize();
    m_total_fee += entry.GetFee();

    txns_randomized.emplace_back(entry.GetTx().GetWitnessHash(), newit);
    newit->idx_randomized = txns_randomized.size() - 1;

    // Invalid ProTxes should never get this far because transactions should be
    // fully checked by AcceptToMemoryPool() at this point, so we just assume that
    // everything is fine here.
    addUncheckedProTx(newit, tx);

    TRACE3(mempool, added,
        entry.GetTx().GetHash().data(),
        entry.GetTxSize(),
        entry.GetFee()
    );
}

void CTxMemPool::addAddressIndex(const CTxMemPoolEntry& entry, const CCoinsViewCache& view)
{
    if (!m_address_index_enabled) return;

    LOCK(cs);
    const CTransaction& tx = entry.GetTx();
    std::vector<CMempoolAddressDeltaKey> inserted;

    uint256 txhash = tx.GetHash();
    for (unsigned int j = 0; j < tx.vin.size(); j++) {
        const CTxIn input = tx.vin[j];
        const Coin& coin = view.AccessCoin(input.prevout);
        const CTxOut &prevout = coin.out;

        AddressType address_type{AddressType::UNKNOWN};
        uint160 address_bytes;

        if (!AddressBytesFromScript(prevout.scriptPubKey, address_type, address_bytes)) {
            continue;
        }

        CMempoolAddressDeltaKey key(address_type, address_bytes, txhash, j, /* tx_spent */ true);
        CMempoolAddressDelta delta(entry.GetTime(), prevout.nValue * -1, input.prevout.hash, input.prevout.n);
        mapAddress.insert(std::make_pair(key, delta));
        inserted.push_back(key);
    }

    for (unsigned int k = 0; k < tx.vout.size(); k++) {
        const CTxOut &out = tx.vout[k];

        AddressType address_type{AddressType::UNKNOWN};
        uint160 address_bytes;

        if (!AddressBytesFromScript(out.scriptPubKey, address_type, address_bytes)) {
            continue;
        }

        CMempoolAddressDeltaKey key(address_type, address_bytes, txhash, k, /* tx_spent */ false);
        mapAddress.insert(std::make_pair(key, CMempoolAddressDelta(entry.GetTime(), out.nValue)));
        inserted.push_back(key);
    }

    mapAddressInserted.insert(std::make_pair(txhash, inserted));
}

void CTxMemPool::getAddressIndex(const std::vector<CMempoolAddressDeltaKey>& addresses,
                                 std::vector<CMempoolAddressDeltaEntry>& results) const
{
    LOCK(cs);
    for (const auto& address : addresses) {
        auto ait = mapAddress.lower_bound(address);
        while (ait != mapAddress.end() && (*ait).first.m_address_bytes == address.m_address_bytes
               && (*ait).first.m_address_type == address.m_address_type) {
            results.emplace_back(*ait);
            ait++;
        }
    }
}

void CTxMemPool::removeAddressIndex(const uint256 txhash)
{
    LOCK(cs);
    if (auto it = mapAddressInserted.find(txhash); it != mapAddressInserted.end()) {
        for (const auto& key : (*it).second) {
            mapAddress.erase(key);
        }
        mapAddressInserted.erase(it);
    }
}

void CTxMemPool::addSpentIndex(const CTxMemPoolEntry& entry, const CCoinsViewCache& view)
{
    if (!m_spent_index_enabled) return;

    LOCK(cs);

    const CTransaction& tx = entry.GetTx();
    std::vector<CSpentIndexKey> inserted;

    uint256 txhash = tx.GetHash();
    for (unsigned int j = 0; j < tx.vin.size(); j++) {
        const CTxIn input = tx.vin[j];
        const Coin& coin = view.AccessCoin(input.prevout);
        const CTxOut &prevout = coin.out;

        AddressType address_type{AddressType::UNKNOWN};
        uint160 address_bytes;

        if (!AddressBytesFromScript(prevout.scriptPubKey, address_type, address_bytes)) {
            continue;
        }

        CSpentIndexKey key = CSpentIndexKey(input.prevout.hash, input.prevout.n);
        CSpentIndexValue value = CSpentIndexValue(txhash, j, -1, prevout.nValue, address_type, address_bytes);

        mapSpent.insert(std::make_pair(key, value));
        inserted.push_back(key);
    }

    mapSpentInserted.insert(make_pair(txhash, inserted));
}

bool CTxMemPool::getSpentIndex(const CSpentIndexKey& key, CSpentIndexValue& value) const
{
    LOCK(cs);
    if (auto it = mapSpent.find(key); it != mapSpent.end()) {
        value = it->second;
        return true;
    }
    return false;
}

void CTxMemPool::removeSpentIndex(const uint256 txhash)
{
    LOCK(cs);
    if (auto it = mapSpentInserted.find(txhash); it != mapSpentInserted.end()) {
        for (const auto& key : (*it).second) {
            mapSpent.erase(key);
        }
        mapSpentInserted.erase(it);
    }
}

/** The amount the credit pool charges for an asset unlock: its outputs plus its fee. */
static CAmount GetAssetUnlockAmount(const CTransaction& tx, const CAssetUnlockPayload& payload)
{
    return tx.GetValueOut() + payload.getFee();
}

/** The identifiers of the keys that a transaction gives to a masternode and that are one
 *  masternode's: the operator's lattice key and its BLS24-509 key */
static std::vector<uint256> PqOperatorKeysOf(const CTransaction& tx)
{
    const auto operator_keys_in = [](const std::vector<pqmn::CKeyEntry>& keys) {
        std::vector<uint256> key_ids;
        for (const pqmn::Role role : {pqmn::Role::OPERATOR, pqmn::Role::BLS24_OPERATOR}) {
            if (const pqmn::CKeyEntry* entry{pqmn::FindKeyEntry(keys, role)}) key_ids.push_back(entry->GetKeyId());
        }
        return key_ids;
    };
    if (tx.nType == TRANSACTION_PROVIDER_REGISTER) {
        if (const auto registration{GetTxPayload<CProRegTx>(tx)}) return operator_keys_in(registration->pqKeys);
    } else if (tx.nType == TRANSACTION_PROVIDER_UPDATE_PQ) {
        if (const auto update{GetTxPayload<CProUpPqTx>(tx)}) return operator_keys_in(update->keys);
    }
    return {};
}

bool CTxMemPool::IsLatticeProviderTx(const CTransaction& tx)
{
    if (tx.nType == TRANSACTION_PROVIDER_UPDATE_PQ) return true;
    if (tx.nType != TRANSACTION_PROVIDER_REGISTER) return false;
    const auto registration{GetTxPayload<CProRegTx>(tx)};
    return registration && registration->HasPqSection();
}

bool CTxMemPool::HasPqOperatorKeyConflict(const CTransaction& tx, const std::vector<CTransactionRef>& leaving) const
{
    AssertLockHeld(cs);
    return std::ranges::any_of(PqOperatorKeysOf(tx), [&](const uint256& key_id) {
        const auto it{mapProTxPqOperatorKeys.find(key_id)};
        if (it == mapProTxPqOperatorKeys.end() || it->second == tx.GetHash()) return false;
        return std::ranges::none_of(leaving, [&](const CTransactionRef& gone) { return gone->GetHash() == it->second; });
    });
}

void CTxMemPool::addUncheckedProTx(indexed_transaction_set::iterator& newit, const CTransaction& tx)
{
    AssertLockHeld(cs);
    const Txid tx_hash{tx.GetHash()};
    for (const uint256& key_id : PqOperatorKeysOf(tx)) mapProTxPqOperatorKeys.insert_or_assign(key_id, tx_hash);
    if (tx.nType == TRANSACTION_PROVIDER_REGISTER) {
        auto proTx = *Assert(GetTxPayload<CProRegTx>(tx));
        if (!proTx.collateralOutpoint.hash.IsNull()) {
            mapProTxRefs.emplace(tx_hash, proTx.collateralOutpoint.hash);
        }
        for (const auto& entry : proTx.netInfo->GetEntries()) {
            mapProTxAddresses.emplace(entry, tx_hash);
        }
        if (proTx.IsShared()) {
            // A shared registration has a null keyIDOwner (which must never enter the map, or two
            // shared registrations would collide on it); the share owner keys take its place
            for (const auto& share : proTx.shares) {
                mapProTxPubKeyIDs.emplace(share.keyIDOwner, tx_hash);
            }
        } else {
            mapProTxPubKeyIDs.emplace(proTx.keyIDOwner, tx_hash);
        }
        mapProTxBlsPubKeyHashes.emplace(proTx.OperatorKey().GetHash(), tx_hash);
        if (proTx.nType == MnType::Evo && !proTx.platformNodeID.IsNull()) {
            mapProTxPlatformNodeIDs.emplace(proTx.platformNodeID, tx_hash);
        }
        if (!proTx.collateralOutpoint.hash.IsNull()) {
            mapProTxCollaterals.emplace(proTx.collateralOutpoint, tx_hash);
        } else {
            mapProTxCollaterals.emplace(COutPoint(tx_hash, proTx.collateralOutpoint.n), tx_hash);
        }
    } else if (tx.nType == TRANSACTION_PROVIDER_UPDATE_SERVICE) {
        auto proTx = *Assert(GetTxPayload<CProUpServTx>(tx));
        mapProTxRefs.emplace(proTx.proTxHash, tx_hash);
        // Without a masternode to take the key from, any registrar update evicts it
        if (auto dmn = DMNManager().GetListAtChainTip().GetMN(proTx.proTxHash)) {
            newit->validForProTxKey = dmn->pdmnState->OperatorKey().GetHash();
        }
        for (const auto& entry : proTx.netInfo->GetEntries()) {
            mapProTxAddresses.emplace(entry, tx_hash);
        }
        if (proTx.nType == MnType::Evo && !proTx.platformNodeID.IsNull()) {
            mapProTxPlatformNodeIDs.emplace(proTx.platformNodeID, tx_hash);
        }
    } else if (tx.nType == TRANSACTION_PROVIDER_UPDATE_REGISTRAR) {
        auto proTx = *Assert(GetTxPayload<CProUpRegTx>(tx));
        mapProTxRefs.emplace(proTx.proTxHash, tx_hash);
        mapProTxBlsPubKeyHashes.emplace(proTx.OperatorKey().GetHash(), tx_hash);
        auto dmn = Assert(DMNManager().GetListAtChainTip().GetMN(proTx.proTxHash));
        newit->validForProTxKey = dmn->pdmnState->OperatorKey().GetHash();
        if (dmn->pdmnState->pubKeyOperator != proTx.pubKeyOperator) {
            newit->isKeyChangeProTx = true;
        }
    } else if (tx.nType == TRANSACTION_PROVIDER_UPDATE_REVOKE) {
        auto proTx = *Assert(GetTxPayload<CProUpRevTx>(tx));
        mapProTxRefs.emplace(proTx.proTxHash, tx_hash);
        auto dmn = Assert(DMNManager().GetListAtChainTip().GetMN(proTx.proTxHash));
        newit->validForProTxKey = dmn->pdmnState->OperatorKey().GetHash();
        if (dmn->pdmnState->pubKeyOperator.Get() != CBLSPublicKey()) {
            newit->isKeyChangeProTx = true;
        }
    } else if (tx.nType == TRANSACTION_ASSET_UNLOCK) {
        const auto assetUnlockTx = *Assert(GetTxPayload<CAssetUnlockPayload>(tx));
        m_asset_unlock_indexes.emplace(assetUnlockTx.getIndex(), tx_hash);
        m_pending_asset_unlock_amount += GetAssetUnlockAmount(tx, assetUnlockTx);
        if (IsAssetUnlockWithStableTxid(tx)) {
            // Re-signed instances of one withdrawal share the txid. The withdrawal is kept while
            // expired, awaiting a fresher instance, instead of being expiry-evicted (which would
            // take its descendants with it); relay identifies instances by instance hash.
            m_asset_unlock_instances.emplace(tx.GetWitnessHash(), tx_hash);
        } else {
            mapAssetUnlockExpiry.insert({tx_hash, assetUnlockTx.getHeightToExpiry()});
        }
    } else if (tx.nType == TRANSACTION_MNHF_SIGNAL) {
        PrioritiseTransaction(tx_hash, 0.1 * COIN);
    } else if (tx.nType == TRANSACTION_PROVIDER_DISSOLVE) {
        // Registering in mapProTxRefs makes removeProTxSpentCollateralConflicts evict pending
        // updates for the masternode (and any competing dissolution) when a ProDisTx confirms
        auto proTx = *Assert(GetTxPayload<CProDisTx>(tx));
        mapProTxRefs.emplace(proTx.proTxHash, tx_hash);
    } else if (tx.nType == TRANSACTION_PROVIDER_UPDATE_SHARE) {
        auto proTx = *Assert(GetTxPayload<CProUpShareTx>(tx));
        mapProTxRefs.emplace(proTx.proTxHash, tx_hash);
    } else if (tx.nType == TRANSACTION_PROVIDER_UPDATE_SHARED_REGISTRAR) {
        auto proTx = *Assert(GetTxPayload<CProUpSharedRegTx>(tx));
        mapProTxRefs.emplace(proTx.proTxHash, tx_hash);
        mapProTxBlsPubKeyHashes.emplace(proTx.OperatorKey().GetHash(), tx_hash);
        auto dmn = Assert(DMNManager().GetListAtChainTip().GetMN(proTx.proTxHash));
        if (dmn->pdmnState->pubKeyOperator != proTx.pubKeyOperator) {
            newit->isKeyChangeProTx = true;
        }
    } else if (tx.nType == TRANSACTION_PROVIDER_UPDATE_PQ) {
        auto proTx = *Assert(GetTxPayload<CProUpPqTx>(tx));
        mapProTxRefs.emplace(proTx.proTxHash, tx_hash);
        if (proTx.withdrawalOp == static_cast<uint8_t>(pqmn::WithdrawalOp::SET)) {
            if (const auto dmn{DMNManager().GetListAtChainTip().GetMN(proTx.proTxHash)}) {
                if (mapProTxWithdrawalClaims.emplace(dmn->collateralOutpoint, tx_hash).second) {
                    mapProTxWithdrawalClaimed.emplace(tx_hash, dmn->collateralOutpoint);
                }
            }
        }
    }
}

void CTxMemPool::removeUnchecked(txiter it, MemPoolRemovalReason reason)
{
    // We increment mempool sequence value no matter removal reason
    // even if not directly reported below.
    uint64_t mempool_sequence = GetAndIncrementSequence();

    if (reason != MemPoolRemovalReason::BLOCK && m_signals) {
        // Notify clients that a transaction has been removed from the mempool
        // for any reason except being included in a block. Clients interested
        // in transactions included in blocks can subscribe to the BlockConnected
        // notification.
        m_signals->TransactionRemovedFromMempool(it->GetSharedTx(), reason, mempool_sequence);
    }
    TRACE5(mempool, removed,
        it->GetTx().GetHash().data(),
        RemovalReasonToString(reason).c_str(),
        it->GetTxSize(),
        it->GetFee(),
        std::chrono::duration_cast<std::chrono::duration<std::uint64_t>>(it->GetTime()).count()
    );

    const uint256 hash = it->GetTx().GetHash();
    for (const CTxIn& txin : it->GetTx().vin)
        mapNextTx.erase(txin.prevout);

    RemoveUnbroadcastTx(it->GetTx().GetHash(), true /* add logging because unchecked */);

    if (txns_randomized.size() > 1) {
        // Remove entry from txns_randomized by replacing it with the back and deleting the back.
        txns_randomized[it->idx_randomized] = std::move(txns_randomized.back());
        txns_randomized[it->idx_randomized].second->idx_randomized = it->idx_randomized;
        txns_randomized.pop_back();
        if (txns_randomized.size() * 2 < txns_randomized.capacity()) {
            txns_randomized.shrink_to_fit();
        }
    } else {
        txns_randomized.clear();
    }

    removeUncheckedProTx(it->GetTx());

    totalTxSize -= it->GetTxSize();
    m_total_fee -= it->GetFee();
    cachedInnerUsage -= it->DynamicMemoryUsage();
    if (it->IsInstantSendPinned()) m_pinned_usage -= EntryUsage(*it);
    cachedInnerUsage -= memusage::DynamicUsage(it->GetMemPoolParentsConst()) + memusage::DynamicUsage(it->GetMemPoolChildrenConst());
    mapTx.erase(it);
    nTransactionsUpdated++;
    removeAddressIndex(hash);
    removeSpentIndex(hash);
}

void CTxMemPool::removeUncheckedProTx(const CTransaction& tx)
{
    AssertLockHeld(cs);
    for (const uint256& key_id : PqOperatorKeysOf(tx)) {
        // (a transaction that replaced this one for the key has the entry already)
        if (const auto it{mapProTxPqOperatorKeys.find(key_id)};
            it != mapProTxPqOperatorKeys.end() && it->second == tx.GetHash()) {
            mapProTxPqOperatorKeys.erase(it);
        }
    }
    auto eraseProTxRef = [&](const uint256& proTxHash, const uint256& txHash) {
        auto its = mapProTxRefs.equal_range(proTxHash);
        for (auto it = its.first; it != its.second;) {
            if (it->second == txHash) {
                it = mapProTxRefs.erase(it);
            } else {
                ++it;
            }
        }
    };

    const Txid tx_hash{tx.GetHash()};
    if (tx.nType == TRANSACTION_PROVIDER_REGISTER) {
        auto proTx = *Assert(GetTxPayload<CProRegTx>(tx));
        if (!proTx.collateralOutpoint.IsNull()) {
            eraseProTxRef(tx_hash, proTx.collateralOutpoint.hash);
        }
        for (const auto& entry : proTx.netInfo->GetEntries()) {
            mapProTxAddresses.erase(entry);
        }
        if (proTx.IsShared()) {
            for (const auto& share : proTx.shares) {
                mapProTxPubKeyIDs.erase(share.keyIDOwner);
            }
        } else {
            mapProTxPubKeyIDs.erase(proTx.keyIDOwner);
        }
        mapProTxBlsPubKeyHashes.erase(proTx.OperatorKey().GetHash());
        if (proTx.nType == MnType::Evo && !proTx.platformNodeID.IsNull()) {
            mapProTxPlatformNodeIDs.erase(proTx.platformNodeID);
        }
        mapProTxCollaterals.erase(proTx.collateralOutpoint);
        mapProTxCollaterals.erase(COutPoint(tx_hash, proTx.collateralOutpoint.n));
    } else if (tx.nType == TRANSACTION_PROVIDER_UPDATE_SERVICE) {
        auto proTx = *Assert(GetTxPayload<CProUpServTx>(tx));
        eraseProTxRef(proTx.proTxHash, tx_hash);
        for (const auto& entry : proTx.netInfo->GetEntries()) {
            mapProTxAddresses.erase(entry);
        }
        if (proTx.nType == MnType::Evo && !proTx.platformNodeID.IsNull()) {
            mapProTxPlatformNodeIDs.erase(proTx.platformNodeID);
        }
    } else if (tx.nType == TRANSACTION_PROVIDER_UPDATE_REGISTRAR) {
        auto proTx = *Assert(GetTxPayload<CProUpRegTx>(tx));
        eraseProTxRef(proTx.proTxHash, tx_hash);
        mapProTxBlsPubKeyHashes.erase(proTx.OperatorKey().GetHash());
    } else if (tx.nType == TRANSACTION_PROVIDER_UPDATE_REVOKE) {
        auto proTx = *Assert(GetTxPayload<CProUpRevTx>(tx));
        eraseProTxRef(proTx.proTxHash, tx_hash);
    } else if (tx.nType == TRANSACTION_ASSET_UNLOCK) {
        const auto assetUnlockTx = *Assert(GetTxPayload<CAssetUnlockPayload>(tx));
        auto [begin, end] = m_asset_unlock_indexes.equal_range(assetUnlockTx.getIndex());
        if (auto it = std::find_if(begin, end, [&](const auto& e) { return e.second == tx_hash; }); it != end) {
            m_asset_unlock_indexes.erase(it);
        }
        const auto amount = GetAssetUnlockAmount(tx, assetUnlockTx);
        Assume(m_pending_asset_unlock_amount >= arith_uint256{static_cast<uint64_t>(amount)});
        m_pending_asset_unlock_amount -= amount;
        if (IsAssetUnlockWithStableTxid(tx)) {
            m_asset_unlock_instances.erase(tx.GetWitnessHash());
        } else {
            mapAssetUnlockExpiry.erase(tx_hash);
        }
    } else if (tx.nType == TRANSACTION_PROVIDER_DISSOLVE) {
        auto proTx = *Assert(GetTxPayload<CProDisTx>(tx));
        eraseProTxRef(proTx.proTxHash, tx_hash);
    } else if (tx.nType == TRANSACTION_PROVIDER_UPDATE_SHARE) {
        auto proTx = *Assert(GetTxPayload<CProUpShareTx>(tx));
        eraseProTxRef(proTx.proTxHash, tx_hash);
    } else if (tx.nType == TRANSACTION_PROVIDER_UPDATE_SHARED_REGISTRAR) {
        auto proTx = *Assert(GetTxPayload<CProUpSharedRegTx>(tx));
        eraseProTxRef(proTx.proTxHash, tx_hash);
        mapProTxBlsPubKeyHashes.erase(proTx.OperatorKey().GetHash());
    } else if (tx.nType == TRANSACTION_PROVIDER_UPDATE_PQ) {
        auto proTx = *Assert(GetTxPayload<CProUpPqTx>(tx));
        eraseProTxRef(proTx.proTxHash, tx_hash);
        if (const auto claimed{mapProTxWithdrawalClaimed.find(tx_hash)}; claimed != mapProTxWithdrawalClaimed.end()) {
            mapProTxWithdrawalClaims.erase(claimed->second);
            mapProTxWithdrawalClaimed.erase(claimed);
        }
    }
}

std::vector<uint256> CTxMemPool::GetAssetUnlockTxidsByIndex(uint64_t index) const
{
    AssertLockHeld(cs);
    std::vector<uint256> txids;
    auto [it, end] = m_asset_unlock_indexes.equal_range(index);
    for (; it != end; ++it) {
        txids.push_back(it->second);
    }
    return txids;
}

void CTxMemPool::removeAssetUnlockConflicts(const CTransaction& tx)
{
    AssertLockHeld(cs);
    if (tx.nType != TRANSACTION_ASSET_UNLOCK) return;
    const auto opt_payload = GetTxPayload<CAssetUnlockPayload>(tx);
    if (!opt_payload) return;
    for (const uint256& txid : GetAssetUnlockTxidsByIndex(opt_payload->getIndex())) {
        if (txid == tx.GetHash()) continue;
        if (auto it = mapTx.find(txid); it != mapTx.end()) {
            removeRecursive(it->GetTx(), MemPoolRemovalReason::CONFLICT);
        }
    }
}

void CTxMemPool::removeWithdrawalAddressClaims(const std::vector<COutPoint>& collaterals, const uint256& locked_txid)
{
    AssertLockHeld(cs);
    for (const auto& collateral : collaterals) {
        const auto claim{mapProTxWithdrawalClaims.find(collateral)};
        if (claim == mapProTxWithdrawalClaims.end() || claim->second == locked_txid) continue;
        if (const auto setter{get(claim->second)}) removeRecursive(*setter, MemPoolRemovalReason::CONFLICT);
    }
}

CTransactionRef CTxMemPool::GetAssetUnlockByInstanceHash(const uint256& instance_hash) const
{
    LOCK(cs);
    auto it = m_asset_unlock_instances.find(instance_hash);
    if (it == m_asset_unlock_instances.end()) return nullptr;
    return get(it->second);
}

void CTxMemPool::ReplaceAssetUnlockInstance(const CTransactionRef& tx)
{
    AssertLockHeld(cs);
    auto it = mapTx.find(tx->GetHash());
    assert(it != mapTx.end());
    const uint256 old_instance_hash{it->GetTx().GetWitnessHash()};
    // Sharing a txid implies everything but the quorum signing info is identical, so all cached
    // entry values (size, fee, ancestry) and multi-index keys remain valid; modify() cannot fail.
    Assume(it->GetTx().GetTotalSize() == tx->GetTotalSize());
    const bool modified{mapTx.modify(it, [&tx](CTxMemPoolEntry& e) { e.ReplaceAssetUnlockTx(tx); })};
    assert(modified);
    txns_randomized[it->idx_randomized].first = tx->GetWitnessHash();
    m_asset_unlock_instances.erase(old_instance_hash);
    m_asset_unlock_instances.emplace(tx->GetWitnessHash(), tx->GetHash());
    nTransactionsUpdated++;
}

// Calculates descendants of entry that are not already in setDescendants, and adds to
// setDescendants. Assumes entryit is already a tx in the mempool and CTxMemPoolEntry::m_children
// is correct for tx and all descendants.
// Also assumes that if an entry is in setDescendants already, then all
// in-mempool descendants of it are already in setDescendants as well, so that we
// can save time by not iterating over those entries.
void CTxMemPool::CalculateDescendants(txiter entryit, setEntries& setDescendants) const
{
    setEntries stage;
    if (setDescendants.count(entryit) == 0) {
        stage.insert(entryit);
    }
    // Traverse down the children of entry, only adding children that are not
    // accounted for in setDescendants already (because those children have either
    // already been walked, or will be walked in this iteration).
    while (!stage.empty()) {
        txiter it = *stage.begin();
        setDescendants.insert(it);
        stage.erase(it);

        const CTxMemPoolEntry::Children& children = it->GetMemPoolChildrenConst();
        for (const CTxMemPoolEntry& child : children) {
            txiter childiter = mapTx.iterator_to(child);
            if (!setDescendants.count(childiter)) {
                stage.insert(childiter);
            }
        }
    }
}

void CTxMemPool::removeRecursive(const CTransaction &origTx, MemPoolRemovalReason reason)
{
    // Remove transaction from memory pool
    AssertLockHeld(cs);
        setEntries txToRemove;
        txiter origit = mapTx.find(origTx.GetHash());
        if (origit != mapTx.end()) {
            txToRemove.insert(origit);
        } else {
            // When recursively removing but origTx isn't in the mempool
            // be sure to remove any children that are in the pool. This can
            // happen during chain re-orgs if origTx isn't re-accepted into
            // the mempool for any reason.
            for (unsigned int i = 0; i < origTx.vout.size(); i++) {
                auto it = mapNextTx.find(COutPoint(origTx.GetHash(), i));
                if (it == mapNextTx.end())
                    continue;
                txiter nextit = mapTx.find(it->second->GetHash());
                assert(nextit != mapTx.end());
                txToRemove.insert(nextit);
            }
        }
        setEntries setAllRemoves;
        for (txiter it : txToRemove) {
            CalculateDescendants(it, setAllRemoves);
        }

        RemoveStaged(setAllRemoves, false, reason);
}

void CTxMemPool::removeForReorg(CChain& chain, std::function<bool(txiter)> check_final_and_mature) EXCLUSIVE_LOCKS_REQUIRED(cs_main)
{
    // Remove transactions spending a coinbase which are now immature and no-longer-final transactions
    AssertLockHeld(cs);
    AssertLockHeld(::cs_main);

    setEntries txToRemove;
    for (indexed_transaction_set::const_iterator it = mapTx.begin(); it != mapTx.end(); it++) {
        if (check_final_and_mature(it)) txToRemove.insert(it);
    }
    setEntries setAllRemoves;
    for (txiter it : txToRemove) {
        CalculateDescendants(it, setAllRemoves);
    }
    RemoveStaged(setAllRemoves, false, MemPoolRemovalReason::REORG);
    for (indexed_transaction_set::const_iterator it = mapTx.begin(); it != mapTx.end(); it++) {
        assert(TestLockPointValidity(chain, it->GetLockPoints()));
    }
}

void CTxMemPool::removeConflicts(const CTransaction &tx)
{
    // Remove transactions which depend on inputs of tx, recursively
    AssertLockHeld(cs);
    for (const CTxIn &txin : tx.vin) {
        auto it = mapNextTx.find(txin.prevout);
        if (it != mapNextTx.end()) {
            const CTransaction &txConflict = *it->second;
            if (txConflict != tx)
            {
                if (txConflict.nType == TRANSACTION_PROVIDER_REGISTER) {
                    // Remove all other protxes which refer to this protx
                    // NOTE: Can't use equal_range here as every call to removeRecursive might invalidate iterators
                    while (true) {
                        auto itPro = mapProTxRefs.find(txConflict.GetHash());
                        if (itPro == mapProTxRefs.end()) {
                            break;
                        }
                        auto txit = mapTx.find(itPro->second);
                        if (txit != mapTx.end()) {
                            ClearPrioritisation(txit->GetTx().GetHash());
                            removeRecursive(txit->GetTx(), MemPoolRemovalReason::CONFLICT);
                        } else {
                            mapProTxRefs.erase(itPro);
                        }
                    }
                }
                ClearPrioritisation(txConflict.GetHash());
                removeRecursive(txConflict, MemPoolRemovalReason::CONFLICT);
            }
        }
    }
}

void CTxMemPool::removeProTxPubKeyConflicts(const CTransaction &tx, const CKeyID &keyId)
{
    if (mapProTxPubKeyIDs.count(keyId)) {
        uint256 conflictHash = mapProTxPubKeyIDs[keyId];
        if (conflictHash != tx.GetHash() && mapTx.count(conflictHash)) {
            removeRecursive(mapTx.find(conflictHash)->GetTx(), MemPoolRemovalReason::CONFLICT);
        }
    }
    // Owner key IDs and Platform node IDs share one uniqueness namespace in the masternode list
    if (mapProTxPlatformNodeIDs.count(keyId)) {
        uint256 conflictHash = mapProTxPlatformNodeIDs[keyId];
        if (conflictHash != tx.GetHash() && mapTx.count(conflictHash)) {
            removeRecursive(mapTx.find(conflictHash)->GetTx(), MemPoolRemovalReason::CONFLICT);
        }
    }
}

void CTxMemPool::removeProTxPubKeyConflicts(const CTransaction& tx, const uint256& pubKeyHash)
{
    if (mapProTxBlsPubKeyHashes.count(pubKeyHash)) {
        uint256 conflictHash = mapProTxBlsPubKeyHashes[pubKeyHash];
        if (conflictHash != tx.GetHash() && mapTx.count(conflictHash)) {
            removeRecursive(mapTx.find(conflictHash)->GetTx(), MemPoolRemovalReason::CONFLICT);
        }
    }
}

void CTxMemPool::removeProTxPlatformNodeIDConflicts(const CTransaction &tx, const uint160 &platformNodeID)
{
    if (mapProTxPlatformNodeIDs.count(platformNodeID)) {
        uint256 conflictHash = mapProTxPlatformNodeIDs[platformNodeID];
        if (conflictHash != tx.GetHash() && mapTx.count(conflictHash)) {
            removeRecursive(mapTx.find(conflictHash)->GetTx(), MemPoolRemovalReason::CONFLICT);
        }
    }
    // Owner key IDs and Platform node IDs share one uniqueness namespace in the masternode list
    if (mapProTxPubKeyIDs.count(CKeyID{platformNodeID})) {
        uint256 conflictHash = mapProTxPubKeyIDs[CKeyID{platformNodeID}];
        if (conflictHash != tx.GetHash() && mapTx.count(conflictHash)) {
            removeRecursive(mapTx.find(conflictHash)->GetTx(), MemPoolRemovalReason::CONFLICT);
        }
    }
}

void CTxMemPool::removeProTxCollateralConflicts(const CTransaction &tx, const COutPoint &collateralOutpoint)
{
    if (mapProTxCollaterals.count(collateralOutpoint)) {
        uint256 conflictHash = mapProTxCollaterals[collateralOutpoint];
        if (conflictHash != tx.GetHash() && mapTx.count(conflictHash)) {
            removeRecursive(mapTx.find(conflictHash)->GetTx(), MemPoolRemovalReason::CONFLICT);
        }
    }
}

void CTxMemPool::removeProTxReferences(const uint256& proTxHash)
{
    // Can't use equal_range here as every call to removeRecursive might invalidate iterators
    AssertLockHeld(cs);
    while (true) {
        auto it = mapProTxRefs.find(proTxHash);
        if (it == mapProTxRefs.end()) {
            break;
        }
        auto conflictIt = mapTx.find(it->second);
        if (conflictIt != mapTx.end()) {
            removeRecursive(conflictIt->GetTx(), MemPoolRemovalReason::CONFLICT);
        } else {
            // Should not happen as we track referencing TXs in addUnchecked/removeUnchecked.
            // But lets be on the safe side and not run into an endless loop...
            LogPrint(BCLog::MEMPOOL, "%s: ERROR: found invalid TX ref in mapProTxRefs, proTxHash=%s, txHash=%s\n", __func__, proTxHash.ToString(), it->second.ToString());
            mapProTxRefs.erase(it);
        }
    }
}

void CTxMemPool::removeProTxSpentCollateralConflicts(const CTransaction &tx, const CDeterministicMNList& mnList)
{
    if (mapProTxRefs.empty() && mapProTxCollaterals.empty()) {
        return;
    }
    // Remove TXs that refer to a MN for which the collateral was spent
    for (const auto& in : tx.vin) {
        auto collateralIt = mapProTxCollaterals.find(in.prevout);
        if (collateralIt != mapProTxCollaterals.end()) {
            // These are not yet mined ProRegTxs
            removeProTxReferences(collateralIt->second);
        }
        auto dmn = mnList.GetMNByCollateral(in.prevout);
        if (dmn) {
            // These are updates referring to a mined ProRegTx
            removeProTxReferences(dmn->proTxHash);
        }
    }
}

void CTxMemPool::removeProTxKeyChangedConflicts(const CTransaction &tx, const uint256& proTxHash, const uint256& newKeyHash)
{
    std::set<uint256> conflictingTxs;
    for (auto its = mapProTxRefs.equal_range(proTxHash); its.first != its.second; ++its.first) {
        auto txit = mapTx.find(its.first->second);
        if (txit == mapTx.end()) {
            continue;
        }
        // Shared lifecycle transactions are authorized by immutable share owner keys, so an
        // operator-key change (or revocation) does not invalidate their signatures.
        const uint16_t refType{txit->GetTx().nType};
        if (refType == TRANSACTION_PROVIDER_DISSOLVE || refType == TRANSACTION_PROVIDER_UPDATE_SHARE ||
            refType == TRANSACTION_PROVIDER_UPDATE_SHARED_REGISTRAR) {
            continue;
        }
        if (txit->validForProTxKey != newKeyHash) {
            conflictingTxs.emplace(txit->GetTx().GetHash());
        }
    }
    for (const auto& txHash : conflictingTxs) {
        // `conflictingTxs` is a snapshot taken before any removal. A conflicting TX may be a
        // descendant of an earlier one, in which case removeRecursive() has already erased it and
        // `mapTx.find()` returns end(). Dereferencing that iterator would abort the node, so skip
        // entries that are already gone (same guard the other removeProTx*Conflicts helpers use).
        auto txit = mapTx.find(txHash);
        if (txit == mapTx.end()) {
            continue;
        }
        removeRecursive(txit->GetTx(), MemPoolRemovalReason::CONFLICT);
    }
}

std::optional<uint256> CTxMemPool::GetKeyChangeTarget(const CTxMemPoolEntry& entry) const
{
    AssertLockHeld(cs);
    const CTransaction& tx{entry.GetTx()};
    uint256 proTxHash;
    std::optional<CBLSLazyPublicKey> new_key;
    if (tx.nType == TRANSACTION_PROVIDER_UPDATE_REGISTRAR) {
        const auto opt_proTx = GetTxPayload<CProUpRegTx>(tx);
        if (!opt_proTx) return std::nullopt;
        proTxHash = opt_proTx->proTxHash;
        new_key = opt_proTx->pubKeyOperator;
    } else if (tx.nType == TRANSACTION_PROVIDER_UPDATE_REVOKE) {
        const auto opt_proTx = GetTxPayload<CProUpRevTx>(tx);
        if (!opt_proTx) return std::nullopt;
        proTxHash = opt_proTx->proTxHash;
    } else if (tx.nType == TRANSACTION_PROVIDER_UPDATE_SHARED_REGISTRAR) {
        const auto opt_proTx = GetTxPayload<CProUpSharedRegTx>(tx);
        if (!opt_proTx) return std::nullopt;
        proTxHash = opt_proTx->proTxHash;
        new_key = opt_proTx->pubKeyOperator;
    } else {
        return std::nullopt;
    }
    const auto dmn = DMNManager().GetListAtChainTip().GetMN(proTxHash);
    if (!dmn) {
        return std::nullopt;
    }
    const bool changes_key{new_key ? dmn->pdmnState->pubKeyOperator != *new_key
                                   : dmn->pdmnState->pubKeyOperator.Get() != CBLSPublicKey()};
    return changes_key ? std::make_optional(proTxHash) : std::nullopt;
}

bool CTxMemPool::IsUnorderableServiceUpdate(const CTransaction& tx, const setEntries& ancestors) const
{
    AssertLockHeld(cs);
    return tx.nType == TRANSACTION_PROVIDER_UPDATE_SERVICE &&
           std::any_of(ancestors.begin(), ancestors.end(), [&](const txiter& it) EXCLUSIVE_LOCKS_REQUIRED(cs) {
               AssertLockHeld(cs);
               const CTransaction& ancestor{it->GetTx()};
               return GetKeyChangeTarget(*it).has_value() ||
                      (ancestor.IsSpecialTxVersion() &&
                       (ancestor.nType == TRANSACTION_ASSET_LOCK || ancestor.nType == TRANSACTION_ASSET_UNLOCK ||
                        ancestor.nType == TRANSACTION_MNHF_SIGNAL));
           });
}

std::vector<CTxMemPool::txiter> CTxMemPool::GetServiceUpdatesBeforeKeyChange(txiter key_change) const
{
    AssertLockHeld(cs);
    const auto proTxHash = GetKeyChangeTarget(*key_change);
    if (!proTxHash) {
        return {};
    }
    setEntries descendants;
    CalculateDescendants(key_change, descendants);
    std::vector<txiter> updates;
    for (auto its = mapProTxRefs.equal_range(*proTxHash); its.first != its.second; ++its.first) {
        const auto it = mapTx.find(its.first->second);
        if (it != mapTx.end() && it->GetTx().nType == TRANSACTION_PROVIDER_UPDATE_SERVICE && !descendants.count(it)) {
            updates.push_back(it);
        }
    }
    return updates;
}

void CTxMemPool::removeProTxVotingPayeeConflicts(const uint256& proTxHash, const CKeyID& keyIDVoting, uint16_t refType)
{
    const CTxDestination voting_dest{PKHash(keyIDVoting)};
    std::set<uint256> conflictingTxs;
    for (auto its = mapProTxRefs.equal_range(proTxHash); its.first != its.second; ++its.first) {
        auto txit = mapTx.find(its.first->second);
        if (txit == mapTx.end() || txit->GetTx().nType != refType) {
            continue;
        }
        CTxDestination dest;
        if (refType == TRANSACTION_PROVIDER_UPDATE_SHARE) {
            const auto other = GetTxPayload<CProUpShareTx>(txit->GetTx());
            if (!other || !ExtractDestination(other->scriptReward, dest)) {
                continue;
            }
        } else if (const auto other = GetTxPayload<CProUpSharedRegTx>(txit->GetTx())) {
            dest = PKHash(other->keyIDVoting);
        }
        if (dest == voting_dest) {
            conflictingTxs.emplace(txit->GetTx().GetHash());
        }
    }
    for (const auto& txHash : conflictingTxs) {
        auto txit = mapTx.find(txHash);
        if (txit == mapTx.end()) {
            continue;
        }
        removeRecursive(txit->GetTx(), MemPoolRemovalReason::CONFLICT);
    }
}

static bool IsCollateralMove(const CTransaction& tx)
{
    if (tx.nType != TRANSACTION_PROVIDER_REGISTER) return false;
    const auto payload{GetTxPayload<CProRegTx>(tx)};
    return payload && !payload->pqMoveAuth.IsNull();
}

void CTxMemPool::removeProTxConflicts(const CTransaction& tx, const CBlockIndex* pindex_prev)
{
    removeProTxConflicts(tx, pindex_prev ? DMNManager().GetListForBlock(pindex_prev) : CDeterministicMNList{});
}

void CTxMemPool::removeProTxConflicts(const CTransaction& tx, const CDeterministicMNList& prev_mn_list)
{
    removeProTxSpentCollateralConflicts(tx, prev_mn_list);

    // A block gave an operator lattice or BLS24-509 key to a masternode: what waits to give it to another goes
    for (const uint256& key_id : PqOperatorKeysOf(tx)) {
        if (const auto it{mapProTxPqOperatorKeys.find(key_id)};
            it != mapProTxPqOperatorKeys.end() && it->second != tx.GetHash()) {
            if (const auto conflict{mapTx.find(it->second)}; conflict != mapTx.end()) {
                removeRecursive(conflict->GetTx(), MemPoolRemovalReason::CONFLICT);
            }
        }
    }

    const Txid tx_hash{tx.GetHash()};
    if (tx.nType == TRANSACTION_PROVIDER_REGISTER) {
        const auto opt_proTx = GetTxPayload<CProRegTx>(tx);
        if (!opt_proTx) {
            LogPrint(BCLog::MEMPOOL, "%s: ERROR: Invalid transaction payload, tx: %s\n", __func__, tx_hash.ToString());
            return;
        }
        auto& proTx = *opt_proTx;

        for (const auto& entry : proTx.netInfo->GetEntries()) {
            if (mapProTxAddresses.count(entry)) {
                uint256 conflictHash = mapProTxAddresses[entry];
                if (conflictHash != tx_hash && mapTx.count(conflictHash)) {
                    removeRecursive(mapTx.find(conflictHash)->GetTx(), MemPoolRemovalReason::CONFLICT);
                }
            }
        }
        if (proTx.IsShared()) {
            for (const auto& share : proTx.shares) {
                removeProTxPubKeyConflicts(tx, share.keyIDOwner);
            }
        } else {
            removeProTxPubKeyConflicts(tx, proTx.keyIDOwner);
        }
        removeProTxPubKeyConflicts(tx, proTx.OperatorKey().GetHash());
        if (proTx.nType == MnType::Evo && !proTx.platformNodeID.IsNull()) {
            removeProTxPlatformNodeIDConflicts(tx, proTx.platformNodeID);
        }
        if (!proTx.collateralOutpoint.hash.IsNull()) {
            removeProTxCollateralConflicts(tx, proTx.collateralOutpoint);
            // A ProRegTx reusing an external collateral replaces the MN that collateral
            // currently backs, so that MN ceases to exist. Drop any mempool update that
            // still targets its proTxHash; such an update can never be mined afterwards.
            // removeProTxSpentCollateralConflicts only covers collateral *spends*, not reuse.
            if (auto dmn = prev_mn_list.GetMNReplacedByCollateral(proTx.collateralOutpoint)) {
                removeProTxReferences(dmn->proTxHash);
                // Nor can the move of its collateral that its lattice owner key signed for it
                if (const auto it{mapNextTx.find(proTx.collateralOutpoint)};
                    dmn->collateralOutpoint == proTx.collateralOutpoint && dmn->pdmnState->pq.HasOwnerKey() &&
                    it != mapNextTx.end() && IsCollateralMove(*it->second)) {
                    if (const auto move{get(it->second->GetHash())}) {
                        removeRecursive(*move, MemPoolRemovalReason::CONFLICT);
                    }
                }
            }
        } else {
            removeProTxCollateralConflicts(tx, COutPoint(tx_hash, proTx.collateralOutpoint.n));
        }
    } else if (tx.nType == TRANSACTION_PROVIDER_UPDATE_SERVICE) {
        const auto opt_proTx = GetTxPayload<CProUpServTx>(tx);
        if (!opt_proTx) {
            LogPrint(BCLog::MEMPOOL, "%s: ERROR: Invalid transaction payload, tx: %s\n", __func__, tx_hash.ToString());
            return;
        }

        for (const auto& entry : opt_proTx->netInfo->GetEntries()) {
            if (mapProTxAddresses.count(entry)) {
                uint256 conflictHash = mapProTxAddresses[entry];
                if (conflictHash != tx_hash && mapTx.count(conflictHash)) {
                    removeRecursive(mapTx.find(conflictHash)->GetTx(), MemPoolRemovalReason::CONFLICT);
                }
            }
        }
        if (opt_proTx->nType == MnType::Evo && !opt_proTx->platformNodeID.IsNull()) {
            removeProTxPlatformNodeIDConflicts(tx, opt_proTx->platformNodeID);
        }
    } else if (tx.nType == TRANSACTION_PROVIDER_UPDATE_REGISTRAR) {
        const auto opt_proTx = GetTxPayload<CProUpRegTx>(tx);
        if (!opt_proTx) {
            LogPrint(BCLog::MEMPOOL, "%s: ERROR: Invalid transaction payload, tx: %s\n", __func__, tx_hash.ToString());
            return;
        }

        const uint256 operator_key_hash{opt_proTx->OperatorKey().GetHash()};
        removeProTxPubKeyConflicts(tx, operator_key_hash);
        removeProTxKeyChangedConflicts(tx, opt_proTx->proTxHash, operator_key_hash);
    } else if (tx.nType == TRANSACTION_PROVIDER_UPDATE_REVOKE) {
        const auto opt_proTx = GetTxPayload<CProUpRevTx>(tx);
        if (!opt_proTx) {
            LogPrint(BCLog::MEMPOOL, "%s: ERROR: Invalid transaction payload, tx: %s\n", __func__, tx_hash.ToString());
            return;
        }

        removeProTxKeyChangedConflicts(tx, opt_proTx->proTxHash, ::SerializeHash(CBLSPublicKey()));
    } else if (tx.nType == TRANSACTION_PROVIDER_UPDATE_SHARED_REGISTRAR) {
        const auto opt_proTx = GetTxPayload<CProUpSharedRegTx>(tx);
        if (!opt_proTx) {
            LogPrint(BCLog::MEMPOOL, "%s: ERROR: Invalid transaction payload, tx: %s\n", __func__, tx_hash.ToString());
            return;
        }

        const uint256 operator_key_hash{opt_proTx->OperatorKey().GetHash()};
        removeProTxPubKeyConflicts(tx, operator_key_hash);
        removeProTxKeyChangedConflicts(tx, opt_proTx->proTxHash, operator_key_hash);
        removeProTxVotingPayeeConflicts(opt_proTx->proTxHash, opt_proTx->keyIDVoting, TRANSACTION_PROVIDER_UPDATE_SHARE);
    } else if (tx.nType == TRANSACTION_PROVIDER_UPDATE_SHARE) {
        const auto opt_proTx = GetTxPayload<CProUpShareTx>(tx);
        if (!opt_proTx) {
            LogPrint(BCLog::MEMPOOL, "%s: ERROR: Invalid transaction payload, tx: %s\n", __func__, tx_hash.ToString());
            return;
        }

        CTxDestination dest;
        if (ExtractDestination(opt_proTx->scriptReward, dest)) {
            if (const auto* reward_key{std::get_if<PKHash>(&dest)}) {
                removeProTxVotingPayeeConflicts(opt_proTx->proTxHash, ToKeyID(*reward_key),
                                                TRANSACTION_PROVIDER_UPDATE_SHARED_REGISTRAR);
            }
        }
    } else if (tx.nType == TRANSACTION_PROVIDER_UPDATE_PQ) {
        const auto opt_proTx = GetTxPayload<CProUpPqTx>(tx);
        if (!opt_proTx) {
            LogPrint(BCLog::MEMPOOL, "%s: ERROR: Invalid transaction payload, tx: %s\n", __func__, tx_hash.ToString());
            return;
        }
        // Which keys sign for the masternode may have changed with this transaction: what was
        // pending for it was signed for the masternode as it was, and is sent again by whoever
        // still can
        removeProTxReferences(opt_proTx->proTxHash);
    }
}

void CTxMemPool::removeLockedCollateralConflicts(const CDeterministicMNList& tip_list,
                                                 const Consensus::Params& consensus_params)
{
    AssertLockHeld(cs);
    if (mapNextTx.empty() && mapProTxCollaterals.empty()) return;
    std::vector<CTransactionRef> stale;
    // A registration that names a collateral replaces no masternode that has an address
    for (const auto& [outpoint, txid] : mapProTxCollaterals) {
        if (const auto dmn{tip_list.GetMNReplacedByCollateral(outpoint)}; dmn && dmn->pdmnState->pq.IsLocked()) {
            stale.push_back(get(txid));
        }
    }
    std::vector<std::pair<COutPoint, pqmn::CMnState>> owned;
    tip_list.ForEachMN(/*onlyValid=*/false, [&](const CDeterministicMN& dmn) {
        if (dmn.pdmnState->pq.HasOwnerKey()) owned.emplace_back(dmn.collateralOutpoint, dmn.pdmnState->pq);
    });
    std::set<uint256> judged;
    for (const auto& [outpoint, pq] : owned) {
        const auto it{mapNextTx.find(outpoint)};
        if (it == mapNextTx.end()) continue;
        const CTransaction& spender{*it->second};
        const bool is_registration{spender.IsSpecialTxVersion() && spender.nType == TRANSACTION_PROVIDER_REGISTER};
        // A spend of several collaterals is judged once, a registration for each: the key that
        // signed its move is one masternode's
        if (!is_registration && !judged.insert(spender.GetHash()).second) continue;
        TxValidationState state;
        bool valid{CheckCollateralLockSpends(spender, tip_list, consensus_params, state)};
        if (valid && is_registration) {
            // A registration that takes the collateral over was signed for by the lattice owner
            // key the masternode had then; one on a locked collateral needs that signature
            const auto opt_proTx{GetTxPayload<CProRegTx>(spender)};
            if (!opt_proTx) {
                valid = false;
            } else if (!opt_proTx->pqMoveAuth.IsNull()) {
                valid = opt_proTx->pqMoveAuth.pubKey.size() == pqmn::RolePubKeySize(pqmn::Role::OWNER) &&
                        pqmn::KeyId(pqmn::Role::OWNER, opt_proTx->pqMoveAuth.pubKey) == pq.ownerKeyId &&
                        MoveKeepsWithdrawalAddress(spender, opt_proTx->collateralOutpoint.n, pq, tip_list, consensus_params);
            } else {
                valid = !SpendsLockedCollateral(spender, tip_list, consensus_params);
            }
        }
        if (!valid) stale.push_back(get(spender.GetHash()));
    }
    for (const auto& tx : stale) {
        if (tx) removeRecursive(*tx, MemPoolRemovalReason::CONFLICT);
    }
}

/**
 * Called when a block is connected. Removes from mempool.
 */
void CTxMemPool::removeForBlock(const std::vector<CTransactionRef>& vtx, unsigned int nBlockHeight, const CBlockIndex* pindex_prev)
{
    AssertLockHeld(cs);
    std::vector<RemovedMempoolTransactionInfo> txs_removed_for_block;
    txs_removed_for_block.reserve(vtx.size());
    // The list the block is applied to, not the list at the chain tip: while a reorg is connecting
    // its new branch, the tip list is still the one of the disconnected branch.
    const CDeterministicMNList prev_mn_list{pindex_prev ? DMNManager().GetListForBlock(pindex_prev) : CDeterministicMNList{}};
    for (const auto& tx : vtx)
    {
        txiter it = mapTx.find(tx->GetHash());
        if (it != mapTx.end()) {
            setEntries stage;
            stage.insert(it);
            txs_removed_for_block.emplace_back(*it);
            RemoveStaged(stage, true, MemPoolRemovalReason::BLOCK);
        }
        removeConflicts(*tx);
        removeProTxConflicts(*tx, prev_mn_list);
        removeAssetUnlockConflicts(*tx);
        ClearPrioritisation(tx->GetHash());
    }
    if (m_signals) {
        m_signals->MempoolTransactionsRemovedForBlock(txs_removed_for_block, nBlockHeight);
    }
    lastRollingFeeUpdate = GetTime();
    blockSinceLastRollingFeeBump = true;
}

/**
  * Called when a length of chain is increased. Removes from mempool expired asset-unlock transactions
  */
void CTxMemPool::removeExpiredAssetUnlock(int nBlockHeight)
{
    AssertLockHeld(cs);
    // items to removed should be firstly collected to independent list,
    // because removing items by `removeRecursive` changes the mapAssetUnlockExpiry
    std::vector<CTransactionRef> entries;
    for (const auto& item: mapAssetUnlockExpiry) {
        if (item.second < nBlockHeight) {
            entries.push_back(get(item.first));
        }
    }
    for (const auto& tx : entries) {
        removeRecursive(*tx, MemPoolRemovalReason::EXPIRY);
    }
}

void CTxMemPool::check(const CCoinsViewCache& active_coins_tip, int64_t spendheight) const
{
    if (m_check_ratio == 0) return;

    if (GetRand(m_check_ratio) >= 1) return;

    AssertLockHeld(::cs_main);
    LOCK(cs);
    LogPrint(BCLog::MEMPOOL, "Checking mempool with %u transactions and %u inputs\n", (unsigned int)mapTx.size(), (unsigned int)mapNextTx.size());

    uint64_t checkTotal = 0;
    CAmount check_total_fee{0};
    uint64_t innerUsage = 0;
    uint64_t pinned_usage{0};
    uint64_t prev_ancestor_count{0};
    size_t check_asset_unlock_instances{0};
    size_t check_asset_unlock_indexes{0};
    arith_uint256 check_pending_asset_unlock_amount{0};

    CCoinsViewCache mempoolDuplicate(const_cast<CCoinsViewCache*>(&active_coins_tip));

    for (const auto& it : GetSortedDepthAndScore()) {
        checkTotal += it->GetTxSize();
        check_total_fee += it->GetFee();
        innerUsage += it->DynamicMemoryUsage();
        if (it->IsInstantSendPinned()) pinned_usage += EntryUsage(*it);
        const CTransaction& tx = it->GetTx();
        innerUsage += memusage::DynamicUsage(it->GetMemPoolParentsConst()) + memusage::DynamicUsage(it->GetMemPoolChildrenConst());
        if (IsAssetUnlockWithStableTxid(tx)) {
            ++check_asset_unlock_instances;
            auto instance_it = m_asset_unlock_instances.find(tx.GetWitnessHash());
            assert(instance_it != m_asset_unlock_instances.end());
            assert(instance_it->second == tx.GetHash());
        }
        if (tx.nType == TRANSACTION_ASSET_UNLOCK) {
            const auto payload = *Assert(GetTxPayload<CAssetUnlockPayload>(tx));
            ++check_asset_unlock_indexes;
            check_pending_asset_unlock_amount += GetAssetUnlockAmount(tx, payload);
            const auto txids = GetAssetUnlockTxidsByIndex(payload.getIndex());
            assert(std::find(txids.begin(), txids.end(), tx.GetHash()) != txids.end());
        }
        CTxMemPoolEntry::Parents setParentCheck;
        for (const CTxIn &txin : tx.vin) {
            // Check that every mempool transaction's inputs refer to available coins, or other mempool tx's.
            indexed_transaction_set::const_iterator it2 = mapTx.find(txin.prevout.hash);
            if (it2 != mapTx.end()) {
                const CTransaction& tx2 = it2->GetTx();
                assert(tx2.vout.size() > txin.prevout.n && !tx2.vout[txin.prevout.n].IsNull());
                setParentCheck.insert(*it2);
            }
            // We are iterating through the mempool entries sorted in order by ancestor count.
            // All parents must have been checked before their children and their coins added to
            // the mempoolDuplicate coins cache.
            assert(mempoolDuplicate.HaveCoin(txin.prevout));
            // Check whether its inputs are marked in mapNextTx.
            auto it3 = mapNextTx.find(txin.prevout);
            assert(it3 != mapNextTx.end());
            assert(it3->first == &txin.prevout);
            assert(it3->second == &tx);
        }
        auto comp = [](const CTxMemPoolEntry& a, const CTxMemPoolEntry& b) -> bool {
            return a.GetTx().GetHash() == b.GetTx().GetHash();
        };
        assert(setParentCheck.size() == it->GetMemPoolParentsConst().size());
        assert(std::equal(setParentCheck.begin(), setParentCheck.end(), it->GetMemPoolParentsConst().begin(), comp));
        // Verify ancestor state is correct.
        auto ancestors{AssumeCalculateMemPoolAncestors(__func__, *it, Limits::NoLimits())};
        uint64_t nCountCheck = ancestors.size() + 1;
        int32_t nSizeCheck = it->GetTxSize();
        CAmount nFeesCheck = it->GetModifiedFee();
        unsigned int nSigOpCheck = it->GetSigOpCount();

        for (txiter ancestorIt : ancestors) {
            nSizeCheck += ancestorIt->GetTxSize();
            nFeesCheck += ancestorIt->GetModifiedFee();
            nSigOpCheck += ancestorIt->GetSigOpCount();
        }

        assert(it->GetCountWithAncestors() == nCountCheck);
        assert(it->GetSizeWithAncestors() == nSizeCheck);
        assert(it->GetSigOpCountWithAncestors() == nSigOpCheck);
        assert(it->GetModFeesWithAncestors() == nFeesCheck);
        // Sanity check: we are walking in ascending ancestor count order.
        assert(prev_ancestor_count <= it->GetCountWithAncestors());
        prev_ancestor_count = it->GetCountWithAncestors();

        // Check children against mapNextTx
        CTxMemPoolEntry::Children setChildrenCheck;
        auto iter = mapNextTx.lower_bound(COutPoint(it->GetTx().GetHash(), 0));
        int32_t child_sizes{0};
        for (; iter != mapNextTx.end() && iter->first->hash == it->GetTx().GetHash(); ++iter) {
            txiter childit = mapTx.find(iter->second->GetHash());
            assert(childit != mapTx.end()); // mapNextTx points to in-mempool transactions
            if (setChildrenCheck.insert(*childit).second) {
                child_sizes += childit->GetTxSize();
            }
        }
        assert(setChildrenCheck.size() == it->GetMemPoolChildrenConst().size());
        assert(std::equal(setChildrenCheck.begin(), setChildrenCheck.end(), it->GetMemPoolChildrenConst().begin(), comp));
        // Also check to make sure size is greater than sum with immediate children.
        // just a sanity check, not definitive that this calc is correct...
        assert(it->GetSizeWithDescendants() >= child_sizes + it->GetTxSize());

        TxValidationState dummy_state; // Not used. CheckTxInputs() should always pass
        CAmount txfee = 0;
        assert(!tx.IsCoinBase());
        assert(Consensus::CheckTxInputs(tx, dummy_state, mempoolDuplicate, spendheight, txfee));
        for (const auto& input: tx.vin) mempoolDuplicate.SpendCoin(input.prevout);
        AddCoins(mempoolDuplicate, tx, std::numeric_limits<int>::max());
    }
    for (auto it = mapNextTx.cbegin(); it != mapNextTx.cend(); it++) {
        uint256 hash = it->second->GetHash();
        indexed_transaction_set::const_iterator it2 = mapTx.find(hash);
        const CTransaction& tx = it2->GetTx();
        assert(it2 != mapTx.end());
        assert(&tx == it->second);
    }

    assert(totalTxSize == checkTotal);
    assert(m_total_fee == check_total_fee);
    assert(innerUsage == cachedInnerUsage);
    assert(pinned_usage == m_pinned_usage);
    assert(check_asset_unlock_instances == m_asset_unlock_instances.size());
    assert(check_asset_unlock_indexes == m_asset_unlock_indexes.size());
    assert(check_pending_asset_unlock_amount == m_pending_asset_unlock_amount);
}

bool CTxMemPool::CompareDepthAndScore(const uint256& hasha, const uint256& hashb)
{
    /* Return `true` if hasha should be considered sooner than hashb. Namely when:
     *   a is not in the mempool, but b is
     *   both are in the mempool and a has fewer ancestors than b
     *   both are in the mempool and a has a higher score than b
     */
    LOCK(cs);
    indexed_transaction_set::const_iterator j = mapTx.find(hashb);
    if (j == mapTx.end()) return false;
    indexed_transaction_set::const_iterator i = mapTx.find(hasha);
    if (i == mapTx.end()) return true;
    uint64_t counta = i->GetCountWithAncestors();
    uint64_t countb = j->GetCountWithAncestors();
    if (counta == countb) {
        return CompareTxMemPoolEntryByScore()(*i, *j);
    }
    return counta < countb;
}

namespace {
class DepthAndScoreComparator
{
public:
    bool operator()(const CTxMemPool::indexed_transaction_set::const_iterator& a, const CTxMemPool::indexed_transaction_set::const_iterator& b)
    {
        uint64_t counta = a->GetCountWithAncestors();
        uint64_t countb = b->GetCountWithAncestors();
        if (counta == countb) {
            return CompareTxMemPoolEntryByScore()(*a, *b);
        }
        return counta < countb;
    }
};
} // namespace

std::vector<CTxMemPool::indexed_transaction_set::const_iterator> CTxMemPool::GetSortedDepthAndScore() const
{
    std::vector<indexed_transaction_set::const_iterator> iters;
    AssertLockHeld(cs);

    iters.reserve(mapTx.size());

    for (indexed_transaction_set::iterator mi = mapTx.begin(); mi != mapTx.end(); ++mi) {
        iters.push_back(mi);
    }
    std::sort(iters.begin(), iters.end(), DepthAndScoreComparator());
    return iters;
}

static TxMempoolInfo GetInfo(CTxMemPool::indexed_transaction_set::const_iterator it) {
    return TxMempoolInfo{it->GetSharedTx(), it->GetTime(), it->GetFee(), it->GetTxSize(), it->GetModifiedFee() - it->GetFee()};
}

std::vector<CTxMemPoolEntryRef> CTxMemPool::entryAll() const
{
    AssertLockHeld(cs);

    std::vector<CTxMemPoolEntryRef> ret;
    ret.reserve(mapTx.size());
    for (const auto& it : GetSortedDepthAndScore()) {
        ret.emplace_back(*it);
    }
    return ret;
}

std::vector<TxMempoolInfo> CTxMemPool::infoAll() const
{
    LOCK(cs);
    auto iters = GetSortedDepthAndScore();

    std::vector<TxMempoolInfo> ret;
    ret.reserve(mapTx.size());
    for (auto it : iters) {
        ret.push_back(GetInfo(it));
    }

    return ret;
}

const CTxMemPoolEntry* CTxMemPool::GetEntry(const uint256& txid) const
{
    AssertLockHeld(cs);
    const auto i = mapTx.find(txid);
    return i == mapTx.end() ? nullptr : &(*i);
}

CTransactionRef CTxMemPool::get(const uint256& hash) const
{
    LOCK(cs);
    indexed_transaction_set::const_iterator i = mapTx.find(hash);
    if (i == mapTx.end())
        return nullptr;
    return i->GetSharedTx();
}

TxMempoolInfo CTxMemPool::info(const uint256& hash) const
{
    LOCK(cs);
    indexed_transaction_set::const_iterator i = mapTx.find(hash);
    if (i == mapTx.end())
        return TxMempoolInfo();
    return GetInfo(i);
}

TxMempoolInfo CTxMemPool::info_for_relay(const uint256& hash, uint64_t last_sequence) const
{
    LOCK(cs);
    indexed_transaction_set::const_iterator i = mapTx.find(hash);
    if (i != mapTx.end() && i->GetSequence() < last_sequence) {
        return GetInfo(i);
    } else {
        return TxMempoolInfo();
    }
}

bool CTxMemPool::existsProviderTxCrossSchemeConflict(const CTransaction& tx) const
{
    LOCK(cs);

    // Probe both encodings of `pubkey` and report a conflict if any in-flight transaction other than
    // `self_protx`'s own already claims it. mapProTxBlsPubKeyHashes maps the scheme-sensitive key
    // hash to a transaction hash, not to a masternode, so resolving ownership means decoding the
    // conflicting transaction's payload.
    auto probe = [&](const CBLSLazyPublicKey& key, const uint256& self_protx) EXCLUSIVE_LOCKS_REQUIRED(cs) {
        AssertLockHeld(cs);
        const CBLSPublicKey& pubkey{key.Get()};
        if (!pubkey.IsValid()) return false;
        CBLSLazyPublicKey wrapped;
        wrapped.Set(pubkey);
        for (const BLSScheme scheme : {BLSScheme::Legacy, BLSScheme::Basic}) { // NOLINT(bls-legacy-scheme)
            auto it = mapProTxBlsPubKeyHashes.find(wrapped.GetHash(scheme));
            if (it == mapProTxBlsPubKeyHashes.end()) continue;
            auto txit = mapTx.find(it->second);
            if (txit == mapTx.end()) continue;
            if (txit->GetTx().GetHash() == tx.GetHash()) continue; // ourselves
            if (!self_protx.IsNull()) {
                // The same masternode's own in-flight registrar update is not a conflict.
                if (txit->GetTx().nType == TRANSACTION_PROVIDER_UPDATE_REGISTRAR) {
                    if (const auto other = GetTxPayload<CProUpRegTx>(txit->GetTx());
                        other && other->proTxHash == self_protx) {
                        continue;
                    }
                } else if (txit->GetTx().nType == TRANSACTION_PROVIDER_UPDATE_SHARED_REGISTRAR) {
                    if (const auto other = GetTxPayload<CProUpSharedRegTx>(txit->GetTx());
                        other && other->proTxHash == self_protx) {
                        continue;
                    }
                }
            }
            return true;
        }
        return false;
    };

    if (tx.nType == TRANSACTION_PROVIDER_REGISTER) {
        const auto opt_proTx = GetTxPayload<CProRegTx>(tx);
        if (!opt_proTx) return true; // can't decode payload == conflict, as elsewhere here
        return probe(opt_proTx->pubKeyOperator, uint256());
    }
    if (tx.nType == TRANSACTION_PROVIDER_UPDATE_REGISTRAR) {
        const auto opt_proTx = GetTxPayload<CProUpRegTx>(tx);
        if (!opt_proTx) return true;
        // Skipping same-key migrations here (unlike the consensus checks, which
        // probe them) is safe: a migration payload is basic-encoded, so any
        // in-flight claim of the same key under the SAME encoding is caught by
        // existsProviderTxConflict's map lookup, and an in-flight claim under the
        // encoding the masternode already holds in the list fails CheckSpecialTx
        // before reaching the mempool. Probing here would wrongly block updates
        // for one member of a pre-activation cross-scheme pair.
        if (auto dmn = DMNManager().GetListAtChainTip().GetMN(opt_proTx->proTxHash);
            dmn && opt_proTx->pubKeyOperator == dmn->pdmnState->pubKeyOperator) {
            return false;
        }
        return probe(opt_proTx->pubKeyOperator, opt_proTx->proTxHash);
    }
    if (tx.nType == TRANSACTION_PROVIDER_UPDATE_SHARED_REGISTRAR) {
        const auto opt_proTx = GetTxPayload<CProUpSharedRegTx>(tx);
        if (!opt_proTx) return true;
        // Same-key skip as the ordinary registrar path above: a no-op key carry-over cannot
        // create a new cross-scheme claim.
        if (auto dmn = DMNManager().GetListAtChainTip().GetMN(opt_proTx->proTxHash);
            dmn && opt_proTx->pubKeyOperator == dmn->pdmnState->pubKeyOperator) {
            return false;
        }
        return probe(opt_proTx->pubKeyOperator, opt_proTx->proTxHash);
    }
    return false;
}

template <typename Payload>
static std::optional<uint256> ProTxHashOf(const CTransaction& tx)
{
    const auto payload{GetTxPayload<Payload>(tx)};
    if (!payload) return std::nullopt;
    return payload->proTxHash;
}

/** The registered masternode a provider transaction is about, for the types that name one. */
static std::optional<uint256> ProviderUpdateTarget(const CTransaction& tx)
{
    switch (tx.nType) {
    case TRANSACTION_PROVIDER_UPDATE_SERVICE: return ProTxHashOf<CProUpServTx>(tx);
    case TRANSACTION_PROVIDER_UPDATE_REGISTRAR: return ProTxHashOf<CProUpRegTx>(tx);
    case TRANSACTION_PROVIDER_UPDATE_REVOKE: return ProTxHashOf<CProUpRevTx>(tx);
    case TRANSACTION_PROVIDER_UPDATE_SHARE: return ProTxHashOf<CProUpShareTx>(tx);
    case TRANSACTION_PROVIDER_UPDATE_SHARED_REGISTRAR: return ProTxHashOf<CProUpSharedRegTx>(tx);
    case TRANSACTION_PROVIDER_DISSOLVE: return ProTxHashOf<CProDisTx>(tx);
    case TRANSACTION_PROVIDER_UPDATE_PQ: return ProTxHashOf<CProUpPqTx>(tx);
    default: return std::nullopt;
    }
}

static bool SetsWithdrawalAddress(const CTransaction& tx)
{
    if (tx.nType != TRANSACTION_PROVIDER_UPDATE_PQ) return false;
    const auto payload{GetTxPayload<CProUpPqTx>(tx)};
    return payload && payload->withdrawalOp == static_cast<uint8_t>(pqmn::WithdrawalOp::SET);
}

//! Whose key signs a provider transaction, as far as the mempool orders them: 2 for a key of
//! the masternode's owner (its ECDSA or lattice owner key, its share owners, the move of its
//! collateral), 1 for its operator. The operator serves at the owner's pleasure, so what the
//! owner sends takes the place of what the operator sent and not the other way round.
static int ProviderAuthority(const CTransaction& tx)
{
    switch (tx.nType) {
    case TRANSACTION_PROVIDER_UPDATE_SERVICE:
    case TRANSACTION_PROVIDER_UPDATE_REVOKE:
        return 1;
    case TRANSACTION_PROVIDER_UPDATE_PQ: {
        const auto payload{GetTxPayload<CProUpPqTx>(tx)};
        return payload && payload->nAuth != CProUpPqTx::AUTH_OPERATOR ? 2 : 1;
    }
    default:
        return 2;
    }
}

CTxMemPool::PqmnConflicts CTxMemPool::GetPqmnConflicts(const CTransaction& tx) const
{
    AssertLockHeld(cs);
    PqmnConflicts result;
    const int authority{ProviderAuthority(tx)};
    bool fixed{false}; // a conflict that does not give way
    const auto conflict_with = [&](const uint256& txid) EXCLUSIVE_LOCKS_REQUIRED(cs) {
        const auto txit{mapTx.find(txid)};
        if (txit == mapTx.end() || txid == tx.GetHash()) return;
        if (ProviderAuthority(txit->GetTx()) >= authority) fixed = true;
        result.entries.insert(txit);
    };
    if (IsCollateralMove(tx)) {
        // The masternode a registration takes the collateral from leaves the list with it: what
        // waits for that masternode would follow it in a block and find none
        const auto tip_list{DMNManager().GetListAtChainTip()};
        for (const auto& in : tx.vin) {
            const auto dmn{tip_list.GetMNByCollateral(in.prevout)};
            if (!dmn) continue;
            for (auto its = mapProTxRefs.equal_range(dmn->proTxHash); its.first != its.second; ++its.first) {
                conflict_with(its.first->second);
            }
        }
    } else if (const auto target{ProviderUpdateTarget(tx)}) {
        // A ProUpPqTx changes which keys sign for a masternode. It is alone in the mempool for
        // its masternode, so that a block built from the mempool never has a transaction behind
        // it that was signed for the masternode as it was.
        const bool is_pq_update{tx.nType == TRANSACTION_PROVIDER_UPDATE_PQ};
        for (auto its = mapProTxRefs.equal_range(*target); its.first != its.second; ++its.first) {
            const auto txit{mapTx.find(its.first->second)};
            if (txit == mapTx.end()) continue;
            if (is_pq_update || txit->GetTx().nType == TRANSACTION_PROVIDER_UPDATE_PQ) conflict_with(its.first->second);
        }
        if (is_pq_update || !mapNextTx.empty()) {
            const auto dmn{DMNManager().GetListAtChainTip().GetMN(*target)};
            if (!dmn) {
                fixed = is_pq_update; // no validated ProTx to update
            } else {
                // A registration that replaces the masternode on its collateral, or takes the collateral
                if (is_pq_update && mapProTxCollaterals.count(dmn->collateralOutpoint)) fixed = true;
                const auto spender{mapNextTx.find(dmn->collateralOutpoint)};
                if (spender != mapNextTx.end() && (IsCollateralMove(*spender->second) || SetsWithdrawalAddress(tx))) {
                    fixed = true;
                }
            }
        }
    }
    if (!mapProTxWithdrawalClaims.empty() && std::ranges::any_of(tx.vin, [&](const CTxIn& in) EXCLUSIVE_LOCKS_REQUIRED(cs) {
            const auto claim{mapProTxWithdrawalClaims.find(in.prevout)};
            return claim != mapProTxWithdrawalClaims.end() && claim->second != tx.GetHash();
        })) {
        fixed = true;
    }
    result.conflict = fixed || !result.entries.empty();
    result.evictable = !fixed && !result.entries.empty();
    if (result.evictable) {
        // what gives way takes what was built on it with it
        setEntries with_descendants;
        for (const txiter& it : result.entries)
            CalculateDescendants(it, with_descendants);
        result.entries = std::move(with_descendants);
        for (const txiter& it : result.entries)
            result.fees += it->GetModifiedFee();
    }
    return result;
}

bool CTxMemPool::existsProviderTxConflict(const CTransaction &tx) const {
    LOCK(cs);

    auto hasKeyChangeInMempool = [&](const uint256& proTxHash) EXCLUSIVE_LOCKS_REQUIRED(cs) {
        AssertLockHeld(cs);
        for (auto its = mapProTxRefs.equal_range(proTxHash); its.first != its.second; ++its.first) {
            auto txit = mapTx.find(its.first->second);
            if (txit == mapTx.end()) {
                continue;
            }
            if (txit->isKeyChangeProTx) {
                return true;
            }
        }
        return false;
    };

    // Owner key IDs and Platform node IDs share one uniqueness namespace in the masternode list
    auto isOwnerOrPlatformNodeIDClaimed = [&](const uint160& id) EXCLUSIVE_LOCKS_REQUIRED(cs) {
        AssertLockHeld(cs);
        return mapProTxPubKeyIDs.count(CKeyID{id}) || mapProTxPlatformNodeIDs.count(id);
    };

    const uint256 tx_hash{tx.GetHash()};
    if (tx.nType == TRANSACTION_PROVIDER_REGISTER) {
        const auto opt_proTx = GetTxPayload<CProRegTx>(tx);
        if (!opt_proTx) {
            LogPrint(BCLog::MEMPOOL, "%s: ERROR: Invalid transaction payload, tx: %s\n", __func__, tx_hash.ToString());
            return true; // i.e. can't decode payload == conflict
        }
        auto& proTx = *opt_proTx;
        for (const auto& entry : proTx.netInfo->GetEntries()) {
            if (mapProTxAddresses.count(entry)) {
                return true;
            }
        }
        if (proTx.IsShared()) {
            // share owner keys occupy the same conflict namespace as keyIDOwner, in both
            // directions between pending shared and non-shared registrations
            for (const auto& share : proTx.shares) {
                if (isOwnerOrPlatformNodeIDClaimed(share.keyIDOwner)) {
                    return true;
                }
            }
            if (mapProTxBlsPubKeyHashes.count(proTx.OperatorKey().GetHash())) {
                return true;
            }
        } else if (isOwnerOrPlatformNodeIDClaimed(proTx.keyIDOwner) ||
                   mapProTxBlsPubKeyHashes.count(proTx.OperatorKey().GetHash())) {
            return true;
        }
        if (proTx.nType == MnType::Evo && !proTx.platformNodeID.IsNull() && isOwnerOrPlatformNodeIDClaimed(proTx.platformNodeID)) {
            return true;
        }
        if (!proTx.collateralOutpoint.hash.IsNull()) {
            if (mapProTxCollaterals.count(proTx.collateralOutpoint)) {
                // there is another ProRegTx that refers to the same collateral
                return true;
            }
            if (mapNextTx.count(proTx.collateralOutpoint)) {
                // there is another tx that spends the collateral
                return true;
            }
            // A replacement ProRegTx deletes the live MN backed by this collateral. Any
            // in-mempool update that still targets that MN's proTxHash would then fail
            // BuildNewListFromBlock with bad-protx-hash if both were mined in one block.
            if (auto dmn = DMNManager().GetListAtChainTip().GetMNReplacedByCollateral(proTx.collateralOutpoint)) {
                if (mapProTxRefs.find(dmn->proTxHash) != mapProTxRefs.end()) {
                    return true;
                }
            }
        }
        return false;
    } else if (tx.nType == TRANSACTION_PROVIDER_UPDATE_SERVICE) {
        const auto opt_proTx = GetTxPayload<CProUpServTx>(tx);
        if (!opt_proTx) {
            LogPrint(BCLog::MEMPOOL, "%s: ERROR: Invalid transaction payload, tx: %s\n", __func__, tx_hash.ToString());
            return true; // i.e. can't decode payload == conflict
        }
        for (const auto& entry : opt_proTx->netInfo->GetEntries()) {
            auto it = mapProTxAddresses.find(entry);
            if (it != mapProTxAddresses.end() && it->second != opt_proTx->proTxHash) {
                return true;
            }
        }
        if (opt_proTx->nType == MnType::Evo && !opt_proTx->platformNodeID.IsNull()) {
            auto it = mapProTxPlatformNodeIDs.find(opt_proTx->platformNodeID);
            if (it != mapProTxPlatformNodeIDs.end() && it->second != opt_proTx->proTxHash) {
                return true;
            }
            if (mapProTxPubKeyIDs.count(CKeyID{opt_proTx->platformNodeID})) {
                return true;
            }
        }
        // Conflict with a replacement ProRegTx that reuses this MN's external collateral.
        if (auto dmn = DMNManager().GetListAtChainTip().GetMN(opt_proTx->proTxHash)) {
            if (mapProTxCollaterals.count(dmn->collateralOutpoint)) {
                return true;
            }
        }
    } else if (tx.nType == TRANSACTION_PROVIDER_UPDATE_REGISTRAR) {
        const auto opt_proTx = GetTxPayload<CProUpRegTx>(tx);
        if (!opt_proTx) {
            LogPrint(BCLog::MEMPOOL, "%s: ERROR: Invalid transaction payload, tx: %s\n", __func__, tx_hash.ToString());
            return true; // i.e. can't decode payload == conflict
        }
        auto& proTx = *opt_proTx;

        // this method should only be called with validated ProTxs
        auto dmn = DMNManager().GetListAtChainTip().GetMN(proTx.proTxHash);
        if (!dmn) {
            LogPrint(BCLog::MEMPOOL, "%s: ERROR: Masternode is not in the list, proTxHash: %s\n", __func__, proTx.proTxHash.ToString());
            return true; // i.e. failed to find validated ProTx == conflict
        }
        // Conflict with a replacement ProRegTx that reuses this MN's external collateral.
        if (mapProTxCollaterals.count(dmn->collateralOutpoint)) {
            return true;
        }
        // only allow one operator key change in the mempool
        if (dmn->pdmnState->pubKeyOperator != proTx.pubKeyOperator) {
            if (hasKeyChangeInMempool(proTx.proTxHash)) {
                return true;
            }
        }

        auto it = mapProTxBlsPubKeyHashes.find(proTx.OperatorKey().GetHash());
        return it != mapProTxBlsPubKeyHashes.end() && it->second != proTx.proTxHash;
    } else if (tx.nType == TRANSACTION_PROVIDER_UPDATE_REVOKE) {
        const auto opt_proTx = GetTxPayload<CProUpRevTx>(tx);
        if (!opt_proTx) {
            LogPrint(BCLog::MEMPOOL, "%s: ERROR: Invalid transaction payload, tx: %s\n", __func__, tx_hash.ToString());
            return true; // i.e. can't decode payload == conflict
        }
        auto& proTx = *opt_proTx;
        // this method should only be called with validated ProTxs
        auto dmn = DMNManager().GetListAtChainTip().GetMN(proTx.proTxHash);
        if (!dmn) {
            LogPrint(BCLog::MEMPOOL, "%s: ERROR: Masternode is not in the list, proTxHash: %s\n", __func__, proTx.proTxHash.ToString());
            return true; // i.e. failed to find validated ProTx == conflict
        }
        // Conflict with a replacement ProRegTx that reuses this MN's external collateral.
        if (mapProTxCollaterals.count(dmn->collateralOutpoint)) {
            return true;
        }
        // only allow one operator key change in the mempool
        if (dmn->pdmnState->pubKeyOperator.Get() != CBLSPublicKey()) {
            if (hasKeyChangeInMempool(proTx.proTxHash)) {
                return true;
            }
        }
    } else if (tx.nType == TRANSACTION_PROVIDER_UPDATE_SHARED_REGISTRAR) {
        const auto opt_proTx = GetTxPayload<CProUpSharedRegTx>(tx);
        if (!opt_proTx) {
            LogPrint(BCLog::MEMPOOL, "%s: ERROR: Invalid transaction payload, tx: %s\n", __func__, tx_hash.ToString());
            return true; // i.e. can't decode payload == conflict
        }
        auto& proTx = *opt_proTx;

        // this method should only be called with validated ProTxs
        auto dmn = DMNManager().GetListAtChainTip().GetMN(proTx.proTxHash);
        if (!dmn) {
            LogPrint(BCLog::MEMPOOL, "%s: ERROR: Masternode is not in the list, proTxHash: %s\n", __func__, proTx.proTxHash.ToString());
            return true; // i.e. failed to find validated ProTx == conflict
        }
        // only allow one operator key change in the mempool
        if (dmn->pdmnState->pubKeyOperator != proTx.pubKeyOperator) {
            if (hasKeyChangeInMempool(proTx.proTxHash)) {
                return true;
            }
        }

        // A pending share reward update could move a share script onto the new voting key, a
        // combination block validation rejects in any order. Check each pending update
        // independently, not a composed table: every subset of a pairwise-safe set is then valid
        // in every block order, so an honest miner never assembles the forbidden pair.
        const CTxDestination voting_dest{PKHash(proTx.keyIDVoting)};
        for (auto its = mapProTxRefs.equal_range(proTx.proTxHash); its.first != its.second; ++its.first) {
            auto txit = mapTx.find(its.first->second);
            if (txit == mapTx.end() || txit->GetTx().nType != TRANSACTION_PROVIDER_UPDATE_SHARE) {
                continue;
            }
            const auto other = GetTxPayload<CProUpShareTx>(txit->GetTx());
            if (!other) {
                continue;
            }
            if (CTxDestination dest; ExtractDestination(other->scriptReward, dest) && dest == voting_dest) {
                return true;
            }
        }

        auto it = mapProTxBlsPubKeyHashes.find(proTx.OperatorKey().GetHash());
        return it != mapProTxBlsPubKeyHashes.end() && it->second != proTx.proTxHash;
    } else if (tx.nType == TRANSACTION_PROVIDER_UPDATE_SHARE) {
        const auto opt_proTx = GetTxPayload<CProUpShareTx>(tx);
        if (!opt_proTx) {
            LogPrint(BCLog::MEMPOOL, "%s: ERROR: Invalid transaction payload, tx: %s\n", __func__, tx_hash.ToString());
            return true; // i.e. can't decode payload == conflict
        }
        auto& proTx = *opt_proTx;

        // this method should only be called with validated ProTxs
        auto dmn = DMNManager().GetListAtChainTip().GetMN(proTx.proTxHash);
        if (!dmn) {
            LogPrint(BCLog::MEMPOOL, "%s: ERROR: Masternode is not in the list, proTxHash: %s\n", __func__, proTx.proTxHash.ToString());
            return true; // i.e. failed to find validated ProTx == conflict
        }
        // The mirror image of the check above: a pending shared registrar update could move the
        // voting key onto this update's new reward script.
        if (CTxDestination dest; ExtractDestination(proTx.scriptReward, dest)) {
            for (auto its = mapProTxRefs.equal_range(proTx.proTxHash); its.first != its.second; ++its.first) {
                auto txit = mapTx.find(its.first->second);
                if (txit == mapTx.end() || txit->GetTx().nType != TRANSACTION_PROVIDER_UPDATE_SHARED_REGISTRAR) {
                    continue;
                }
                if (const auto other = GetTxPayload<CProUpSharedRegTx>(txit->GetTx());
                    other && dest == CTxDestination(PKHash(other->keyIDVoting))) {
                    return true;
                }
            }
        }
    }
    return false;
}

void CTxMemPool::PrioritiseTransaction(const uint256& hash, const CAmount& nFeeDelta)
{
    {
        LOCK(cs);
        CAmount &delta = mapDeltas[hash];
        delta = SaturatingAdd(delta, nFeeDelta);
        txiter it = mapTx.find(hash);
        if (it != mapTx.end()) {
            mapTx.modify(it, [&nFeeDelta](CTxMemPoolEntry& e) { e.UpdateModifiedFee(nFeeDelta); });
            // Now update all ancestors' modified fees with descendants
            auto ancestors{AssumeCalculateMemPoolAncestors(__func__, *it, Limits::NoLimits(), /*fSearchForParents=*/false)};
            for (txiter ancestorIt : ancestors) {
                mapTx.modify(ancestorIt, [=](CTxMemPoolEntry& e){ e.UpdateDescendantState(0, nFeeDelta, 0);});
            }
            // Now update all descendants' modified fees with ancestors
            setEntries setDescendants;
            CalculateDescendants(it, setDescendants);
            setDescendants.erase(it);
            for (txiter descendantIt : setDescendants) {
                mapTx.modify(descendantIt, [=](CTxMemPoolEntry& e){ e.UpdateAncestorState(0, nFeeDelta, 0, 0); });
            }
            ++nTransactionsUpdated;
        }
        if (delta == 0) {
            mapDeltas.erase(hash);
            LogPrint(BCLog::MEMPOOL, "PrioritiseTransaction: %s (%sin mempool) delta cleared\n", hash.ToString(), it == mapTx.end() ? "not " : "");
        } else {
            LogPrint(BCLog::MEMPOOL, "PrioritiseTransaction: %s (%sin mempool) fee += %s, new delta=%s\n",
                     hash.ToString(),
                     it == mapTx.end() ? "not " : "",
                     FormatMoney(nFeeDelta),
                     FormatMoney(delta));
        }
    }
}

void CTxMemPool::ApplyDelta(const uint256& hash, CAmount &nFeeDelta) const
{
    AssertLockHeld(cs);
    std::map<uint256, CAmount>::const_iterator pos = mapDeltas.find(hash);
    if (pos == mapDeltas.end())
        return;
    const CAmount &delta = pos->second;
    nFeeDelta += delta;
}

void CTxMemPool::ClearPrioritisation(const uint256& hash)
{
    AssertLockHeld(cs);
    mapDeltas.erase(hash);
}

std::vector<CTxMemPool::delta_info> CTxMemPool::GetPrioritisedTransactions() const
{
    AssertLockNotHeld(cs);
    LOCK(cs);
    std::vector<delta_info> result;
    result.reserve(mapDeltas.size());
    for (const auto& [txid, delta] : mapDeltas) {
        const auto iter{mapTx.find(txid)};
        const bool in_mempool{iter != mapTx.end()};
        std::optional<CAmount> modified_fee;
        if (in_mempool) modified_fee = iter->GetModifiedFee();
        result.emplace_back(delta_info{in_mempool, delta, modified_fee, txid});
    }
    return result;
}

const CTransaction* CTxMemPool::GetConflictTx(const COutPoint& prevout) const
{
    const auto it = mapNextTx.find(prevout);
    return it == mapNextTx.end() ? nullptr : it->second;
}

std::optional<CTxMemPool::txiter> CTxMemPool::GetIter(const uint256& txid) const
{
    auto it = mapTx.find(txid);
    if (it != mapTx.end()) return it;
    return std::nullopt;
}

CTxMemPool::setEntries CTxMemPool::GetIterSet(const std::set<uint256>& hashes) const
{
    CTxMemPool::setEntries ret;
    for (const auto& h : hashes) {
        const auto mi = GetIter(h);
        if (mi) ret.insert(*mi);
    }
    return ret;
}

std::vector<CTxMemPool::txiter> CTxMemPool::GetIterVec(const std::vector<uint256>& txids) const
{
    AssertLockHeld(cs);
    std::vector<txiter> ret;
    ret.reserve(txids.size());
    for (const auto& txid : txids) {
        const auto it{GetIter(txid)};
        if (!it) return {};
        ret.push_back(*it);
    }
    return ret;
}

bool CTxMemPool::HasNoInputsOf(const CTransaction &tx) const
{
    for (unsigned int i = 0; i < tx.vin.size(); i++)
        if (exists(tx.vin[i].prevout.hash))
            return false;
    return true;
}

CCoinsViewMemPool::CCoinsViewMemPool(CCoinsView* baseIn, const CTxMemPool& mempoolIn) : CCoinsViewBacked(baseIn), mempool(mempoolIn) { }

bool CCoinsViewMemPool::GetCoin(const COutPoint &outpoint, Coin &coin) const {
    // Check to see if the inputs are made available by another tx in the package.
    // These Coins would not be available in the underlying CoinsView.
    if (auto it = m_temp_added.find(outpoint); it != m_temp_added.end()) {
        coin = it->second;
        return true;
    }

    // If an entry in the mempool exists, always return that one, as it's guaranteed to never
    // conflict with the underlying cache, and it cannot have pruned entries (as it contains full)
    // transactions. First checking the underlying cache risks returning a pruned entry instead.
    CTransactionRef ptx = mempool.get(outpoint.hash);
    if (ptx) {
        if (outpoint.n < ptx->vout.size()) {
            coin = Coin(ptx->vout[outpoint.n], MEMPOOL_HEIGHT, false);
            m_non_base_coins.emplace(outpoint);
            return true;
        } else {
            return false;
        }
    }
    return base->GetCoin(outpoint, coin);
}

void CCoinsViewMemPool::PackageAddTransaction(const CTransactionRef& tx)
{
    for (unsigned int n = 0; n < tx->vout.size(); ++n) {
        m_temp_added.emplace(COutPoint(tx->GetHash(), n), Coin(tx->vout[n], MEMPOOL_HEIGHT, false));
        m_non_base_coins.emplace(tx->GetHash(), n);
    }
}
void CCoinsViewMemPool::Reset()
{
    m_temp_added.clear();
    m_non_base_coins.clear();
}

size_t CTxMemPool::DynamicMemoryUsage() const {
    LOCK(cs);
    // Estimate the overhead of mapTx to be 12 pointers + an allocation, as no exact formula for boost::multi_index_contained is implemented.
    return memusage::MallocUsage(sizeof(CTxMemPoolEntry) + 12 * sizeof(void*)) * mapTx.size() + memusage::DynamicUsage(mapNextTx) + memusage::DynamicUsage(mapDeltas) + memusage::DynamicUsage(txns_randomized) + cachedInnerUsage;
}

void CTxMemPool::RemoveUnbroadcastTx(const uint256& txid, const bool unchecked) {
    LOCK(cs);

    if (m_unbroadcast_txids.erase(txid))
    {
        LogPrint(BCLog::MEMPOOL, "Removed %i from set of unbroadcast txns%s\n", txid.GetHex(), (unchecked ? " before confirmation that txn was sent out" : ""));
    }
}

void CTxMemPool::RemoveStaged(setEntries &stage, bool updateDescendants, MemPoolRemovalReason reason) {
    AssertLockHeld(cs);
    UpdateForRemoveFromMempool(stage, updateDescendants);
    for (txiter it : stage) {
        removeUnchecked(it, reason);
    }
}

size_t CTxMemPool::EntryUsage(const CTxMemPoolEntry& entry) const
{
    AssertLockHeld(cs);
    return memusage::MallocUsage(sizeof(CTxMemPoolEntry) + 12 * sizeof(void*)) + entry.DynamicMemoryUsage() +
           entry.GetTx().vin.size() * memusage::IncrementalDynamicUsage(mapNextTx) +
           sizeof(decltype(txns_randomized)::value_type);
}

void CTxMemPool::Pin(txiter it)
{
    AssertLockHeld(cs);
    if (it->IsInstantSendPinned()) return;
    mapTx.modify(it, [](CTxMemPoolEntry& e) { e.PinForInstantSend(); });
    m_pinned_usage += EntryUsage(*it);
}

CFeeRate CTxMemPool::GetInstantSendMinFee() const
{
    AssertLockHeld(cs);
    const uint64_t multiplier{GetLockFeeMultiplier(m_pinned_usage, m_lock_fee_start_bytes, m_lock_fee_step_bytes)};
    // Coin age discounts the fee of a relayed transaction down to this rate, and it is locked like any other
    return CFeeRate{CoinAgeRelayFeeRate().GetFeePerK() * static_cast<CAmount>(multiplier)};
}

void CTxMemPool::PinInstantSendLocked(const uint256& txid)
{
    AssertLockHeld(cs);
    if (const txiter it{mapTx.find(txid)}; it != mapTx.end()) Pin(it);
}

void CTxMemPool::UnpinInstantSend(const std::vector<uint256>& txids)
{
    AssertLockHeld(cs);
    setEntries entries;
    for (const auto& txid : txids) {
        const auto it{GetIter(txid)};
        if (!it) continue;
        entries.insert(*it);
        const auto ancestors{AssumeCalculateMemPoolAncestors(__func__, **it, Limits::NoLimits(), /*fSearchForParents=*/false)};
        entries.insert(ancestors.begin(), ancestors.end());
    }
    for (const txiter& entry : entries) {
        if (!entry->IsInstantSendPinned()) continue;
        setEntries descendants;
        CalculateDescendants(entry, descendants);
        if (std::ranges::any_of(descendants, [&](const txiter& d) {
                const uint256& hash{d->GetTx().GetHash()};
                return m_isman.IsLocked(hash) || m_isman.IsWaitingForTx(hash);
            })) {
            continue;
        }
        m_pinned_usage -= EntryUsage(*entry);
        mapTx.modify(entry, [](CTxMemPoolEntry& e) { e.UnpinForInstantSend(); });
    }
}

int CTxMemPool::Expire(std::chrono::seconds time)
{
    AssertLockHeld(cs);
    indexed_transaction_set::index<entry_time>::type::iterator it = mapTx.get<entry_time>().begin();
    setEntries toremove;
    while (it != mapTx.get<entry_time>().end() && it->GetTime() < time) {
        // locked txes, and the txes they depend on, do not expire until mined and have sufficient confirmations
        setEntries descendants;
        CalculateDescendants(mapTx.project<0>(it), descendants);
        if (std::ranges::any_of(descendants, [](txiter entry) { return entry->IsInstantSendPinned(); })) {
            it++;
            continue;
        }
        toremove.insert(mapTx.project<0>(it));
        it++;
    }
    setEntries stage;
    for (txiter removeit : toremove) {
        CalculateDescendants(removeit, stage);
    }
    RemoveStaged(stage, false, MemPoolRemovalReason::EXPIRY);
    return stage.size();
}

void CTxMemPool::addUnchecked(const CTxMemPoolEntry &entry)
{
    auto ancestors{AssumeCalculateMemPoolAncestors(__func__, entry, Limits::NoLimits())};
    return addUnchecked(entry, ancestors);
}

void CTxMemPool::UpdateChild(txiter entry, txiter child, bool add)
{
    AssertLockHeld(cs);
    CTxMemPoolEntry::Children s;
    if (add && entry->GetMemPoolChildren().insert(*child).second) {
        cachedInnerUsage += memusage::IncrementalDynamicUsage(s);
    } else if (!add && entry->GetMemPoolChildren().erase(*child)) {
        cachedInnerUsage -= memusage::IncrementalDynamicUsage(s);
    }
}

void CTxMemPool::UpdateParent(txiter entry, txiter parent, bool add)
{
    AssertLockHeld(cs);
    CTxMemPoolEntry::Parents s;
    if (add && entry->GetMemPoolParents().insert(*parent).second) {
        cachedInnerUsage += memusage::IncrementalDynamicUsage(s);
    } else if (!add && entry->GetMemPoolParents().erase(*parent)) {
        cachedInnerUsage -= memusage::IncrementalDynamicUsage(s);
    }
}

CFeeRate CTxMemPool::GetMinFee(size_t sizelimit) const {
    LOCK(cs);
    if (!blockSinceLastRollingFeeBump || rollingMinimumFeeRate == 0)
        return CFeeRate(llround(rollingMinimumFeeRate));

    int64_t time = GetTime();
    if (time > lastRollingFeeUpdate + 10) {
        double halflife = ROLLING_FEE_HALFLIFE;
        if (DynamicMemoryUsage() < sizelimit / 4)
            halflife /= 4;
        else if (DynamicMemoryUsage() < sizelimit / 2)
            halflife /= 2;

        rollingMinimumFeeRate = rollingMinimumFeeRate / pow(2.0, (time - lastRollingFeeUpdate) / halflife);
        lastRollingFeeUpdate = time;

        if (rollingMinimumFeeRate < (double)m_incremental_relay_feerate.GetFeePerK() / 2) {
            rollingMinimumFeeRate = 0;
            return CFeeRate(0);
        }
    }
    return std::max(CFeeRate(llround(rollingMinimumFeeRate)), m_incremental_relay_feerate);
}

void CTxMemPool::trackPackageRemoved(const CFeeRate& rate) {
    AssertLockHeld(cs);
    if (rate.GetFeePerK() > rollingMinimumFeeRate) {
        rollingMinimumFeeRate = rate.GetFeePerK();
        blockSinceLastRollingFeeBump = false;
    }
}

void CTxMemPool::TrimToSize(size_t sizelimit, std::vector<COutPoint>* pvNoSpendsRemaining) {
    AssertLockHeld(cs);

    unsigned nTxnRemoved = 0;
    CFeeRate maxFeeRateRemoved(0);
    while (!mapTx.empty() && DynamicMemoryUsage() > sizelimit) {
        indexed_transaction_set::index<descendant_score>::type::iterator it = mapTx.get<descendant_score>().begin();

        // Pinned entries sort last: once one is reached, nothing that may be evicted is left
        if (it->IsInstantSendPinned()) break;
        setEntries stage;
        CalculateDescendants(mapTx.project<0>(it), stage);
        if (std::ranges::any_of(stage, [](txiter entry) { return entry->IsInstantSendPinned(); })) {
            // Evicting an entry takes its descendants along, so it stays with the pinned one
            Pin(mapTx.project<0>(it));
            continue;
        }

        // We set the new mempool min fee to the feerate of the removed set, plus the
        // "minimum reasonable fee rate" (ie some value under which we consider txn
        // to have 0 fee). This way, we don't allow txn to enter mempool with feerate
        // equal to txn which were removed with no block in between.
        CFeeRate removed(it->GetModFeesWithDescendants(), it->GetSizeWithDescendants());
        removed += m_incremental_relay_feerate;
        trackPackageRemoved(removed);
        maxFeeRateRemoved = std::max(maxFeeRateRemoved, removed);

        nTxnRemoved += stage.size();

        std::vector<CTransaction> txn;
        if (pvNoSpendsRemaining) {
            txn.reserve(stage.size());
            for (txiter iter : stage)
                txn.push_back(iter->GetTx());
        }
        RemoveStaged(stage, false, MemPoolRemovalReason::SIZELIMIT);
        if (pvNoSpendsRemaining) {
            for (const CTransaction& tx : txn) {
                for (const CTxIn& txin : tx.vin) {
                    if (exists(txin.prevout.hash)) continue;
                    pvNoSpendsRemaining->push_back(txin.prevout);
                }
            }
        }
    }

    if (maxFeeRateRemoved > CFeeRate(0)) {
        LogPrint(BCLog::MEMPOOL, "Removed %u txn, rolling minimum fee bumped to %s\n", nTxnRemoved, maxFeeRateRemoved.ToString());
    }
}

uint64_t CTxMemPool::CalculateDescendantMaximum(txiter entry) const {
    // find parent with highest descendant count
    std::vector<txiter> candidates;
    setEntries counted;
    candidates.push_back(entry);
    uint64_t maximum = 0;
    while (candidates.size()) {
        txiter candidate = candidates.back();
        candidates.pop_back();
        if (!counted.insert(candidate).second) continue;
        const CTxMemPoolEntry::Parents& parents = candidate->GetMemPoolParentsConst();
        if (parents.size() == 0) {
            maximum = std::max(maximum, candidate->GetCountWithDescendants());
        } else {
            for (const CTxMemPoolEntry& i : parents) {
                candidates.push_back(mapTx.iterator_to(i));
            }
        }
    }
    return maximum;
}

void CTxMemPool::GetTransactionAncestry(const uint256& txid, size_t& ancestors, size_t& descendants, size_t* const ancestorsize, CAmount* const ancestorfees) const {
    LOCK(cs);
    auto it = mapTx.find(txid);
    ancestors = descendants = 0;
    if (it != mapTx.end()) {
        ancestors = it->GetCountWithAncestors();
        if (ancestorsize) *ancestorsize = it->GetSizeWithAncestors();
        if (ancestorfees) *ancestorfees = it->GetModFeesWithAncestors();
        descendants = CalculateDescendantMaximum(it);
    }
}

bool CTxMemPool::GetLoadTried() const
{
    LOCK(cs);
    return m_load_tried;
}

void CTxMemPool::SetLoadTried(bool load_tried)
{
    LOCK(cs);
    m_load_tried = load_tried;
}

std::vector<CTxMemPool::txiter> CTxMemPool::GatherClusters(const std::vector<uint256>& txids) const
{
    AssertLockHeld(cs);
    std::vector<txiter> clustered_txs{GetIterVec(txids)};
    // Use epoch: visiting an entry means we have added it to the clustered_txs vector. It does not
    // necessarily mean the entry has been processed.
    WITH_FRESH_EPOCH(m_epoch);
    for (const auto& it : clustered_txs) {
        visited(it);
    }
    // i = index of where the list of entries to process starts
    for (size_t i{0}; i < clustered_txs.size(); ++i) {
        // DoS protection: if there are 500 or more entries to process, just quit.
        if (clustered_txs.size() > 500) return {};
        const txiter& tx_iter = clustered_txs.at(i);
        for (const auto& entries : {tx_iter->GetMemPoolParentsConst(), tx_iter->GetMemPoolChildrenConst()}) {
            for (const CTxMemPoolEntry& entry : entries) {
                const auto entry_it = mapTx.iterator_to(entry);
                if (!visited(entry_it)) {
                    clustered_txs.push_back(entry_it);
                }
            }
        }
    }
    return clustered_txs;
}
