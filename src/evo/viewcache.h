// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_EVO_VIEWCACHE_H
#define BITCOIN_EVO_VIEWCACHE_H

#include <evo/evodb.h>
#include <evo/snapshot_types.h>
#include <tinyformat.h>

#include <cstdint>
#include <functional>
#include <map>
#include <optional>
#include <tuple>
#include <utility>

/** A cache of Evo-derived state, partitioned by Evo view so that state derived
 *  under one view is never served to another. A retired snapshot generation's
 *  partitions are dropped at the next lookup, and every partition when a
 *  generation is promoted into NORMAL. Callers resolve the view
 *  once per operation, before its first Evo read. Not thread-safe: guard it
 *  with the owner's lock.
 *
 *  A view overtaken by a switch of the default identity (CEvoDB::IsOvertaken)
 *  gets a scratch partition: lookups miss and what is stored in it is
 *  dropped. So take the partition a value is stored in after the reads the
 *  value derives from, never before them: a value whose reads straddled the
 *  switch then never reaches the partition of the view it was resolved under.
 *  An erase through an overtaken view is dropped too, so invalidate through a
 *  view no switch overtakes: a transaction's, or one named with ViewFor().
 *
 *  For() may drop every partition, so a reference it returned is valid only
 *  until the next For() on the same cache: never hold one across another
 *  For() call, and hand out shared_ptr partitions when a reference must
 *  outlive the owner's lock. `make` may run under CEvoDB::cs, so it must not
 *  call into the CEvoDB. */
template <typename T>
class EvoViewCache
{
public:
    explicit EvoViewCache(std::function<T()> make = [] { return T{}; }) :
        m_make{std::move(make)}
    {
    }

    //! Restrict the cache to views of `owner`.
    void SetOwner(const CEvoDB& owner) { m_owner = &owner; }

    //! The partition of `view`, which must be a live view of the owner's
    //! CEvoDB: a retired snapshot generation or another CEvoDB's view raises
    //! EvoViewBindingError before any partition is touched. An overtaken view
    //! gets an empty scratch partition.
    T& For(const EvoViewToken& view)
    {
        if (view.db == nullptr || (m_owner != nullptr && view.db != m_owner)) {
            throw EvoViewBindingError("Evo view cache: view of another EvoDB");
        }
        // The partitions are checked against the epoch, and the partition of
        // `view` found, while its generation is held live; dropped partitions
        // are destroyed after CEvoDB::cs is released.
        std::map<Key, T> dropped;
        T* part{nullptr};
        const bool live{view.db->WithLiveView(view, [&](uint64_t epoch, uint32_t live_generation, bool overtaken) {
            if (epoch > m_epoch) {
                dropped.swap(m_parts);
                m_epoch = epoch;
            }
            for (auto it{m_parts.begin()}; it != m_parts.end();) {
                const auto& [db, identity, generation] = it->first;
                if (db == view.db && identity == EvoDbIdentity::SNAPSHOT && generation != live_generation) {
                    dropped.insert(m_parts.extract(it++));
                } else {
                    ++it;
                }
            }
            if (overtaken) return;
            const Key key{view.db, view.identity, view.generation};
            auto it{m_parts.find(key)};
            if (it == m_parts.end()) it = m_parts.emplace(key, m_make()).first;
            part = &it->second;
        })};
        if (!live) {
            throw EvoViewBindingError(strprintf("Evo view cache: snapshot generation %u is retired", view.generation));
        }
        if (part == nullptr) return m_overtaken.emplace(m_make());
        m_overtaken.reset();
        return *part;
    }

    template <typename F>
    void ForEach(F&& f)
    {
        for (auto& [_, part] : m_parts)
            f(part);
    }

    void Clear()
    {
        m_parts.clear();
        m_overtaken.reset();
    }

private:
    using Key = std::tuple<const CEvoDB*, EvoDbIdentity, uint32_t>;

    std::function<T()> m_make;
    const CEvoDB* m_owner{nullptr};
    std::map<Key, T> m_parts;
    std::optional<T> m_overtaken;
    uint64_t m_epoch{CEvoDB::ViewCacheEpoch()};
};

#endif // BITCOIN_EVO_VIEWCACHE_H
