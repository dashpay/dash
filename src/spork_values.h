// Copyright (c) 2014-2026 The Dash Core developers
// Distributed under the MIT/X11 software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_SPORK_VALUES_H
#define BITCOIN_SPORK_VALUES_H

#include <util/time.h>

#include <array>
#include <chrono>
#include <optional>
#include <stdint.h>
#include <string_view>

/*
    Don't ever reuse these IDs for other sporks
    - This would result in old clients getting confused about which spork is for what
*/
enum SporkId : int32_t {
    SPORK_2_INSTANTSEND_ENABLED                            = 10001,
    SPORK_17_QUORUM_DKG_ENABLED                            = 10016,
    SPORK_19_CHAINLOCKS_ENABLED                            = 10018,
    SPORK_21_QUORUM_ALL_CONNECTED                          = 10020,
    SPORK_23_QUORUM_POSE                                   = 10022,
    // SPORK_24_DEPRECATED = 10023,

    SPORK_INVALID                                          = -1,
};

using SporkValue = int64_t;
struct CSporkDef
{
    SporkId sporkId{SPORK_INVALID};
    SporkValue defaultValue{0};
    std::string_view name;
};

// Default values used on test chains (testnet, devnet, regtest) when no signed
// spork message has been received. Mainnet ignores these defaults and hardcodes
// all spork values, see GetDefaultSporkValue().
#define MAKE_SPORK_DEF(name, defaultValue) CSporkDef{name, defaultValue, #name}
[[maybe_unused]] static constexpr std::array<CSporkDef, 5> sporkDefs = {
    MAKE_SPORK_DEF(SPORK_2_INSTANTSEND_ENABLED,            4070908800ULL), // OFF
    MAKE_SPORK_DEF(SPORK_17_QUORUM_DKG_ENABLED,            4070908800ULL), // OFF
    MAKE_SPORK_DEF(SPORK_19_CHAINLOCKS_ENABLED,            4070908800ULL), // OFF
    MAKE_SPORK_DEF(SPORK_21_QUORUM_ALL_CONNECTED,          4070908800ULL), // OFF
    MAKE_SPORK_DEF(SPORK_23_QUORUM_POSE,                   4070908800ULL), // OFF
};
#undef MAKE_SPORK_DEF

/** The value of a spork that no signed spork message has set: hardcoded on mainnet, where sporks are not used
 *  (SPORK_21_QUORUM_ALL_CONNECTED = 1, all others = 0 / active), and the default from sporkDefs on test chains.
 *  Returns nullopt for an unknown spork on a test chain. */
inline std::optional<SporkValue> GetDefaultSporkValue(SporkId spork_id, bool is_test_chain)
{
    if (!is_test_chain) {
        switch (spork_id) {
        case SPORK_21_QUORUM_ALL_CONNECTED:
            return 1;
        default:
            return 0;
        }
    }
    for (const auto& spork_def : sporkDefs) {
        if (spork_def.sporkId == spork_id) return spork_def.defaultValue;
    }
    return std::nullopt;
}

/** Whether a time-based spork value is active, i.e. its activation time has passed */
inline bool IsSporkValueActive(SporkValue value)
{
    const NodeSeconds activation_time{std::chrono::seconds{value}};
    const auto now{std::chrono::time_point_cast<std::chrono::seconds>(NodeClock::now())};
    return activation_time < now;
}

/** Read access to the spork values. Sporks are a network setting kept by the node (CSporkManager); kernel code only
 *  reads them through this interface. */
class SporkReader
{
public:
    virtual ~SporkReader() = default;

    /** Whether a time-based spork is active. For non-timestamp integer sporks, inspect GetSporkValue() instead. */
    virtual bool IsSporkActive(SporkId spork_id) const = 0;
    virtual SporkValue GetSporkValue(SporkId spork_id) const = 0;
};

/** The spork values a node uses before any signed spork message arrives, for tools without a network such as
 *  dash-chainstate */
class DefaultSporks final : public SporkReader
{
private:
    const bool m_is_test_chain;

public:
    explicit DefaultSporks(bool is_test_chain) :
        m_is_test_chain{is_test_chain}
    {
    }

    bool IsSporkActive(SporkId spork_id) const override { return IsSporkValueActive(GetSporkValue(spork_id)); }
    SporkValue GetSporkValue(SporkId spork_id) const override
    {
        return GetDefaultSporkValue(spork_id, m_is_test_chain).value_or(-1);
    }
};

#endif // BITCOIN_SPORK_VALUES_H
