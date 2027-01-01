// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <pqmn/keys.h>

#include <hash.h>
#include <serialize.h>
#include <span.h>
#include <uint256.h>

namespace pqmn {

std::string_view MnKeyRoleName(MnKeyRole role)
{
    switch (role) {
    case MnKeyRole::OWNER:
        return "owner";
    case MnKeyRole::VOTING:
        return "voting";
    case MnKeyRole::OPERATOR:
        return "operator";
    }
    return "unknown";
}

uint256 ComputeMnKeyId(uint8_t algorithm_id, Span<const uint8_t> public_key)
{
    HashWriter hw{};
    hw << algorithm_id;
    WriteCompactSize(hw, public_key.size());
    hw.write(AsBytes(public_key));
    return hw.GetHash();
}

bool AreMnKeyEntriesWellFormed(const std::vector<MnKeyEntry>& keys)
{
    uint8_t last_role{0};
    for (const MnKeyEntry& entry : keys) {
        if (!entry.IsWellFormed() || entry.role <= last_role) return false;
        last_role = entry.role;
    }
    return true;
}

} // namespace pqmn
