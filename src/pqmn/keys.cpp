// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <pqmn/keys.h>

#include <hash.h>
#include <serialize.h>
#include <span.h>
#include <uint256.h>

namespace pqmn {

uint256 KeyId(uint8_t algorithm_id, Span<const uint8_t> public_key)
{
    HashWriter hw{};
    hw << algorithm_id;
    WriteCompactSize(hw, public_key.size());
    hw.write(AsBytes(public_key));
    return hw.GetHash();
}

bool AreKeyEntriesWellFormed(const std::vector<CKeyEntry>& keys)
{
    uint8_t last_role{0};
    for (const CKeyEntry& entry : keys) {
        if (!entry.IsWellFormed() || entry.role <= last_role) return false;
        last_role = entry.role;
    }
    return true;
}

std::optional<Role> RoleFromName(std::string_view name)
{
    if (name == "owner") return Role::OWNER;
    if (name == "voting") return Role::VOTING;
    if (name == "operator") return Role::OPERATOR;
    return std::nullopt;
}

std::optional<uint256> KeyId(Role role, Span<const uint8_t> public_key)
{
    if (!IsValidRole(static_cast<uint8_t>(role))) return std::nullopt;
    return KeyId(ALGORITHM_ID_ML_DSA_65, public_key);
}

const CKeyEntry* FindKeyEntry(const std::vector<CKeyEntry>& keys, Role role)
{
    for (const auto& entry : keys) {
        if (entry.role == static_cast<uint8_t>(role)) return &entry;
    }
    return nullptr;
}

bool CMnState::SetKeyId(Role role, const uint256& key_id, int32_t height)
{
    switch (role) {
    case Role::OWNER:
        ownerKeyId = key_id;
        return true;
    case Role::VOTING:
        votingKeyId = key_id;
        return true;
    case Role::OPERATOR:
        operatorKeyId = key_id;
        operatorKeyHeight = height;
        return true;
    }
    return false;
}

} // namespace pqmn
