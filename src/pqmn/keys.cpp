// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <pqmn/keys.h>

#include <addresstype.h>
#include <hash.h>
#include <key_io.h>
#include <script/script.h>
#include <serialize.h>
#include <span.h>
#include <uint256.h>
#include <util/strencodings.h>

#include <univalue.h>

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

UniValue CMnState::ToJson() const
{
    UniValue obj(UniValue::VOBJ);
    if (!ownerKeyId.IsNull()) obj.pushKV("ownerKeyId", ownerKeyId.ToString());
    if (!votingKeyId.IsNull()) obj.pushKV("votingKeyId", votingKeyId.ToString());
    if (!operatorKeyId.IsNull()) {
        obj.pushKV("operatorKeyId", operatorKeyId.ToString());
        obj.pushKV("operatorKeyHeight", operatorKeyHeight);
    }
    if (!bls24OperatorKey.empty()) obj.pushKV("pubKeyOperatorBls24", HexStr(bls24OperatorKey));
    obj.pushKV("classicalAuthHeight", classicalAuthHeight);
    if (quorumExcluded) obj.pushKV("quorumExcluded", true);
    obj.pushKV("withdrawalAddressSet", !withdrawalScript.empty());
    if (!withdrawalScript.empty()) {
        obj.pushKV("withdrawalScript", HexStr(withdrawalScript));
        if (CTxDestination dest; ExtractDestination(withdrawalScript, dest)) {
            obj.pushKV("withdrawalAddress", EncodeDestination(dest));
        }
        obj.pushKV("withdrawalAddressSetHeight", lockSetHeight);
    }
    return obj;
}

} // namespace pqmn
