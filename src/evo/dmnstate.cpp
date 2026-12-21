// Copyright (c) 2018-2025 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <evo/dmnstate.h>

#include <bls/bls.h>
#include <bls/scheme.h>
#include <evo/netinfo.h>
#include <evo/providertx.h>
#include <script/script.h>
#include <span.h>
#include <streams.h>

void CDeterministicMNStateDiffLegacy::MaterializeOperatorKeyFromBytes()
{
    if ((fields & LegacyField_pubKeyOperator) == 0) {
        return;
    }
    // No version in the diff: hold the raw bytes under legacy until the masternode's version
    // is known. A present version selects the scheme those bytes are decoded with.
    // NOLINTNEXTLINE(bls-legacy-scheme)
    const BLSScheme scheme{(fields & LegacyField_nVersion) ? state.OperatorKeyScheme() : BLSScheme::Legacy};
    DataStream stream{Span<const uint8_t>{pubKeyOperatorBytes}};
    state.pubKeyOperator.Unserialize(stream, scheme);
}

std::vector<CScript> CDeterministicMNState::GetOwnerRewardScripts() const
{
    std::vector<CScript> ret;
    if (IsShared()) {
        ret.reserve(shares.size());
        for (const auto& share : shares) {
            ret.emplace_back(share.RewardScript());
        }
    } else {
        for (const auto& payout : GetOwnerPayouts(*this)) {
            ret.emplace_back(payout.scriptPayout);
        }
    }
    return ret;
}
