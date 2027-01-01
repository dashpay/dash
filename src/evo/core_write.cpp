// Copyright (c) 2018-2025 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <evo/assetlocktx.h>
#include <evo/cbtx.h>
#include <evo/deterministicmns.h>
#include <evo/dmn_types.h>
#include <evo/dmnstate.h>
#include <evo/mnhftx.h>
#include <evo/netinfo.h>
#include <evo/providertx.h>
#include <evo/simplifiedmns.h>
#include <evo/smldiff.h>
#include <llmq/commitment.h>
#include <masternode/meta.h>
#include <pqmn/keys.h>
#include <util/std23.h>

#include <addresstype.h>
#include <bls/bls.h>
#include <chainparams.h>
#include <common/args.h>
#include <core_io.h>
#include <evo/specialtx.h>
#include <evo/types.h>
#include <key_io.h>
#include <merkleblock.h>
#include <netaddress.h>
#include <netbase.h>
#include <primitives/transaction.h>
#include <span.h>
#include <streams.h>
#include <tinyformat.h>
#include <uint256.h>
#include <util/check.h>
#include <util/strencodings.h>
#include <util/time.h>

#include <univalue.h>

#include <algorithm>
#include <array>
#include <cstdint>
#include <initializer_list>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <type_traits>
#include <utility>
#include <vector>

namespace {
/** Identical to IsDeprecatedRPCEnabled("service"). For use outside of RPC code */
bool IsServiceDeprecatedRPCEnabled()
{
    const auto args = gArgs.GetArgs("-deprecatedrpc");
    return std::find(args.begin(), args.end(), "service") != args.end();
}

template <typename Obj>
std::string GetDeprecatedServiceField(const Obj& obj)
{
    return CHECK_NONFATAL(obj.netInfo)->GetPrimary().ToStringAddrPort();
}
} // anonymous namespace

UniValue ArrFromService(const CService& addr)
{
    UniValue obj(UniValue::VARR);
    obj.push_back(addr.ToStringAddrPort());
    return obj;
}

UniValue NetInfoInterface::ToJson(std::optional<NetInfoPurpose> purpose_opt) const
{
    // Report only a subset of all addresses if supplied a purpose code
    if (purpose_opt) {
        UniValue arr(UniValue::VARR);
        for (const auto& entry : GetEntries(purpose_opt)) {
            arr.push_back(entry.ToStringAddrPort());
        }
        return arr;
    }

    UniValue ret(UniValue::VOBJ);
    for (const auto purpose : {NetInfoPurpose::CORE_P2P, NetInfoPurpose::PLATFORM_P2P, NetInfoPurpose::PLATFORM_HTTPS}) {
        if (HasEntries(purpose)) {
            ret.pushKV(PurposeToString(purpose).data(), ToJson(purpose));
        }
    }
    return ret;
}

UniValue PayoutListToJson(const MasternodePayoutShares& payouts)
{
    UniValue ret(UniValue::VARR);
    for (const auto& payout : payouts) {
        UniValue obj(UniValue::VOBJ);
        // Payout scripts are required to be P2PKH or P2SH (see IsPayoutListTriviallyValid), so a
        // destination can always be extracted and the address is always present.
        CTxDestination dest;
        ExtractDestination(payout.scriptPayout, dest);
        obj.pushKV("address", EncodeDestination(dest));
        obj.pushKV("script", HexStr(payout.scriptPayout));
        obj.pushKV("reward", payout.reward);
        ret.push_back(obj);
    }
    return ret;
}

std::string PayoutListToString(const CollateralShares& shares, uint32_t early_period_blocks, CAmount early_penalty)
{
    std::string ret;
    for (const auto& share : shares) {
        CTxDestination dest;
        const std::string refund_str = ExtractDestination(share.scriptRefund, dest) ? EncodeDestination(dest)
                                                                                    : HexStr(share.scriptRefund);
        if (!ret.empty()) ret += ",";
        ret += strprintf("%s:%d", refund_str, share.amount);
    }
    return strprintf("shares(%s), earlyPeriodBlocks=%d, earlyPenalty=%d", ret, early_period_blocks, early_penalty);
}

UniValue ShareListToJson(const CollateralShares& shares)
{
    UniValue ret(UniValue::VARR);
    for (const auto& share : shares) {
        UniValue obj(UniValue::VOBJ);
        obj.pushKV("amount", share.amount);
        // Refund and reward scripts are required to be P2PKH or P2SH (see IsShareListTriviallyValid),
        // so a destination can always be extracted and the addresses are always present.
        CTxDestination refund_dest;
        ExtractDestination(share.scriptRefund, refund_dest);
        obj.pushKV("refundAddress", EncodeDestination(refund_dest));
        obj.pushKV("refundScript", HexStr(share.scriptRefund));
        CTxDestination reward_dest;
        ExtractDestination(share.RewardScript(), reward_dest);
        obj.pushKV("rewardAddress", EncodeDestination(reward_dest));
        obj.pushKV("rewardScript", HexStr(share.RewardScript()));
        obj.pushKV("ownerAddress", EncodeDestination(PKHash(share.keyIDOwner)));
        ret.push_back(obj);
    }
    return ret;
}

UniValue CMasternodeMetaInfo::ToJson() const
{
    int64_t now = GetTime<std::chrono::seconds>().count();

    UniValue ret(UniValue::VOBJ);
    ret.pushKV("lastDSQ", m_last_dsq);
    ret.pushKV("mixingTxCount", m_mixing_tx_count);
    ret.pushKV("outboundAttemptCount", outboundAttemptCount);
    ret.pushKV("lastOutboundAttempt", lastOutboundAttempt);
    ret.pushKV("lastOutboundAttemptElapsed", now - lastOutboundAttempt);
    ret.pushKV("lastOutboundSuccess", lastOutboundSuccess);
    ret.pushKV("lastOutboundSuccessElapsed", now - lastOutboundSuccess);
    ret.pushKV("is_platform_banned", m_platform_ban);
    ret.pushKV("platform_ban_height_updated", m_platform_ban_updated);

    return ret;
}

template <typename Obj>
UniValue GetNetInfoWithLegacyFields(const Obj& obj, const MnType& type)
{
    UniValue ret{CHECK_NONFATAL(obj.netInfo)->ToJson()};

    // Nothing to do here if not EvoNode, netInfo is empty or netInfo is capable of natively
    // storing Platform fields
    if (type != MnType::Evo || obj.netInfo->IsEmpty() || obj.netInfo->CanStorePlatform()) return ret;

    CNetAddr addr{obj.netInfo->GetPrimary()};
    ret.pushKV(PurposeToString(NetInfoPurpose::PLATFORM_HTTPS).data(),
               ArrFromService(CService(addr, obj.platformHTTPPort)));

    if constexpr (!std::is_same_v<std::decay_t<Obj>, CSimplifiedMNListEntry>) {
        // CSimplifiedMNListEntry doesn't store platformP2PPort
        ret.pushKV(PurposeToString(NetInfoPurpose::PLATFORM_P2P).data(),
                   ArrFromService(CService(addr, obj.platformP2PPort)));
    }

    return ret;
}
template UniValue GetNetInfoWithLegacyFields(const CDeterministicMNState& obj, const MnType& type);

template <bool is_p2p, typename Obj>
int32_t GetPlatformPort(const Obj& obj)
{
    // Until DEPLOYMENT_IPV4_OPTIONAL is active, consensus requires the first PLATFORM_{HTTPS,P2P} entries to
    // use the primary addr for CORE_P2P, as platform{HTTP,P2P}Port assume (i.e. all three are hosted with the
    // same addr). Once it is (always on testnet and devnets), the ports reported here may belong to another addr.
    //
    bool is_legacy{!(CHECK_NONFATAL(obj.netInfo)->CanStorePlatform())};
    if constexpr (is_p2p) {
        static_assert(!std::is_same_v<std::decay_t<Obj>, CSimplifiedMNListEntry>,
                      "CSimplifiedMNListEntry doesn't have platformP2PPort");
        if (is_legacy) {
            return obj.platformP2PPort;
        }
        if (obj.netInfo->IsEmpty()) {
            return -1; // Blank entry, nothing to report
        }
        CHECK_NONFATAL(obj.netInfo->HasEntries(NetInfoPurpose::PLATFORM_P2P));
        return obj.netInfo->GetEntries(NetInfoPurpose::PLATFORM_P2P)[0].GetPort();
    } else {
        if (is_legacy) {
            return obj.platformHTTPPort;
        }
        if (obj.netInfo->IsEmpty()) {
            return -1; // Blank entry, nothing to report
        }
        CHECK_NONFATAL(obj.netInfo->HasEntries(NetInfoPurpose::PLATFORM_HTTPS));
        return obj.netInfo->GetEntries(NetInfoPurpose::PLATFORM_HTTPS)[0].GetPort();
    }
}
template int32_t GetPlatformPort<true>(const CDeterministicMNState& obj);
template int32_t GetPlatformPort<false>(const CDeterministicMNState& obj);

UniValue CAssetLockPayload::ToJson() const
{
    UniValue outputs(UniValue::VARR);
    for (const CTxOut& credit_output : creditOutputs) {
        UniValue out(UniValue::VOBJ);
        out.pushKV("value", ValueFromAmount(credit_output.nValue));
        out.pushKV("valueSat", credit_output.nValue);
        UniValue spk(UniValue::VOBJ);
        ScriptToUniv(credit_output.scriptPubKey, spk, /*include_hex=*/true, /*include_address=*/false);
        out.pushKV("scriptPubKey", spk);
        if (nVersion >= 2) {
            if (const PlatformDestination dest = PlatformDestinationFromScript(credit_output.scriptPubKey);
                IsValidPlatformDestination(dest)) {
                out.pushKV("address", EncodePlatformDestination(dest));
            }
        }
        outputs.push_back(out);
    }

    UniValue ret(UniValue::VOBJ);
    ret.pushKV("version", nVersion);
    ret.pushKV("creditOutputs", outputs);
    return ret;
}

UniValue CAssetUnlockPayload::ToJson() const
{
    UniValue ret(UniValue::VOBJ);
    ret.pushKV("version", nVersion);
    ret.pushKV("index", index);
    ret.pushKV("fee", fee);
    ret.pushKV("requestedHeight", requestedHeight);
    ret.pushKV("quorumHash", quorumHash.ToString());
    ret.pushKV("quorumSig", quorumSig.ToString());
    return ret;
}

UniValue CCbTx::ToJson() const
{
    UniValue ret(UniValue::VOBJ);
    ret.pushKV("version", std23::to_underlying(nVersion));
    ret.pushKV("height", nHeight);
    ret.pushKV("merkleRootMNList", merkleRootMNList.ToString());
    if (nVersion >= CCbTx::Version::MERKLE_ROOT_QUORUMS) {
        ret.pushKV("merkleRootQuorums", merkleRootQuorums.ToString());
        if (nVersion >= CCbTx::Version::CLSIG_AND_BALANCE) {
            ret.pushKV("bestCLHeightDiff", bestCLHeightDiff);
            ret.pushKV("bestCLSignature", bestCLSignature.ToString());
            ret.pushKV("creditPoolBalance", ValueFromAmount(creditPoolBalance));
            if (nVersion >= CCbTx::Version::MERKLE_ROOT_ASSETUNLOCKS) {
                ret.pushKV("merkleRootAssetUnlocks", merkleRootAssetUnlocks.ToString());
                if (nVersion >= CCbTx::Version::BLOCK_SIZE_STATE) {
                    ret.pushKV("blockSizeControl", blockSizeControl);
                    ret.pushKV("blockSizeBuffer", blockSizeBuffer);
                    ret.pushKV("blockSizeCounted", blockSizeCounted);
                    ret.pushKV("merkleRootWitnesses", merkleRootWitnesses.ToString());
                }
            }
        }
    }
    return ret;
}

std::string CDeterministicMN::ToString() const
{
    return strprintf("CDeterministicMN(proTxHash=%s, collateralOutpoint=%s, nOperatorReward=%f, state=%s", proTxHash.ToString(), collateralOutpoint.ToStringShort(), static_cast<double>(nOperatorReward) / 100, pdmnState->ToString());
}

std::string CDeterministicMNState::ToString() const
{
    CTxDestination dest;
    std::string payoutAddress = "unknown";
    std::string operatorPayoutAddress = "none";
    if (ExtractDestination(scriptPayout, dest)) {
        payoutAddress = EncodeDestination(dest);
    }
    const std::string payoutList = IsShared() ? PayoutListToString(shares, nEarlyPeriodBlocks, nEarlyPenalty)
                                              : PayoutListToString(GetOwnerPayouts(*this), Params().IsTestChain());
    if (ExtractDestination(scriptOperatorPayout, dest)) {
        operatorPayoutAddress = EncodeDestination(dest);
    }

    return strprintf("CDeterministicMNState(nVersion=%d, nRegisteredHeight=%d, nLastPaidHeight=%d, nPoSePenalty=%d, "
                     "nPoSeRevivedHeight=%d, nPoSeBanHeight=%d, nRevocationReason=%d, "
                     "ownerAddress=%s, pubKeyOperator=%s, votingAddress=%s, netInfo=%s, payoutAddress=%s, payouts=%s, "
                     "operatorPayoutAddress=%s)\n",
                     nVersion, nRegisteredHeight, nLastPaidHeight, nPoSePenalty, nPoSeRevivedHeight, nPoSeBanHeight,
                     nRevocationReason, EncodeDestination(PKHash(keyIDOwner)), OperatorKey().ToString(),
                     EncodeDestination(PKHash(keyIDVoting)), netInfo->ToString(), payoutAddress, payoutList,
                     operatorPayoutAddress);
}

//! The post-quantum keys that a payload registers
static UniValue MnKeyEntriesToJson(const std::vector<pqmn::MnKeyEntry>& keys)
{
    UniValue arr(UniValue::VARR);
    for (const auto& key : keys) {
        UniValue obj(UniValue::VOBJ);
        obj.pushKV("role", std::string{pqmn::MnKeyRoleName(key.GetRole())});
        if (key.IsWellFormed()) {
            obj.pushKV("keyId", key.GetKeyId().ToString());
            obj.pushKV("publicKey", HexStr(key.pubKey));
        }
        arr.push_back(obj);
    }
    return arr;
}

static std::string SigningKeyId(const pqmn::MnKeySignature& sig)
{
    return pqmn::ComputeMnKeyId(pqmn::MN_KEY_ALGORITHM_ML_DSA_65, sig.pubKey).ToString();
}

static void PushWithdrawalAddress(UniValue& obj, const CScript& script)
{
    obj.pushKV("withdrawalScript", HexStr(script));
    if (CTxDestination dest; ExtractDestination(script, dest)) {
        obj.pushKV("withdrawalAddress", EncodeDestination(dest));
    }
}

UniValue pqmn::MnPqState::ToJson() const
{
    UniValue obj(UniValue::VOBJ);
    if (!ownerKeyId.IsNull()) obj.pushKV("ownerKeyId", ownerKeyId.ToString());
    if (!votingKeyId.IsNull()) obj.pushKV("votingKeyId", votingKeyId.ToString());
    if (!operatorKeyId.IsNull()) {
        obj.pushKV("operatorKeyId", operatorKeyId.ToString());
        obj.pushKV("operatorKeyHeight", operatorKeyHeight);
    }
    if (!bls24OperatorKey.empty()) obj.pushKV("pubKeyOperatorBls24", HexStr(bls24OperatorKey));
    if (quorumExcluded) obj.pushKV("quorumExcluded", true);
    if (!withdrawalScript.empty()) {
        PushWithdrawalAddress(obj, withdrawalScript);
        obj.pushKV("withdrawalAddressSetHeight", lockSetHeight);
    }
    return obj;
}

UniValue CDeterministicMNState::ToJson(MnType nType) const
{
    UniValue obj(UniValue::VOBJ);
    obj.pushKV("version", nVersion);
    if (IsServiceDeprecatedRPCEnabled()) {
        obj.pushKV("service", GetDeprecatedServiceField(*this));
    }
    obj.pushKV("addresses", GetNetInfoWithLegacyFields(*this, nType));
    obj.pushKV("registeredHeight", nRegisteredHeight);
    obj.pushKV("lastPaidHeight", nLastPaidHeight);
    obj.pushKV("consecutivePayments", nConsecutivePayments);
    obj.pushKV("PoSePenalty", nPoSePenalty);
    obj.pushKV("PoSeRevivedHeight", nPoSeRevivedHeight);
    obj.pushKV("PoSeBanHeight", nPoSeBanHeight);
    obj.pushKV("revocationReason", nRevocationReason);
    if (!IsShared()) {
        obj.pushKV("ownerAddress", EncodeDestination(PKHash(keyIDOwner)));
    }
    obj.pushKV("votingAddress", EncodeDestination(PKHash(keyIDVoting)));
    if (nType == MnType::Evo) {
        obj.pushKV("platformNodeID", platformNodeID.ToString());
        if (IsServiceDeprecatedRPCEnabled()) {
            obj.pushKV("platformP2PPort", GetPlatformPort</*is_p2p=*/true>(*this));
            obj.pushKV("platformHTTPPort", GetPlatformPort</*is_p2p=*/false>(*this));
        }
    }

    CTxDestination dest;
    if (IsShared()) {
        obj.pushKV("shares", ShareListToJson(shares));
        obj.pushKV("earlyPeriodBlocks", static_cast<int64_t>(nEarlyPeriodBlocks));
        obj.pushKV("earlyPenalty", nEarlyPenalty);
    } else if (nVersion >= ProTxVersion::ExtAddr) {
        obj.pushKV("payouts", PayoutListToJson(payouts));
    } else if (ExtractDestination(scriptPayout, dest)) {
        obj.pushKV("payoutAddress", EncodeDestination(dest));
    }
    obj.pushKV("pubKeyOperator", OperatorKey().ToString());
    if (ExtractDestination(scriptOperatorPayout, dest)) {
        obj.pushKV("operatorPayoutAddress", EncodeDestination(dest));
    }
    if (!pq.IsNull()) {
        obj.pushKV("pq", pq.ToJson());
    }
    return obj;
}

UniValue CDeterministicMNStateDiff::ToJson(MnType nType) const
{
    UniValue obj(UniValue::VOBJ);
    if (fields & Field_nVersion) {
        obj.pushKV("version", state.nVersion);
    }
    if (fields & Field_netInfo) {
        if (IsServiceDeprecatedRPCEnabled()) {
            obj.pushKV("service", state.netInfo->GetPrimary().ToStringAddrPort());
        }
    }
    if (fields & Field_nRegisteredHeight) {
        obj.pushKV("registeredHeight", state.nRegisteredHeight);
    }
    if (fields & Field_nLastPaidHeight) {
        obj.pushKV("lastPaidHeight", state.nLastPaidHeight);
    }
    if (fields & Field_nConsecutivePayments) {
        obj.pushKV("consecutivePayments", state.nConsecutivePayments);
    }
    if (fields & Field_nPoSePenalty) {
        obj.pushKV("PoSePenalty", state.nPoSePenalty);
    }
    if (fields & Field_nPoSeRevivedHeight) {
        obj.pushKV("PoSeRevivedHeight", state.nPoSeRevivedHeight);
    }
    if (fields & Field_nPoSeBanHeight) {
        obj.pushKV("PoSeBanHeight", state.nPoSeBanHeight);
    }
    if (fields & Field_nRevocationReason) {
        obj.pushKV("revocationReason", state.nRevocationReason);
    }
    if (fields & Field_keyIDOwner) {
        obj.pushKV("ownerAddress", EncodeDestination(PKHash(state.keyIDOwner)));
    }
    if (fields & Field_keyIDVoting) {
        obj.pushKV("votingAddress", EncodeDestination(PKHash(state.keyIDVoting)));
    }
    if (fields & Field_scriptPayout) {
        CTxDestination dest;
        if (ExtractDestination(state.scriptPayout, dest)) {
            obj.pushKV("payoutAddress", EncodeDestination(dest));
        }
    }
    if (fields & Field_payouts) {
        obj.pushKV("payouts", PayoutListToJson(state.payouts));
    }
    if (fields & Field_shares) {
        obj.pushKV("shares", ShareListToJson(state.shares));
    }
    if (fields & Field_nEarlyPeriodBlocks) {
        obj.pushKV("earlyPeriodBlocks", static_cast<int64_t>(state.nEarlyPeriodBlocks));
    }
    if (fields & Field_nEarlyPenalty) {
        obj.pushKV("earlyPenalty", state.nEarlyPenalty);
    }
    if (fields & Field_scriptOperatorPayout) {
        CTxDestination dest;
        if (ExtractDestination(state.scriptOperatorPayout, dest)) {
            obj.pushKV("operatorPayoutAddress", EncodeDestination(dest));
        }
    }
    if (fields & Field_pubKeyOperator) {
        obj.pushKV("pubKeyOperator", state.OperatorKey().ToString());
    }
    if (nType == MnType::Evo) {
        if (fields & Field_platformNodeID) {
            obj.pushKV("platformNodeID", state.platformNodeID.ToString());
        }
        if (IsServiceDeprecatedRPCEnabled()) {
            // platformP2PPort/platformHTTPPort are deprecated scalar duplicates of netInfo's
            // Platform entries. From ExtAddr onwards the scalar fields are unused (always 0), so
            // when the diff carries an ExtAddr netInfo report the live port from it to stay
            // consistent with the "addresses" output below.
            const bool has_ext_netinfo = (fields & Field_netInfo) && state.netInfo->CanStorePlatform();
            if (fields & Field_platformP2PPort) {
                obj.pushKV("platformP2PPort", has_ext_netinfo && state.netInfo->HasEntries(NetInfoPurpose::PLATFORM_P2P)
                                                  ? state.netInfo->GetEntries(NetInfoPurpose::PLATFORM_P2P)[0].GetPort()
                                                  : state.platformP2PPort);
            }
            if (fields & Field_platformHTTPPort) {
                obj.pushKV("platformHTTPPort", has_ext_netinfo && state.netInfo->HasEntries(NetInfoPurpose::PLATFORM_HTTPS)
                                                   ? state.netInfo->GetEntries(NetInfoPurpose::PLATFORM_HTTPS)[0].GetPort()
                                                   : state.platformHTTPPort);
            }
        }
    }
    {
        const bool has_netinfo = (fields & Field_netInfo);

        UniValue netInfoObj(UniValue::VOBJ);
        if (has_netinfo) {
            netInfoObj = state.netInfo->ToJson();
        }
        if (nType == MnType::Evo && (!has_netinfo || !state.netInfo->CanStorePlatform())) {
            auto unknownAddr = [](uint16_t port) -> UniValue {
                UniValue obj(UniValue::VARR);
                // We don't know what the address is because it wasn't changed in the
                // diff but we still need to report the port number in addr:port format
                obj.push_back(strprintf("255.255.255.255:%d", port));
                return obj;
            };
            if (fields & Field_platformP2PPort) {
                netInfoObj.pushKV(PurposeToString(NetInfoPurpose::PLATFORM_P2P).data(),
                                  (has_netinfo)
                                      ? ArrFromService(CService(state.netInfo->GetPrimary(), state.platformP2PPort))
                                      : unknownAddr(state.platformP2PPort));
            }
            if (fields & Field_platformHTTPPort) {
                netInfoObj.pushKV(PurposeToString(NetInfoPurpose::PLATFORM_HTTPS).data(),
                                  (has_netinfo)
                                      ? ArrFromService(CService(state.netInfo->GetPrimary(), state.platformHTTPPort))
                                      : unknownAddr(state.platformHTTPPort));
            }
        }
        if (!netInfoObj.empty()) {
            obj.pushKV("addresses", netInfoObj);
        }
    }
    if (fields & Field_pq) {
        obj.pushKV("pq", state.pq.ToJson());
    }
    return obj;
}

std::string CProRegTx::ToString() const
{
    const std::string payee = IsShared() ? PayoutListToString(shares, nEarlyPeriodBlocks, nEarlyPenalty)
                                         : PayoutListToString(GetOwnerPayouts(*this), Params().IsTestChain());

    return strprintf("CProRegTx(nVersion=%d, nType=%d, collateralOutpoint=%s, netInfo=%s, nOperatorReward=%f, "
                     "ownerAddress=%s, pubKeyOperator=%s, votingAddress=%s, scriptPayout=%s, platformNodeID=%s%s)\n",
                     nVersion, std23::to_underlying(nType), collateralOutpoint.ToStringShort(), netInfo->ToString(),
                     static_cast<double>(nOperatorReward) / 100, EncodeDestination(PKHash(keyIDOwner)),
                     OperatorKey().ToString(), EncodeDestination(PKHash(keyIDVoting)), payee, platformNodeID.ToString(),
                     (nVersion >= ProTxVersion::ExtAddr
                          ? ""
                          : strprintf(", platformP2PPort=%d, platformHTTPPort=%d", platformP2PPort, platformHTTPPort)));
}

UniValue CProRegTx::ToJson() const
{
    UniValue ret(UniValue::VOBJ);
    ret.pushKV("version", nVersion);
    ret.pushKV("type", std23::to_underlying(nType));
    ret.pushKV("collateralHash", collateralOutpoint.hash.ToString());
    ret.pushKV("collateralIndex", collateralOutpoint.n);
    if (IsServiceDeprecatedRPCEnabled()) {
        ret.pushKV("service", GetDeprecatedServiceField(*this));
    }
    ret.pushKV("addresses", GetNetInfoWithLegacyFields(*this, nType));
    if (!IsShared()) {
        ret.pushKV("ownerAddress", EncodeDestination(PKHash(keyIDOwner)));
    }
    ret.pushKV("votingAddress", EncodeDestination(PKHash(keyIDVoting)));
    if (IsShared()) {
        ret.pushKV("shares", ShareListToJson(shares));
        ret.pushKV("earlyPeriodBlocks", static_cast<int64_t>(nEarlyPeriodBlocks));
        ret.pushKV("earlyPenalty", nEarlyPenalty);
    } else if (nVersion >= ProTxVersion::ExtAddr) {
        ret.pushKV("payouts", PayoutListToJson(payouts));
    } else if (CTxDestination dest; ExtractDestination(scriptPayout, dest)) {
        ret.pushKV("payoutAddress", EncodeDestination(dest));
    }
    ret.pushKV("pubKeyOperator", OperatorKey().ToString());
    ret.pushKV("operatorReward", static_cast<double>(nOperatorReward) / 100);
    if (nType == MnType::Evo) {
        ret.pushKV("platformNodeID", platformNodeID.ToString());
        if (IsServiceDeprecatedRPCEnabled()) {
            ret.pushKV("platformP2PPort", GetPlatformPort</*is_p2p=*/true>(*this));
            ret.pushKV("platformHTTPPort", GetPlatformPort</*is_p2p=*/false>(*this));
        }
    }
    ret.pushKV("inputsHash", inputsHash.ToString());
    if (!pqKeys.empty()) {
        ret.pushKV("pqKeys", MnKeyEntriesToJson(pqKeys));
    }
    if (!pqMoveSig.IsNull()) {
        ret.pushKV("pqMoveSigKeyId", SigningKeyId(pqMoveSig));
    }
    return ret;
}

std::string CProUpRegTx::ToString() const
{
    const std::string payee = PayoutListToString(GetOwnerPayouts(*this), Params().IsTestChain());

    return strprintf("CProUpRegTx(nVersion=%d, proTxHash=%s, pubKeyOperator=%s, votingAddress=%s, payoutAddress=%s)",
                     nVersion, proTxHash.ToString(), OperatorKey().ToString(), EncodeDestination(PKHash(keyIDVoting)),
                     payee);
}

UniValue CProUpRegTx::ToJson() const
{
    UniValue ret(UniValue::VOBJ);
    ret.pushKV("version", nVersion);
    ret.pushKV("proTxHash", proTxHash.ToString());
    ret.pushKV("votingAddress", EncodeDestination(PKHash(keyIDVoting)));
    if (nVersion >= ProTxVersion::ExtAddr) {
        ret.pushKV("payouts", PayoutListToJson(payouts));
    } else if (CTxDestination dest; ExtractDestination(scriptPayout, dest)) {
        ret.pushKV("payoutAddress", EncodeDestination(dest));
    }
    ret.pushKV("pubKeyOperator", OperatorKey().ToString());
    ret.pushKV("inputsHash", inputsHash.ToString());
    if (!pqKeys.empty()) {
        ret.pushKV("pqKeys", MnKeyEntriesToJson(pqKeys));
    }
    if (!withdrawalScript.empty()) {
        PushWithdrawalAddress(ret, withdrawalScript);
    }
    if (!pqSig.IsNull()) {
        ret.pushKV("pqSigKeyId", SigningKeyId(pqSig));
    }
    return ret;
}

UniValue CProUpRevTx::ToJson() const
{
    UniValue ret(UniValue::VOBJ);
    ret.pushKV("version", nVersion);
    ret.pushKV("proTxHash", proTxHash.ToString());
    ret.pushKV("reason", nReason);
    ret.pushKV("inputsHash", inputsHash.ToString());
    if (!pqSig.IsNull()) {
        ret.pushKV("pqSigKeyId", SigningKeyId(pqSig));
    }
    return ret;
}

UniValue CProDisTx::ToJson() const
{
    UniValue ret(UniValue::VOBJ);
    ret.pushKV("version", nVersion);
    ret.pushKV("proTxHash", proTxHash.ToString());
    ret.pushKV("actorIndex", actorIndex);
    ret.pushKV("sigCount", static_cast<uint64_t>(vchSigs.size()));
    return ret;
}

std::string CProUpShareTx::ToString() const
{
    CTxDestination dest;
    const std::string reward = ExtractDestination(scriptReward, dest) ? EncodeDestination(dest) : HexStr(scriptReward);
    return strprintf("CProUpShareTx(nVersion=%d, proTxHash=%s, shareIndex=%d, rewardAddress=%s)",
        nVersion, proTxHash.ToString(), shareIndex, reward);
}

UniValue CProUpShareTx::ToJson() const
{
    UniValue ret(UniValue::VOBJ);
    ret.pushKV("version", nVersion);
    ret.pushKV("proTxHash", proTxHash.ToString());
    ret.pushKV("shareIndex", shareIndex);
    if (CTxDestination dest; ExtractDestination(scriptReward, dest)) {
        ret.pushKV("rewardAddress", EncodeDestination(dest));
    }
    ret.pushKV("inputsHash", inputsHash.ToString());
    return ret;
}

std::string CProUpSharedRegTx::ToString() const
{
    return strprintf("CProUpSharedRegTx(nVersion=%d, proTxHash=%s, pubKeyOperator=%s, votingAddress=%s, sigCount=%d)",
                     nVersion, proTxHash.ToString(), OperatorKey().ToString(), EncodeDestination(PKHash(keyIDVoting)),
                     vchSigs.size());
}

UniValue CProUpSharedRegTx::ToJson() const
{
    UniValue ret(UniValue::VOBJ);
    ret.pushKV("version", nVersion);
    ret.pushKV("proTxHash", proTxHash.ToString());
    ret.pushKV("votingAddress", EncodeDestination(PKHash(keyIDVoting)));
    ret.pushKV("pubKeyOperator", OperatorKey().ToString());
    ret.pushKV("inputsHash", inputsHash.ToString());
    ret.pushKV("sigCount", static_cast<uint64_t>(vchSigs.size()));
    return ret;
}

std::string CProUpServTx::ToString() const
{
    CTxDestination dest;
    std::string payee = "unknown";
    if (ExtractDestination(scriptOperatorPayout, dest)) {
        payee = EncodeDestination(dest);
    }

    return strprintf("CProUpServTx(nVersion=%d, nType=%d, proTxHash=%s, netInfo=%s, operatorPayoutAddress=%s, "
                     "platformNodeID=%s%s)\n",
                     nVersion, std23::to_underlying(nType), proTxHash.ToString(), netInfo->ToString(), payee,
                     platformNodeID.ToString(),
                     (nVersion >= ProTxVersion::ExtAddr
                          ? ""
                          : strprintf(", platformP2PPort=%d, platformHTTPPort=%d", platformP2PPort, platformHTTPPort)));
}

UniValue CProUpServTx::ToJson() const
{
    UniValue ret(UniValue::VOBJ);
    ret.pushKV("version", nVersion);
    ret.pushKV("type", std23::to_underlying(nType));
    ret.pushKV("proTxHash", proTxHash.ToString());
    if (IsServiceDeprecatedRPCEnabled()) {
        ret.pushKV("service", GetDeprecatedServiceField(*this));
    }
    ret.pushKV("addresses", GetNetInfoWithLegacyFields(*this, nType));
    if (CTxDestination dest; ExtractDestination(scriptOperatorPayout, dest)) {
        ret.pushKV("operatorPayoutAddress", EncodeDestination(dest));
    }
    if (nType == MnType::Evo) {
        ret.pushKV("platformNodeID", platformNodeID.ToString());
        if (IsServiceDeprecatedRPCEnabled()) {
            ret.pushKV("platformP2PPort", GetPlatformPort</*is_p2p=*/true>(*this));
            ret.pushKV("platformHTTPPort", GetPlatformPort</*is_p2p=*/false>(*this));
        }
    }
    ret.pushKV("inputsHash", inputsHash.ToString());
    if (!pqKeys.empty()) {
        ret.pushKV("pqKeys", MnKeyEntriesToJson(pqKeys));
    }
    if (!pqSig.IsNull()) {
        ret.pushKV("pqSigKeyId", SigningKeyId(pqSig));
    }
    return ret;
}

UniValue CSimplifiedMNListDiff::ToJson(bool extended) const
{
    UniValue obj(UniValue::VOBJ);

    obj.pushKV("nVersion", nVersion);
    obj.pushKV("baseBlockHash", baseBlockHash.ToString());
    obj.pushKV("blockHash", blockHash.ToString());

    DataStream ssCbTxMerkleTree{};
    ssCbTxMerkleTree << cbTxMerkleTree;
    obj.pushKV("cbTxMerkleTree", HexStr(ssCbTxMerkleTree));

    obj.pushKV("cbTx", EncodeHexTx(CTransaction(cbTx)));

    UniValue deletedMNsArr(UniValue::VARR);
    for (const auto& h : deletedMNs) {
        deletedMNsArr.push_back(h.ToString());
    }
    obj.pushKV("deletedMNs", deletedMNsArr);

    UniValue mnListArr(UniValue::VARR);
    for (const auto& e : mnList) {
        mnListArr.push_back(e.ToJson(extended));
    }
    obj.pushKV("mnList", mnListArr);

    UniValue deletedQuorumsArr(UniValue::VARR);
    for (const auto& e : deletedQuorums) {
        UniValue eObj(UniValue::VOBJ);
        eObj.pushKV("llmqType", e.first);
        eObj.pushKV("quorumHash", e.second.ToString());
        deletedQuorumsArr.push_back(eObj);
    }
    obj.pushKV("deletedQuorums", deletedQuorumsArr);

    UniValue newQuorumsArr(UniValue::VARR);
    for (const auto& e : newQuorums) {
        newQuorumsArr.push_back(e.ToJson());
    }
    obj.pushKV("newQuorums", newQuorumsArr);

    // Do not assert special tx type here since this can be called prior to DIP0003 activation
    if (const auto opt_cbTxPayload = GetTxPayload<CCbTx>(cbTx, /*assert_type=*/false)) {
        obj.pushKV("merkleRootMNList", opt_cbTxPayload->merkleRootMNList.ToString());
        if (opt_cbTxPayload->nVersion >= CCbTx::Version::MERKLE_ROOT_QUORUMS) {
            obj.pushKV("merkleRootQuorums", opt_cbTxPayload->merkleRootQuorums.ToString());
        }
    }

    UniValue quorumsCLSigsArr(UniValue::VARR);
    for (const auto& [signature, quorumsIndexes] : quorumsCLSigs) {
        UniValue j(UniValue::VOBJ);
        UniValue idxArr(UniValue::VARR);
        for (const auto& idx : quorumsIndexes) {
            idxArr.push_back(idx);
        }
        j.pushKV(signature.ToString(), idxArr);
        quorumsCLSigsArr.push_back(j);
    }
    obj.pushKV("quorumsCLSigs", quorumsCLSigsArr);
    return obj;
}

std::string CSimplifiedMNListEntry::ToString() const
{
    CTxDestination dest;
    std::string payoutAddress = "unknown";
    std::string operatorPayoutAddress = "none";
    if (ExtractDestination(scriptPayout, dest)) {
        payoutAddress = EncodeDestination(dest);
    }
    if (ExtractDestination(scriptOperatorPayout, dest)) {
        operatorPayoutAddress = EncodeDestination(dest);
    }

    return strprintf("CSimplifiedMNListEntry(nVersion=%d, nType=%d, proRegTxHash=%s, confirmedHash=%s, netInfo=%s, "
                     "pubKeyOperator=%s, votingAddress=%s, isValid=%d, payoutAddress=%s, operatorPayoutAddress=%s, "
                     "platformNodeID=%s%s, votingKeyId=%s, operatorKeyId=%s)\n",
                     nVersion, std23::to_underlying(nType), proRegTxHash.ToString(), confirmedHash.ToString(),
                     netInfo->ToString(), OperatorKey().ToString(), EncodeDestination(PKHash(keyIDVoting)), isValid,
                     payoutAddress, operatorPayoutAddress, platformNodeID.ToString(),
                     (nVersion >= ProTxVersion::ExtAddr ? "" : strprintf(", platformHTTPPort=%d", platformHTTPPort)),
                     votingKeyId.ToString(), operatorKeyId.ToString());
}

UniValue CSimplifiedMNListEntry::ToJson(bool extended) const
{
    UniValue obj(UniValue::VOBJ);
    obj.pushKV("nVersion", nVersion);
    obj.pushKV("nType", std23::to_underlying(nType));
    obj.pushKV("proRegTxHash", proRegTxHash.ToString());
    obj.pushKV("confirmedHash", confirmedHash.ToString());
    if (IsServiceDeprecatedRPCEnabled()) {
        obj.pushKV("service", GetDeprecatedServiceField(*this));
    }
    obj.pushKV("addresses", GetNetInfoWithLegacyFields(*this, nType));
    // Consensus checked the key of a listed masternode, so print its bytes without decoding them again
    DataStream ssPubKeyOperator{};
    ssPubKeyOperator << OperatorKey();
    obj.pushKV("pubKeyOperator", HexStr(ssPubKeyOperator));
    obj.pushKV("votingAddress", EncodeDestination(PKHash(keyIDVoting)));
    obj.pushKV("isValid", isValid);
    if (nType == MnType::Evo) {
        if (IsServiceDeprecatedRPCEnabled()) {
            obj.pushKV("platformHTTPPort", GetPlatformPort</*is_p2p=*/false>(*this));
        }
        obj.pushKV("platformNodeID", platformNodeID.ToString());
    }
    if (!votingKeyId.IsNull()) obj.pushKV("votingKeyId", votingKeyId.ToString());
    if (!operatorKeyId.IsNull()) obj.pushKV("operatorKeyId", operatorKeyId.ToString());

    if (extended) {
        CTxDestination dest;
        if (nVersion >= ProTxVersion::ExtAddr) {
            obj.pushKV("payouts", PayoutListToJson(payouts));
        } else if (ExtractDestination(scriptPayout, dest)) {
            obj.pushKV("payoutAddress", EncodeDestination(dest));
        }
        if (!shares.empty()) {
            obj.pushKV("shares", ShareListToJson(shares));
        }
        if (ExtractDestination(scriptOperatorPayout, dest)) {
            obj.pushKV("operatorPayoutAddress", EncodeDestination(dest));
        }
    }
    return obj;
}

UniValue MNHFTx::ToJson() const
{
    UniValue obj(UniValue::VOBJ);
    obj.pushKV("versionBit", versionBit);
    obj.pushKV("quorumHash", quorumHash.ToString());
    obj.pushKV("sig", sig.ToString());
    return obj;
}

UniValue MNHFTxPayload::ToJson() const
{
    UniValue ret(UniValue::VOBJ);
    ret.pushKV("version", nVersion);
    ret.pushKV("signal", signal.ToJson());
    return ret;
}

namespace {
constexpr std::string_view SAFE_CHARS_IPV4{"1234567890."};
constexpr std::string_view SAFE_CHARS_IPV4_6{"abcdefABCDEF1234567890.:[]"};
constexpr std::string_view SAFE_CHARS_RFC1035{"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789.-"};
constexpr std::array<std::string_view, 2> TLDS_PRIVACY{".i2p", ".onion"};

bool MatchCharsFilter(std::string_view input, std::string_view filter)
{
    return std::all_of(input.begin(), input.end(), [&filter](char c) { return filter.find(c) != std::string_view::npos; });
}

bool HasPrivacySuffix(std::string_view addr)
{
    return std::any_of(TLDS_PRIVACY.begin(), TLDS_PRIVACY.end(), [&addr](std::string_view tld) { return addr.ends_with(tld); });
}
} // anonymous namespace

NetInfoStatus NetInfoInterface::AddEntry(const NetInfoPurpose purpose, const std::string& service)
{
    if (!CanStorePlatform()) {
        // MnNetInfo: one IPv4 address, the port defaults to the network's
        if (purpose != NetInfoPurpose::CORE_P2P || !IsEmpty()) {
            return NetInfoStatus::MaxLimit;
        }

        std::string addr;
        uint16_t port{Params().GetDefaultPort()};
        SplitHostPort(service, port, addr);
        // Contains invalid characters, unlikely to pass Lookup(), fast-fail
        if (!MatchCharsFilter(addr, SAFE_CHARS_IPV4)) {
            return NetInfoStatus::BadInput;
        }

        if (auto service_opt{Lookup(addr, /*portDefault=*/port, /*fAllowLookup=*/false)}) {
            return AddEntry(purpose, NetInfoEntry{*service_opt});
        }
        return NetInfoStatus::BadInput;
    }

    if (!IsValidPurpose(purpose)) {
        return NetInfoStatus::MaxLimit;
    }

    // We don't allow assuming ports, so we set the default value to 0 so that if no port is specified
    // it uses a fallback value of 0, which will return a NetInfoStatus::BadPort
    std::string addr;
    uint16_t port{0};
    SplitHostPort(service, port, addr);

    if (!MatchCharsFilter(addr, SAFE_CHARS_IPV4_6)) {
        if (!MatchCharsFilter(addr, SAFE_CHARS_RFC1035)) {
            // Neither IP:port safe nor domain-safe, we can safely assume it's bad input
            return NetInfoStatus::BadInput;
        }

        // Not IP:port safe but domain safe
        if (HasPrivacySuffix(addr)) {
            // Special domain, try storing it as CService
            if (CNetAddr netaddr; netaddr.SetSpecial(addr)) {
                return AddEntry(purpose, NetInfoEntry{CService{netaddr, port}});
            }
        } else if (DomainPort domain; domain.Set(addr, port) == DomainPort::Status::Success) {
            return AddEntry(purpose, NetInfoEntry{domain});
        }
        return NetInfoStatus::BadInput; /* CNetAddr::SetSpecial() or DomainPort::Set() failed */
    }

    // IP:port safe, try to parse it as IP:port
    if (auto service_opt{Lookup(addr, /*portDefault=*/port, /*fAllowLookup=*/false)}) {
        return AddEntry(purpose, NetInfoEntry{MaybeFlipIPv6toCJDNS(*service_opt)});
    }
    return NetInfoStatus::BadInput; /* Lookup() failed */
}
