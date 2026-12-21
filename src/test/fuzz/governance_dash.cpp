// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <addresstype.h>
#include <array>
#include <bls/bls.h>
#include <bls/scheme.h>
#include <cassert>
#include <chainparams.h>
#include <consensus/params.h>
#include <cstdint>
#include <evo/deterministicmns.h>
#include <evo/dmn_types.h>
#include <evo/dmnstate.h>
#include <evo/types.h>
#include <functional>
#include <governance/object.h>
#include <governance/superblock.h>
#include <governance/vote.h>
#include <governance/votedb.h>
#include <key.h>
#include <key_io.h>
#include <limits>
#include <masternode/meta.h>
#include <memory>
#include <messagesigner.h>
#include <optional>
#include <primitives/transaction.h>
#include <pubkey.h>
#include <serialize.h>
#include <span.h>
#include <stddef.h>
#include <stdexcept>
#include <streams.h>
#include <sync.h>
#include <test/fuzz/FuzzedDataProvider.h>
#include <test/fuzz/fuzz.h>
#include <test/fuzz/util.h>
#include <test/fuzz/util_dash.h>
#include <test/util/setup_common.h>
#include <tinyformat.h>
#include <uint256.h>
#include <util/strencodings.h>
#include <util/time.h>
#include <vector>

namespace {

const TestingSetup* g_setup;

void initialize_governance_dash()
{
    static const auto testing_setup = MakeNoLogFileContext<const TestingSetup>(ChainType::REGTEST);
    g_setup = testing_setup.get();
}

std::string SanitizeJsonString(std::string input)
{
    for (char& ch : input) {
        if (ch == '"' || ch == '\\' || static_cast<unsigned char>(ch) < 0x20) {
            ch = 'x';
        }
    }
    return input;
}

std::string MakeRegtestAddress(FuzzedDataProvider& fuzzed_data_provider)
{
    if (fuzzed_data_provider.ConsumeBool()) {
        const uint160 h = Uint160FromTag(fuzzed_data_provider.ConsumeIntegralInRange<uint64_t>(1, 32));
        if (fuzzed_data_provider.ConsumeBool()) {
            return EncodeDestination(PKHash(h));
        }
        return EncodeDestination(ScriptHash(h));
    }
    return SanitizeJsonString(fuzzed_data_provider.ConsumeRandomLengthString(64));
}

} // namespace

FUZZ_TARGET(governance_proposal_validator, .init = initialize_governance_dash)
{
    FuzzedDataProvider fuzzed_data_provider(buffer.data(), buffer.size());
    SetMockTime(1700000000);

    const bool allow_script = fuzzed_data_provider.ConsumeBool();
    const bool check_expiration = fuzzed_data_provider.ConsumeBool();

    // 1. Raw hex-encoded bytes straight into ValidateProposal
    {
        const auto raw = ConsumeRandomLengthByteVector(fuzzed_data_provider, 2048);
        std::string err;
        (void)governance::ValidateProposal(HexStr(raw), err, allow_script, check_expiration);
    }

    // 2. Structured proposal JSON with fuzzed edge values
    {
        const int64_t type = fuzzed_data_provider.ConsumeBool()
                                 ? 1
                                 : fuzzed_data_provider.ConsumeIntegralInRange<int64_t>(-2, 5);
        const std::string name = SanitizeJsonString(fuzzed_data_provider.ConsumeRandomLengthString(48));
        const int64_t start_epoch = fuzzed_data_provider.ConsumeIntegralInRange<int64_t>(-1000, 2500000000LL);
        const int64_t delta = fuzzed_data_provider.ConsumeIntegralInRange<int64_t>(-100000, 100000000LL);
        const int64_t end_epoch = (delta > 0 && start_epoch > std::numeric_limits<int64_t>::max() - delta)
                                      ? std::numeric_limits<int64_t>::max()
                                      : ((delta < 0 && start_epoch < std::numeric_limits<int64_t>::min() - delta)
                                             ? std::numeric_limits<int64_t>::min()
                                             : start_epoch + delta);
        const double payment_amount = fuzzed_data_provider.ConsumeFloatingPointInRange<double>(-10.0, 1e9);
        const std::string address = MakeRegtestAddress(fuzzed_data_provider);
        const std::string url = (fuzzed_data_provider.ConsumeBool() ? "https://dash.org/" : "") +
                                SanitizeJsonString(fuzzed_data_provider.ConsumeRandomLengthString(128));

        const std::string json = strprintf("{\"type\":%lld,\"name\":\"%s\",\"start_epoch\":%lld,\"end_epoch\":%lld,"
                                           "\"payment_amount\":%.8f,\"payment_address\":\"%s\",\"url\":\"%s\"}",
                                           static_cast<long long>(type), name, static_cast<long long>(start_epoch),
                                           static_cast<long long>(end_epoch), payment_amount, address, url);
        std::string err;
        (void)governance::ValidateProposal(HexStr(json), err, allow_script, check_expiration);
    }
}

FUZZ_TARGET(governance_superblock, .init = initialize_governance_dash)
{
    FuzzedDataProvider fuzzed_data_provider(buffer.data(), buffer.size());

    // 1. ParsePaymentAmount & superblock height/limit arithmetic
    {
        const std::string amt_str = fuzzed_data_provider.ConsumeRandomLengthString(64);
        try {
            (void)ParsePaymentAmount(amt_str);
        } catch (const std::runtime_error&) {
        }

        const int height = fuzzed_data_provider.ConsumeIntegralInRange<int>(-100, 1000000);
        (void)CSuperblock::IsValidBlockHeight(height);
        int last_sb{0}, next_sb{0};
        CSuperblock::GetNearestSuperblocksHeights(height, last_sb, next_sb);
        if (height >= 0) {
            (void)CSuperblock::GetPaymentsLimit(height);
        }

        // Proposal window arithmetic
        const int ref_h = fuzzed_data_provider.ConsumeIntegralInRange<int>(0, 500000);
        const int64_t ref_t = fuzzed_data_provider.ConsumeIntegralInRange<int64_t>(1400000000LL, 2100000000LL);
        const int sb_cycle = fuzzed_data_provider.ConsumeIntegralInRange<int>(1, 20000);
        const int first_sb = fuzzed_data_provider.ConsumeIntegralInRange<int>(sb_cycle, sb_cycle * 10);
        const int payments = fuzzed_data_provider.ConsumeIntegralInRange<int>(1, 24);
        (void)governance::EstimateBlockTime(height, ref_h, ref_t);
        const auto win = governance::EstimateProposalWindow(first_sb, payments, sb_cycle, ref_h, ref_t);
        (void)governance::CountRemainingPayments(win, first_sb, sb_cycle, ref_h, ref_t);
        (void)governance::CountRequestedPayments(win, first_sb, sb_cycle, ref_h, ref_t);
    }

    // 2. SuperblockManager + CSuperblock trigger parsing & lifecycle
    governance::SuperblockManager sbman;
    sbman.SetLoaded(true);
    const int sb_cycle = Params().GetConsensus().nSuperblockCycle;
    const int sb_start = Params().GetConsensus().nSuperblockStartBlock;

    CDeterministicMNList mn_list(uint256::ONE, sb_start, 0);
    std::vector<CBLSSecretKey> op_keys;
    std::vector<COutPoint> mn_outpoints;
    for (uint64_t i = 1; i <= 4; ++i) {
        const CBLSSecretKey op_sk = MakeDeterministicBLSSecretKey(600 + i);
        auto base = MakeMasternode(i, i, sb_start);
        auto st = std::make_shared<CDeterministicMNState>(*base->pdmnState);
        st->pubKeyOperator.Set(op_sk.GetPublicKey());
        auto editable = std::make_shared<CDeterministicMN>(*base);
        editable->pdmnState = st;
        mn_list.AddMN(editable, /*fBumpTotalCount=*/true);
        op_keys.push_back(op_sk);
        mn_outpoints.push_back(editable->collateralOutpoint);
    }

    CMasternodeMetaMan mn_metaman(g_setup->m_args.GetDataDirNet(), Params().MessageStart());
    const bool meta_loaded = mn_metaman.LoadCache(/*load_cache=*/false);
    assert(meta_loaded);
    int64_t sb_mock_time = 1700000000;
    SetMockTime(sb_mock_time);

    std::vector<uint256> added_hashes;
    std::vector<int> voted_heights;
    LIMITED_WHILE(fuzzed_data_provider.remaining_bytes() > 0, 16)
    {
        switch (fuzzed_data_provider.ConsumeIntegralInRange<int>(0, 4)) {
        case 0: {
            // Build a structured superblock trigger CGovernanceObject
            const int event_height = fuzzed_data_provider.ConsumeBool()
                                         ? (sb_start + sb_cycle * fuzzed_data_provider.ConsumeIntegralInRange<int>(1, 5))
                                         : fuzzed_data_provider.ConsumeIntegralInRange<int>(-10, sb_start + sb_cycle * 10);
            const size_t n_pay = fuzzed_data_provider.ConsumeIntegralInRange<size_t>(0, 5);
            std::string addrs, amts, hashes;
            for (size_t i = 0; i < n_pay; ++i) {
                if (i > 0) {
                    addrs += '|';
                    amts += '|';
                    hashes += '|';
                }
                addrs += MakeRegtestAddress(fuzzed_data_provider);
                if (fuzzed_data_provider.ConsumeBool()) {
                    amts += strprintf("%.8f", fuzzed_data_provider.ConsumeFloatingPointInRange<double>(-5.0, 10000.0));
                } else {
                    amts += SanitizeJsonString(fuzzed_data_provider.ConsumeRandomLengthString(16));
                }
                hashes += HashFromTag(fuzzed_data_provider.ConsumeIntegralInRange<uint64_t>(1, 8)).GetHex();
            }

            const std::string json = strprintf("{\"type\":2,\"subtype\":\"superblock\",\"event_block_height\":%d,"
                                               "\"payment_addresses\":\"%s\",\"payment_amounts\":\"%s\",\"proposal_"
                                               "hashes\":\"%s\"}",
                                               event_height, addrs, amts, hashes);
            const std::string hex_data = HexStr(json);
            const uint256 parent_hash;
            const int revision = 1;
            const int64_t obj_time = fuzzed_data_provider.ConsumeBool()
                                         ? sb_mock_time
                                         : fuzzed_data_provider.ConsumeIntegralInRange<int64_t>(1600000000LL, 1900000000LL);
            const uint256 collateral = HashFromTag(fuzzed_data_provider.ConsumeIntegralInRange<uint64_t>(1, 100));
            auto obj = std::make_shared<CGovernanceObject>(parent_hash, revision, obj_time, collateral, hex_data);

            const int cached_h = sb_start + sb_cycle * fuzzed_data_provider.ConsumeIntegralInRange<int>(0, 5);
            (void)governance::CheckTrigger(*obj, cached_h);
            if (sbman.AddTrigger(obj, cached_h)) {
                added_hashes.push_back(obj->GetHash());
                // Cast an accepted funding YES vote on some triggers so GetBestSuperblock /
                // ExecuteBestSuperblock exercise positive selection and payment inspection, while
                // keeping unvoted triggers as negative cases.
                if (fuzzed_data_provider.ConsumeBool()) {
                    const size_t voter = fuzzed_data_provider.ConsumeIntegralInRange<size_t>(0, op_keys.size() - 1);
                    sb_mock_time += 10;
                    SetMockTime(sb_mock_time);
                    CGovernanceVote vote(mn_outpoints[voter], obj->GetHash(), VOTE_SIGNAL_FUNDING, VOTE_OUTCOME_YES);
                    vote.SetTime(sb_mock_time);
                    const CBLSSignature bls_sig = op_keys[voter].Sign(vote.GetSignatureHash());
                    vote.SetSignature(bls_sig.ToByteVector(BLSScheme::Basic));
                    CGovernanceException ex;
                    if (obj->ProcessVote(mn_metaman, g_setup->m_node.validation_signals.get(), /*fRateChecksEnabled=*/false, mn_list, vote, ex)) {
                        voted_heights.push_back(event_height);
                    }
                }
            }
            break;
        }
        case 1: {
            const int cached_h = sb_start + sb_cycle * fuzzed_data_provider.ConsumeIntegralInRange<int>(0, 8);
            sbman.Clean(cached_h);
            break;
        }
        case 2: {
            if (!added_hashes.empty()) {
                const size_t idx = fuzzed_data_provider.ConsumeIntegralInRange<size_t>(0, added_hashes.size() - 1);
                sbman.RemoveTrigger(added_hashes[idx]);
            }
            break;
        }
        case 3: {
            const int query_h =
                (!voted_heights.empty() && fuzzed_data_provider.ConsumeBool())
                    ? voted_heights[fuzzed_data_provider.ConsumeIntegralInRange<size_t>(0, voted_heights.size() - 1)]
                    : (sb_start + sb_cycle * fuzzed_data_provider.ConsumeIntegralInRange<int>(1, 5));
            CSuperblock_sptr best;
            if (sbman.GetBestSuperblock(mn_list, best, query_h) && best) {
                (void)best->GetHexStrData();
                (void)best->GetProposalHashes();
                (void)best->IsExpired(query_h);
                for (int i = 0; i < best->CountPayments(); ++i) {
                    CGovernancePayment pay;
                    (void)best->GetPayment(i, pay);
                }
            }
            (void)sbman.GetStatus(mn_list, query_h);
            (void)sbman.GetActiveTriggers();
            break;
        }
        case 4: {
            const int exec_h =
                (!voted_heights.empty() && fuzzed_data_provider.ConsumeBool())
                    ? voted_heights[fuzzed_data_provider.ConsumeIntegralInRange<size_t>(0, voted_heights.size() - 1)]
                    : (sb_start + sb_cycle * fuzzed_data_provider.ConsumeIntegralInRange<int>(1, 5));
            sbman.ExecuteBestSuperblock(mn_list, exec_h);
            break;
        }
        }
    }
    sbman.Clear();
}

FUZZ_TARGET(governance_object_votes, .init = initialize_governance_dash)
{
    FuzzedDataProvider fuzzed_data_provider(buffer.data(), buffer.size());
    int64_t mock_time = 1700000000;
    SetMockTime(mock_time);

    // 1. Build a small DMN list where each MN has known voting ECDSA key and operator BLS key
    constexpr size_t NUM_MNS = 4;
    CDeterministicMNList mn_list(uint256::ONE, 1000, 0);
    std::vector<CKey> voting_keys;
    std::vector<CBLSSecretKey> op_keys;
    std::vector<COutPoint> mn_outpoints;
    for (size_t i = 0; i < NUM_MNS; ++i) {
        const CKey vkey = MakeDeterministicECDSAKey(500 + i);
        const CBLSSecretKey op_sk = MakeDeterministicBLSSecretKey(600 + i);
        const MnType type = (i % 2 == 0) ? MnType::Evo : MnType::Regular;
        auto base = MakeMasternode(i + 1, 100 + i, 900, type);
        auto st = std::make_shared<CDeterministicMNState>(*base->pdmnState);
        st->nVersion = ProTxVersion::BasicBLS;
        st->keyIDVoting = vkey.GetPubKey().GetID();
        st->pubKeyOperator.Set(op_sk.GetPublicKey());
        auto editable = std::make_shared<CDeterministicMN>(*base);
        editable->pdmnState = st;
        mn_list.AddMN(editable, /*fBumpTotalCount=*/true);
        voting_keys.push_back(vkey);
        op_keys.push_back(op_sk);
        mn_outpoints.push_back(editable->collateralOutpoint);
    }

    // 2. Build a structured governance proposal or superblock trigger object
    const bool is_proposal = fuzzed_data_provider.ConsumeBool();
    const std::string addr = MakeRegtestAddress(fuzzed_data_provider);
    const std::string json =
        is_proposal ? strprintf("{\"type\":1,\"name\":\"p%u\",\"start_epoch\":1699000000,\"end_epoch\":1705000000,"
                                "\"payment_amount\":10.0,\"payment_address\":\"%s\",\"url\":\"https://dash.org/p\"}",
                                fuzzed_data_provider.ConsumeIntegral<uint16_t>(), addr)
                    : strprintf("{\"type\":2,\"subtype\":\"superblock\",\"event_block_height\":1020,\"payment_"
                                "addresses\":\"%s\","
                                "\"payment_amounts\":\"10.0\",\"proposal_hashes\":\"%s\"}",
                                addr, HashFromTag(1).GetHex());

    CGovernanceObject gobj(uint256(), /*nRevisionIn=*/1, mock_time, HashFromTag(42), HexStr(json));
    gobj.LoadData();
    (void)gobj.GetJSONObject();
    (void)gobj.GetInnerJson();
    (void)gobj.GetDataAsPlainString();
    (void)gobj.GetDataAsHexString();
    (void)gobj.GetMinCollateralFee();

    CMasternodeMetaMan mn_metaman(g_setup->m_args.GetDataDirNet(), Params().MessageStart());
    const bool meta_loaded = mn_metaman.LoadCache(/*load_cache=*/false);
    assert(meta_loaded);

    constexpr std::array<vote_signal_enum_t, 4> SIGNALS{
        VOTE_SIGNAL_FUNDING,
        VOTE_SIGNAL_VALID,
        VOTE_SIGNAL_DELETE,
        VOTE_SIGNAL_ENDORSED,
    };
    constexpr std::array<vote_outcome_enum_t, 4> OUTCOMES{
        VOTE_OUTCOME_NONE,
        VOTE_OUTCOME_YES,
        VOTE_OUTCOME_NO,
        VOTE_OUTCOME_ABSTAIN,
    };

    // 3. Process signed (valid and mutated) votes across all signals and outcomes
    LIMITED_WHILE(fuzzed_data_provider.remaining_bytes() > 0, 20)
    {
        const size_t mn_idx = fuzzed_data_provider.ConsumeIntegralInRange<size_t>(0, NUM_MNS - 1);
        const auto sig_enum = fuzzed_data_provider.PickValueInArray(SIGNALS);
        const auto out_enum = fuzzed_data_provider.PickValueInArray(OUTCOMES);

        CGovernanceVote vote(mn_outpoints[mn_idx], gobj.GetHash(), sig_enum, out_enum);
        mock_time += fuzzed_data_provider.ConsumeIntegralInRange<int64_t>(0, 7200);
        SetMockTime(mock_time);
        vote.SetTime(mock_time - fuzzed_data_provider.ConsumeIntegralInRange<int64_t>(-100, 1000));

        const bool use_voting_key = (is_proposal && sig_enum == VOTE_SIGNAL_FUNDING) || fuzzed_data_provider.ConsumeBool();
        std::vector<unsigned char> sig_bytes;
        if (use_voting_key) {
            (void)CMessageSigner::SignMessage(vote.GetSignatureString(), sig_bytes, voting_keys[mn_idx]);
        } else {
            const CBLSSignature bls_sig = op_keys[mn_idx].Sign(vote.GetSignatureHash());
            sig_bytes = bls_sig.ToByteVector(BLSScheme::Basic);
        }
        if (fuzzed_data_provider.ConsumeBool() && !sig_bytes.empty()) {
            sig_bytes[0] ^= 0x01; // corrupt signature to exercise rejection & memoization
        }
        vote.SetSignature(sig_bytes);

        (void)vote.IsValid(mn_list, use_voting_key);
        (void)vote.IsValidForUnknownParent(mn_list);
        (void)vote.ToString(mn_list);

        CGovernanceException ex;
        const bool rate_checks = fuzzed_data_provider.ConsumeBool();
        (void)gobj.ProcessVote(mn_metaman, g_setup->m_node.validation_signals.get(), rate_checks, mn_list, vote, ex);

        if (fuzzed_data_provider.ConsumeBool()) {
            gobj.UpdateSentinelVariables(mn_list);
            (void)gobj.GetAbsoluteYesCount(mn_list, sig_enum);
            (void)gobj.GetYesCount(mn_list, sig_enum);
            (void)gobj.GetNoCount(mn_list, sig_enum);
            (void)gobj.GetAbstainCount(mn_list, sig_enum);
            (void)gobj.GetUniqueVoterCount(mn_list, sig_enum);
            (void)gobj.GetVotesJson(mn_list, sig_enum);
        }
        if (fuzzed_data_provider.ConsumeBool()) {
            (void)gobj.RemoveInvalidVotes(mn_list, mn_outpoints[mn_idx]);
        }
    }

    // 4. Disk serialization roundtrip of CGovernanceObject with accumulated votes
    DataStream ds{};
    ds << GOVERNANCE_DISK(gobj);
    CGovernanceObject gobj2;
    ds >> GOVERNANCE_DISK(gobj2);
    assert(gobj2.GetHash() == gobj.GetHash());
    const size_t vc1 = WITH_LOCK(gobj.cs, return gobj.GetVoteFile().GetVoteCount());
    const size_t vc2 = WITH_LOCK(gobj2.cs, return gobj2.GetVoteFile().GetVoteCount());
    assert(vc2 == vc1);
    for (const auto sig_enum : SIGNALS) {
        assert(gobj2.GetYesCount(mn_list, sig_enum) == gobj.GetYesCount(mn_list, sig_enum));
        assert(gobj2.GetNoCount(mn_list, sig_enum) == gobj.GetNoCount(mn_list, sig_enum));
    }
}
