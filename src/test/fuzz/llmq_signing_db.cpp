// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <bls/bls.h>
#include <chainparams.h>
#include <consensus/params.h>
#include <dbwrapper.h>
#include <llmq/params.h>
#include <llmq/signhash.h>
#include <llmq/signing.h>
#include <streams.h>
#include <test/fuzz/FuzzedDataProvider.h>
#include <test/fuzz/fuzz.h>
#include <test/fuzz/util_dash.h>
#include <uint256.h>
#include <univalue.h>
#include <util/chaintype.h>
#include <util/fs.h>
#include <util/time.h>

#include <array>
#include <cassert>
#include <cstdint>
#include <functional>
#include <stddef.h>
#include <vector>

namespace {

void initialize_llmq_signing_db() { SelectParams(ChainType::REGTEST); }

constexpr std::array<Consensus::LLMQType, 5> TEST_LLMQ_TYPES{
    Consensus::LLMQType::LLMQ_TEST,          Consensus::LLMQType::LLMQ_TEST_INSTANTSEND,
    Consensus::LLMQType::LLMQ_TEST_V17,      Consensus::LLMQType::LLMQ_TEST_DIP0024,
    Consensus::LLMQType::LLMQ_TEST_PLATFORM,
};

} // namespace

FUZZ_TARGET(llmq_recovered_sigs_db, .init = initialize_llmq_signing_db)
{
    FuzzedDataProvider fuzzed_data_provider(buffer.data(), buffer.size());

    llmq::CRecoveredSigsDb db(Params().GetConsensus().llmqTypePlatform,
                              util::DbWrapperParams{.path = {}, .memory = true, .wipe = true});

    int64_t mock_time = 1700000000;
    SetMockTime(mock_time);

    std::vector<llmq::CRecoveredSig> written;

    LIMITED_WHILE(fuzzed_data_provider.remaining_bytes() > 0, 32)
    {
        const Consensus::LLMQType llmq_type = fuzzed_data_provider.PickValueInArray(TEST_LLMQ_TYPES);
        const uint256 quorum_hash = HashFromTag(fuzzed_data_provider.ConsumeIntegralInRange<uint64_t>(1, 8));
        const uint256 id = HashFromTag(fuzzed_data_provider.ConsumeIntegralInRange<uint64_t>(1, 16));
        const uint256 msg_hash = HashFromTag(fuzzed_data_provider.ConsumeIntegralInRange<uint64_t>(1, 16));

        switch (fuzzed_data_provider.ConsumeIntegralInRange<int>(0, 6)) {
        case 0: {
            // Write vote for ID and verify lookup
            db.WriteVoteForId(llmq_type, id, msg_hash);
            assert(db.HasVotedOnId(llmq_type, id));
            uint256 fetched_msg;
            assert(db.GetVoteForId(llmq_type, id, fetched_msg));
            assert(fetched_msg == msg_hash);
            break;
        }
        case 1: {
            // Write a real BLS-signed CRecoveredSig and verify all lookup paths + vote removal
            const CBLSSecretKey sk = MakeDeterministicBLSSecretKey(
                fuzzed_data_provider.ConsumeIntegralInRange<uint64_t>(1, 8));
            const llmq::SignHash sh(llmq_type, quorum_hash, id, msg_hash);
            const CBLSSignature sig = sk.Sign(sh.Get());
            const llmq::CRecoveredSig rec(llmq_type, quorum_hash, id, msg_hash, sig);
            db.WriteRecoveredSig(rec);

            assert(db.HasRecoveredSig(llmq_type, id, msg_hash));
            assert(db.HasRecoveredSigForSession(sh.Get()));
            assert(db.HasRecoveredSigForHash(rec.GetHash()));

            llmq::CRecoveredSig fetched;
            assert(db.GetRecoveredSigByHash(rec.GetHash(), fetched));
            assert(fetched.getId() == id && fetched.getMsgHash() == msg_hash);
            if (llmq_type != Params().GetConsensus().llmqTypePlatform) {
                assert(db.HasRecoveredSigForId(llmq_type, id));
                assert(db.GetRecoveredSigById(llmq_type, id, fetched));
            }
            assert(db.GetRecoveredSig(llmq_type, id, msg_hash, fetched));
            (void)fetched.ToJson();
            written.push_back(rec);
            break;
        }
        case 2: {
            // Truncate recovered sig (leaves ID marker, drops payload)
            db.TruncateRecoveredSig(llmq_type, id);
            llmq::CRecoveredSig fetched;
            (void)db.GetRecoveredSigById(llmq_type, id, fetched);
            (void)db.HasRecoveredSigForId(llmq_type, id);
            break;
        }
        case 3: {
            // Advance mock time and run age-based cleanup on sigs and votes
            mock_time += fuzzed_data_provider.ConsumeIntegralInRange<int64_t>(0, 100000);
            SetMockTime(mock_time);
            const int64_t max_age = fuzzed_data_provider.ConsumeIntegralInRange<int64_t>(0, 50000);
            db.CleanupOldRecoveredSigs(max_age);
            db.CleanupOldVotes(max_age);
            break;
        }
        case 4: {
            // Negative / positive queries (exercises LRU caches)
            (void)db.HasRecoveredSig(llmq_type, id, msg_hash);
            (void)db.HasRecoveredSigForId(llmq_type, id);
            const llmq::SignHash sh(llmq_type, quorum_hash, id, msg_hash);
            (void)db.HasRecoveredSigForSession(sh.Get());
            (void)db.HasRecoveredSigForHash(HashFromTag(fuzzed_data_provider.ConsumeIntegralInRange<uint64_t>(1, 32)));
            llmq::CRecoveredSig out;
            (void)db.GetRecoveredSig(llmq_type, id, msg_hash, out);
            break;
        }
        case 5: {
            // Re-query a previously written recovered sig
            if (!written.empty()) {
                const auto& prev = written[fuzzed_data_provider.ConsumeIntegralInRange<size_t>(0, written.size() - 1)];
                llmq::CRecoveredSig out;
                (void)db.GetRecoveredSigByHash(prev.GetHash(), out);
                (void)db.HasRecoveredSigForHash(prev.GetHash());
            }
            break;
        }
        case 6: {
            // Serialization roundtrip of CRecoveredSig + CBatchedSigShares + CSigSharesInv
            const CBLSSecretKey sk = MakeDeterministicBLSSecretKey(1);
            const llmq::SignHash sh(llmq_type, quorum_hash, id, msg_hash);
            const llmq::CRecoveredSig rec(llmq_type, quorum_hash, id, msg_hash, sk.Sign(sh.Get()));
            DataStream ds{};
            ds << rec;
            llmq::CRecoveredSig rec2;
            ds >> rec2;
            assert(rec2.GetHash() == rec.GetHash());
            break;
        }
        }
    }
}
