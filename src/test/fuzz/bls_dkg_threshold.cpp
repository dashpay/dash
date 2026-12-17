// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <bls/bls.h>
#include <bls/bls_worker.h>
#include <span.h>
#include <test/fuzz/FuzzedDataProvider.h>
#include <test/fuzz/fuzz.h>
#include <test/fuzz/util.h>
#include <test/fuzz/util_dash.h>
#include <uint256.h>

#include <cassert>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <future>
#include <memory>
#include <utility>
#include <vector>

namespace {

CBLSWorker* g_bls_worker{nullptr};

void initialize_bls_dkg_threshold()
{
    static CBLSWorker worker;
    worker.Start(2);
    g_bls_worker = &worker;
}

} // namespace

FUZZ_TARGET(bls_dkg_threshold, .init = initialize_bls_dkg_threshold)
{
    FuzzedDataProvider fuzzed_data_provider(buffer.data(), buffer.size());

    const size_t n_members = fuzzed_data_provider.ConsumeIntegralInRange<size_t>(2, 6);
    const int threshold = fuzzed_data_provider.ConsumeIntegralInRange<int>(2, static_cast<int>(n_members));
    const bool parallel = fuzzed_data_provider.ConsumeBool();

    // 1. Build distinct non-null member CBLSIds
    std::vector<CBLSId> ids;
    ids.reserve(n_members);
    for (size_t i = 0; i < n_members; ++i) {
        ids.emplace_back(HashFromTag(1000ULL + i));
    }

    // 2. Each member generates Shamir polynomial contributions (vvec + skShares)
    std::vector<BLSVerificationVectorPtr> vvecs;
    std::vector<std::vector<CBLSSecretKey>> all_sk_shares(n_members);
    vvecs.reserve(n_members);

    for (size_t i = 0; i < n_members; ++i) {
        BLSVerificationVectorPtr vvec;
        std::vector<CBLSSecretKey> shares;
        const bool ok = g_bls_worker->GenerateContributions(threshold, ids, vvec, shares);
        assert(ok);
        assert(vvec && vvec->size() == static_cast<size_t>(threshold));
        assert(shares.size() == n_members);
        vvecs.push_back(std::move(vvec));
        all_sk_shares[i] = std::move(shares);
    }

    // 3. Verify contribution shares for member 0 (both clean and with fuzzer-injected corruption)
    std::vector<CBLSSecretKey> received_for_0;
    received_for_0.reserve(n_members);
    for (size_t sender = 0; sender < n_members; ++sender) {
        received_for_0.push_back(all_sk_shares[sender][0]);
    }
    const auto clean_results = g_bls_worker->VerifyContributionShares(ids[0], vvecs, received_for_0, parallel);
    assert(clean_results.size() == n_members);
    for (const bool valid : clean_results) {
        assert(valid);
    }

    // Inject 1 or more bad shares to exercise binary-search blame identification in VerifyContributionShares
    if (fuzzed_data_provider.ConsumeBool()) {
        std::vector<CBLSSecretKey> corrupted = received_for_0;
        const size_t bad_idx = fuzzed_data_provider.ConsumeIntegralInRange<size_t>(0, n_members - 1);
        corrupted[bad_idx] = MakeDeterministicBLSSecretKey(
            fuzzed_data_provider.ConsumeIntegralInRange<uint64_t>(5000, 5050));
        const auto bad_results = g_bls_worker->VerifyContributionShares(ids[0], vvecs, corrupted, parallel);
        assert(bad_results.size() == n_members);
        assert(!bad_results[bad_idx]);
        // Also test single-share AsyncVerifyContributionShare
        const bool single_ok = g_bls_worker->AsyncVerifyContributionShare(ids[0], vvecs[bad_idx], corrupted[bad_idx]).get();
        assert(!single_ok);
    }

    // 4. Build quorum verification vector and per-member secret key shares
    const BLSVerificationVectorPtr quorum_vvec = g_bls_worker->BuildQuorumVerificationVector(vvecs, parallel);
    assert(quorum_vvec && quorum_vvec->size() == static_cast<size_t>(threshold));
    const CBLSPublicKey quorum_pk = (*quorum_vvec)[0];
    assert(quorum_pk.IsValid());

    std::vector<CBLSSecretKey> member_sks(n_members);
    std::vector<CBLSPublicKey> member_pks(n_members);
    for (size_t m = 0; m < n_members; ++m) {
        std::vector<CBLSSecretKey> contrib_for_m;
        contrib_for_m.reserve(n_members);
        for (size_t sender = 0; sender < n_members; ++sender) {
            contrib_for_m.push_back(all_sk_shares[sender][m]);
        }
        member_sks[m] = g_bls_worker->AggregateSecretKeys(contrib_for_m, parallel);
        assert(member_sks[m].IsValid());
        member_pks[m] = member_sks[m].GetPublicKey();

        // Member public key share derived from quorum_vvec must match member_sk.GetPublicKey()
        CBLSPublicKey derived_pk;
        const bool pk_share_ok = derived_pk.PublicKeyShare(*quorum_vvec, ids[m]);
        assert(pk_share_ok);
        assert(derived_pk == member_pks[m]);
    }

    // 5. Threshold signature signing and Lagrange recovery from any t-sized subset
    const uint256 msg_hash = ConsumeUInt256(fuzzed_data_provider);
    std::vector<CBLSSignature> sig_shares;
    std::vector<CBLSId> signer_ids;
    std::vector<CBLSPublicKey> signer_pks;
    const size_t start_offset = fuzzed_data_provider.ConsumeIntegralInRange<size_t>(0, n_members - static_cast<size_t>(
                                                                                                       threshold));
    for (int k = 0; k < threshold; ++k) {
        const size_t idx = start_offset + static_cast<size_t>(k);
        const CBLSSignature sig_share = member_sks[idx].Sign(msg_hash);
        assert(sig_share.VerifyInsecure(member_pks[idx], msg_hash));
        sig_shares.push_back(sig_share);
        signer_ids.push_back(ids[idx]);
        signer_pks.push_back(member_pks[idx]);
    }

    CBLSSignature recovered_sig;
    const bool rec_ok = recovered_sig.Recover(sig_shares, signer_ids);
    assert(rec_ok);
    assert(recovered_sig.VerifyInsecure(quorum_pk, msg_hash));

    // 6. Exercise AsyncAggregatePublicKeys and AsyncAggregateSigs + AsyncVerifySig
    const CBLSPublicKey agg_pk = g_bls_worker->AsyncAggregatePublicKeys(signer_pks, parallel).get();
    const CBLSSignature agg_sig = g_bls_worker->AsyncAggregateSigs(sig_shares, parallel).get();
    assert(agg_pk.IsValid() && agg_sig.IsValid());
    assert(agg_sig.VerifyInsecure(agg_pk, msg_hash));
    const bool async_ok = g_bls_worker->AsyncVerifySig(recovered_sig, quorum_pk, msg_hash).get();
    assert(async_ok);

    // 7. Negative recovery cases: duplicate IDs or empty/undersized inputs must never crash
    if (signer_ids.size() >= 2) {
        auto dup_ids = signer_ids;
        dup_ids[1] = dup_ids[0];
        CBLSSignature bad_rec;
        const bool bad_rec_ok = bad_rec.Recover(sig_shares, dup_ids);
        assert(!bad_rec_ok);
    }
}
