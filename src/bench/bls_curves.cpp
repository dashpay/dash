// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <bench/bench.h>

#include <bls/bls.h>
#include <bls/bls_worker.h>
#include <llmq/utils.h>
#include <random.h>
#include <streams.h>

#include <memory>
#include <vector>

// The operations of a quorum on both curves, each as one function run for BLS12-381 and for
// BLS24-509, so that the two can be compared on the machine at hand.

namespace {
uint256 MemberId(size_t member) { return (HashWriter{} << uint64_t{member}).GetHash(); }

struct Quorum {
    std::vector<CBLSSecretKey> coefficients;
    std::vector<CBLSPublicKey> verification_vector;
    std::vector<CBLSId> ids;

    Quorum(BLSCurve curve, size_t size, size_t threshold) : coefficients(threshold)
    {
        for (CBLSSecretKey& coefficient : coefficients) {
            coefficient.MakeNewKey(curve);
            verification_vector.push_back(coefficient.GetPublicKey());
        }
        for (size_t i{0}; i < size; i++) {
            ids.emplace_back(MemberId(i));
        }
    }

    CBLSSecretKey Share(size_t member)
    {
        CBLSSecretKey share;
        const bool ok{share.SecretKeyShare(coefficients, ids[member])};
        assert(ok);
        return share;
    }
};

void Sign(benchmark::Bench& bench, BLSCurve curve)
{
    CBLSSecretKey sk;
    sk.MakeNewKey(curve);
    const uint256 hash{GetRandHash()};
    bench.minEpochIterations(bench.output() ? 100 : 1).run([&] {
        const CBLSSignature sig{sk.Sign(hash)};
        ankerl::nanobench::doNotOptimizeAway(sig);
    });
}

void Verify(benchmark::Bench& bench, BLSCurve curve)
{
    CBLSSecretKey sk;
    sk.MakeNewKey(curve);
    const CBLSPublicKey pk{sk.GetPublicKey()};
    const uint256 hash{GetRandHash()};
    const CBLSSignature sig{sk.Sign(hash)};
    bench.minEpochIterations(bench.output() ? 100 : 1).run([&] {
        const bool ok{sig.VerifyInsecure(pk, hash)};
        assert(ok);
    });
}

void PublicKeyOf(benchmark::Bench& bench, BLSCurve curve)
{
    CBLSSecretKey sk;
    sk.MakeNewKey(curve);
    bench.minEpochIterations(bench.output() ? 100 : 1).run([&] {
        const CBLSPublicKey pk{sk.GetPublicKey()};
        ankerl::nanobench::doNotOptimizeAway(pk);
    });
}

//! Reading a public key and a signature off the wire: decompression and the subgroup check
void Decode(benchmark::Bench& bench, BLSCurve curve)
{
    CBLSSecretKey sk;
    sk.MakeNewKey(curve);
    const auto pk_bytes{sk.GetPublicKey().ToByteVector()};
    const auto sig_bytes{sk.Sign(GetRandHash()).ToByteVector()};
    const BLSScheme scheme{BLSSchemeOf(curve)};
    bench.minEpochIterations(bench.output() ? 100 : 1).run([&] {
        CBLSPublicKey pk;
        CBLSSignature sig;
        pk.SetBytes(pk_bytes, scheme);
        sig.SetBytes(sig_bytes, scheme);
        assert(pk.IsValid() && sig.IsValid());
    });
}

//! The public key share of one member from the quorum's verification vector, which is what
//! verifying that member's signature shares needs once per quorum
void PublicKeyShare(benchmark::Bench& bench, BLSCurve curve, size_t size, size_t threshold)
{
    Quorum quorum{curve, size, threshold};
    size_t member{0};
    bench.minEpochIterations(1).run([&] {
        CBLSPublicKey share;
        const bool ok{share.PublicKeyShare(quorum.verification_vector, quorum.ids[member++ % size])};
        assert(ok);
    });
}

//! What a member does with the premature commitments of the others in the commitment phase of a DKG:
//! for each, that member's public key share and one verification against it. With `on_pool` the
//! shares are started on a pool of four workers first, as the member does when it sends its own
//! commitment, and the calling thread waits for each: what the counters of this thread show is then
//! the part that stays serial.
void DkgCheckCommitments(benchmark::Bench& bench, BLSCurve curve, size_t size, size_t threshold, bool on_pool)
{
    Quorum quorum{curve, size, threshold};
    const uint256 hash{GetRandHash()};
    std::vector<CBLSSignature> signatures;
    for (size_t member{0}; member < size; member++) {
        signatures.push_back(quorum.Share(member).Sign(hash));
    }
    const auto vvec{std::make_shared<std::vector<CBLSPublicKey>>(quorum.verification_vector)};
    CBLSWorker worker;
    if (on_pool) worker.Start(4);
    bench.minEpochIterations(1).epochs(1).epochIterations(1).run([&] {
        CBLSWorkerCache cache{worker};
        if (on_pool) {
            for (size_t member{1}; member < size; member++) {
                cache.PrecomputePubKeyShare(quorum.ids[member].GetHash(), vvec, quorum.ids[member]);
            }
        }
        for (size_t member{1}; member < size; member++) {
            const CBLSPublicKey share{cache.BuildPubKeyShare(quorum.ids[member].GetHash(), vvec, quorum.ids[member])};
            const bool ok{signatures[member].VerifyInsecure(share, hash)};
            assert(ok);
        }
    });
    if (on_pool) worker.Stop();
}
void DkgCheckCommitmentsSerial(benchmark::Bench& bench, BLSCurve curve, size_t size, size_t threshold)
{
    DkgCheckCommitments(bench, curve, size, threshold, /*on_pool=*/false);
}
void DkgCheckCommitmentsOnPool(benchmark::Bench& bench, BLSCurve curve, size_t size, size_t threshold)
{
    DkgCheckCommitments(bench, curve, size, threshold, /*on_pool=*/true);
}

//! One recovered signature from a threshold of verified shares
void Recover(benchmark::Bench& bench, BLSCurve curve, size_t size, size_t threshold)
{
    Quorum quorum{curve, size, threshold};
    const uint256 hash{GetRandHash()};
    std::vector<CBLSSignature> shares;
    for (size_t i{0}; i < threshold; i++) {
        shares.push_back(quorum.Share(i).Sign(hash));
    }
    const Span<CBLSId> ids{Span{quorum.ids}.first(threshold)};
    bench.minEpochIterations(1).run([&] {
        CBLSSignature recovered;
        const bool ok{recovered.Recover(shares, ids)};
        assert(ok);
    });
    CBLSSignature recovered;
    const bool recovered_ok{recovered.Recover(shares, ids) && recovered.VerifyInsecure(quorum.verification_vector[0], hash)};
    assert(recovered_ok);
}

//! What one member does in the contribution phase of a DKG: a polynomial, its verification
//! vector and a secret share for every member
void DkgContribute(benchmark::Bench& bench, BLSCurve curve, size_t size, size_t threshold)
{
    bench.minEpochIterations(1).run([&] {
        Quorum quorum{curve, size, threshold};
        for (size_t i{0}; i < size; i++) {
            ankerl::nanobench::doNotOptimizeAway(quorum.Share(i));
        }
    });
}

//! What one member does with one received contribution when it is checked on its own: its share
//! against the sender's verification vector. (The DKG checks contributions in batches first, so
//! this is the cost per contribution only when a batch fails.)
void DkgVerifyContribution(benchmark::Bench& bench, BLSCurve curve, size_t size, size_t threshold)
{
    Quorum quorum{curve, size, threshold};
    const CBLSSecretKey share{quorum.Share(0)};
    bench.minEpochIterations(1).run([&] {
        CBLSPublicKey expected;
        const bool ok{expected.PublicKeyShare(quorum.verification_vector, quorum.ids[0]) && expected == share.GetPublicKey()};
        assert(ok);
    });
}

//! What one member does with a justification that reveals shares for `complainers` members: on BLS24-509 one
//! equation for all of them, on BLS12-381 each share against the vector, as the DKG does it
void DkgVerifyJustification(benchmark::Bench& bench, BLSCurve curve, size_t size, size_t threshold, size_t complainers)
{
    Quorum quorum{curve, size, threshold};
    std::vector<CBLSId> ids;
    std::vector<CBLSSecretKey> shares;
    for (size_t i{0}; i < complainers; i++) {
        ids.push_back(quorum.ids[i]);
        shares.push_back(quorum.Share(i));
    }
    std::vector<CBLSRevealedShares::Weight> weights(ids.size());
    for (size_t i = 0; i < weights.size(); ++i) {
        GetRandBytes(weights[i]);
    }
    bench.minEpochIterations(1).run([&] {
        if (curve == BLSCurve::Bls24_509) {
            const auto check{CBLSRevealedShares::Make(quorum.verification_vector, ids, shares, weights)};
            assert(check);
            const bool ok{CBLSRevealedShares::Holds(std::array{check->SumOf(0, check->Points())})};
            assert(ok);
            return;
        }
        for (size_t i{0}; i < complainers; i++) {
            CBLSPublicKey expected;
            const bool ok{expected.PublicKeyShare(quorum.verification_vector, ids[i]) &&
                          expected == shares[i].GetPublicKey()};
            assert(ok);
        }
    });
}
void DkgVerifyJustification1(benchmark::Bench& bench, BLSCurve curve, size_t size, size_t threshold)
{
    DkgVerifyJustification(bench, curve, size, threshold, 1);
}
void DkgVerifyJustification4(benchmark::Bench& bench, BLSCurve curve, size_t size, size_t threshold)
{
    DkgVerifyJustification(bench, curve, size, threshold, 4);
}
void DkgVerifyJustification10(benchmark::Bench& bench, BLSCurve curve, size_t size, size_t threshold)
{
    DkgVerifyJustification(bench, curve, size, threshold, 10);
}
//! The same sum in two parts, as two workers take it (CBLSWorker::VerifyRevealedShares): what the parts cost together
void DkgVerifyJustification10InTwoParts(benchmark::Bench& bench, BLSCurve curve, size_t size, size_t threshold)
{
    if (curve != BLSCurve::Bls24_509) {
        DkgVerifyJustification(bench, curve, size, threshold, 10);
        return;
    }
    Quorum quorum{curve, size, threshold};
    std::vector<CBLSId> ids;
    std::vector<CBLSSecretKey> shares;
    for (size_t i{0}; i < 10; i++) {
        ids.push_back(quorum.ids[i]);
        shares.push_back(quorum.Share(i));
    }
    std::vector<CBLSRevealedShares::Weight> weights(ids.size());
    for (size_t i = 0; i < weights.size(); ++i) {
        GetRandBytes(weights[i]);
    }
    bench.minEpochIterations(1).run([&] {
        const auto check{CBLSRevealedShares::Make(quorum.verification_vector, ids, shares, weights)};
        assert(check);
        const size_t half{check->Points() / 2};
        const bool ok{CBLSRevealedShares::Holds(std::array{check->SumOf(0, half), check->SumOf(half, check->Points())})};
        assert(ok);
    });
}
//! Every other member of the quorum complained: the most shares a justification can reveal
void DkgVerifyJustificationAll(benchmark::Bench& bench, BLSCurve curve, size_t size, size_t threshold)
{
    DkgVerifyJustification(bench, curve, size, threshold, size - 1);
}

//! Reading the verification vector of one received contribution off the wire: a public key per
//! coefficient, each decompressed and checked to be in the subgroup. A member does this for every
//! contribution it receives, before it can check anything in it.
void DkgDecodeContribution(benchmark::Bench& bench, BLSCurve curve, size_t size, size_t threshold)
{
    Quorum quorum{curve, 0, threshold};
    const BLSScheme scheme{BLSSchemeOf(curve)};
    std::vector<std::vector<uint8_t>> encoded;
    encoded.reserve(quorum.verification_vector.size());
    for (const CBLSPublicKey& coefficient : quorum.verification_vector) {
        encoded.push_back(coefficient.ToByteVector(scheme));
    }
    bench.minEpochIterations(1).run([&] {
        for (const auto& bytes : encoded) {
            CBLSPublicKey coefficient;
            coefficient.SetBytes(bytes, scheme);
            assert(coefficient.IsValid());
        }
    });
}

//! What tells a contribution of a member from bytes of anyone before any of that is decoded: the
//! hash of the message, one signature decoded and one verification
void DkgAuthenticateContribution(benchmark::Bench& bench, BLSCurve curve, size_t size, size_t threshold)
{
    CBLSSecretKey sk;
    sk.MakeNewKey(curve);
    const CBLSPublicKey pk{sk.GetPublicKey()};
    const BLSScheme scheme{BLSSchemeOf(curve)};
    // type, quorum, member, the vector, an ephemeral key, a seed and a share for every member
    const size_t share_size{CBLSSecretKey::SizeFor(curve) + 12};
    std::vector<uint8_t> message(1 + 32 + 32 + 3 + threshold * CBLSPublicKey::SizeFor(scheme) + CBLSPublicKey::SizeFor(scheme) +
                                 32 + 3 + size * (1 + share_size));
    FastRandomContext().fillrand(MakeWritableByteSpan(message));
    const auto sign_hash = [&] { return (HashWriter{} << message).GetHash(); };
    const auto sig_bytes{sk.Sign(sign_hash()).ToByteVector(scheme)};
    bench.minEpochIterations(1).run([&] {
        CBLSSignature sig;
        sig.SetBytes(sig_bytes, scheme);
        const bool ok{sig.VerifyInsecure(pk, sign_hash())};
        assert(ok);
    });
}

//! Adding up the verification vectors of all members into the quorum's
void DkgAggregateVerificationVectors(benchmark::Bench& bench, BLSCurve curve, size_t size, size_t threshold)
{
    // Every member's vector is a different one in a DKG. Adding points does not depend on
    // which they are, so a handful of vectors stand in for all of them.
    std::vector<Quorum> quorums;
    for (size_t i{0}; i < 4; i++) {
        quorums.emplace_back(curve, 0, threshold);
    }
    bench.minEpochIterations(1).run([&] {
        std::vector<CBLSPublicKey> sum{quorums[0].verification_vector};
        for (size_t member{1}; member < size; member++) {
            const auto& vvec{quorums[member % quorums.size()].verification_vector};
            for (size_t i{0}; i < threshold; i++) {
                sum[i].AggregateInsecure(vvec[i]);
            }
        }
        ankerl::nanobench::doNotOptimizeAway(sum);
    });
}

//! The shared point of the encryption of one DKG share to one member
void KeyExchange(benchmark::Bench& bench, BLSCurve curve)
{
    CBLSSecretKey ephemeral, recipient;
    ephemeral.MakeNewKey(curve);
    recipient.MakeNewKey(curve);
    const CBLSPublicKey recipient_pk{recipient.GetPublicKey()};
    bench.minEpochIterations(bench.output() ? 100 : 1).run([&] {
        CBLSPublicKey shared;
        const bool ok{shared.DHKeyExchange(ephemeral, recipient_pk)};
        assert(ok);
    });
}

//! The signatures of a final commitment that a block carries, with every member a signer: the quorum's, then the
//! members' (llmq::utils::VerifyMembersSig). What ConnectBlock pays for a commitment, less reading it.
void CommitmentInBlock(benchmark::Bench& bench, BLSCurve curve, size_t size, size_t /*threshold*/)
{
    const uint256 hash{GetRandHash()};
    const BLSScheme scheme{BLSSchemeOf(curve)};
    std::vector<CBLSPublicKey> members;
    std::vector<CBLSSignature> sigs;
    for (size_t i{0}; i < size; i++) {
        CBLSSecretKey member;
        member.MakeNewKey(curve);
        members.push_back(member.GetPublicKey());
        sigs.push_back(member.Sign(hash));
    }
    CBLSSecretKey quorum;
    quorum.MakeNewKey(curve);
    const CBLSPublicKey quorum_key{quorum.GetPublicKey()};
    const CBLSSignature quorum_sig{quorum.Sign(hash)};
    const CBLSSignature members_sig{llmq::utils::AggregateMembersSig(sigs, members, hash, scheme)};
    bench.minEpochIterations(1).run([&] {
        const bool quorum_ok{quorum_sig.VerifyInsecure(quorum_key, hash, scheme)};
        assert(quorum_ok);
        const bool members_ok{llmq::utils::VerifyMembersSig(members_sig, members, hash, scheme)};
        assert(members_ok);
    });
}

//! The members' signature as the member that finalises a DKG makes it, of the signatures of every member
void DkgAggregateMembersSig(benchmark::Bench& bench, BLSCurve curve, size_t size, size_t /*threshold*/)
{
    const uint256 hash{GetRandHash()};
    std::vector<CBLSPublicKey> members;
    std::vector<CBLSSignature> sigs;
    for (size_t i{0}; i < size; i++) {
        CBLSSecretKey member;
        member.MakeNewKey(curve);
        members.push_back(member.GetPublicKey());
        sigs.push_back(member.Sign(hash));
    }
    bench.minEpochIterations(1).run([&] {
        const CBLSSignature members_sig{llmq::utils::AggregateMembersSig(sigs, members, hash, BLSSchemeOf(curve))};
        assert(members_sig.IsValid());
    });
}

//! The signatures of a final commitment from a peer, one that names every member as a signer: the quorum's own, which
//! the sender can make for a key of its own, then the members', which is not theirs
void CommitmentSignatures(benchmark::Bench& bench, BLSCurve curve, size_t size, size_t /*threshold*/)
{
    std::vector<CBLSPublicKey> members;
    for (size_t i{0}; i < size; i++) {
        CBLSSecretKey member;
        member.MakeNewKey(curve);
        members.push_back(member.GetPublicKey());
    }
    CBLSSecretKey sender;
    sender.MakeNewKey(curve);
    const CBLSPublicKey quorum_key{sender.GetPublicKey()};
    const uint256 hash{GetRandHash()};
    const CBLSSignature sig{sender.Sign(hash)};
    const BLSScheme scheme{BLSSchemeOf(curve)};
    bench.minEpochIterations(1).run([&] {
        const bool quorum_ok{sig.VerifyInsecure(quorum_key, hash, scheme)};
        assert(quorum_ok);
        const bool members_ok{llmq::utils::VerifyMembersSig(sig, members, hash, scheme)};
        assert(!members_ok);
    });
}

//! The operator keys of a quorum's members as a node has them after a restart, or after it read its masternode list
//! from disk: bytes, decoded when they are first used. What the first commitment of that quorum which the node
//! verifies pays before its signatures, on the thread that verifies it.
void MemberKeysFirstUse(benchmark::Bench& bench, BLSCurve curve, size_t size, size_t /*threshold*/)
{
    const BLSScheme scheme{BLSSchemeOf(curve)};
    DataStream encoded{};
    for (size_t i{0}; i < size; i++) {
        CBLSSecretKey member;
        member.MakeNewKey(curve);
        CBLSLazyPublicKey key;
        key.Set(member.GetPublicKey());
        key.Serialize(encoded, scheme);
    }
    bench.minEpochIterations(1).run([&] {
        DataStream stream{encoded};
        for (size_t i{0}; i < size; i++) {
            CBLSLazyPublicKey key;
            key.Unserialize(stream, scheme);
            const bool valid{key.Get().IsValid()};
            assert(valid);
        }
    });
}
} // namespace

#define BLS_CURVE_BENCH(name, ...)                                                                               \
    static void BLS12381_##name(benchmark::Bench& bench) { __VA_ARGS__(bench, BLSCurve::Bls12_381); }           \
    static void BLS24509_##name(benchmark::Bench& bench)                                                        \
    {                                                                                                            \
        bls24::SetEnabled(true);                                                                                 \
        __VA_ARGS__(bench, BLSCurve::Bls24_509);                                                                 \
    }                                                                                                            \
    BENCHMARK(BLS12381_##name, benchmark::PriorityLevel::HIGH)                                                   \
    BENCHMARK(BLS24509_##name, benchmark::PriorityLevel::HIGH)

#define BLS_QUORUM_BENCH(name, function, size, threshold, priority)                                              \
    static void BLS12381_##name##_##threshold##of##size(benchmark::Bench& bench)                                 \
    {                                                                                                            \
        function(bench, BLSCurve::Bls12_381, size, threshold);                                                   \
    }                                                                                                            \
    static void BLS24509_##name##_##threshold##of##size(benchmark::Bench& bench)                                 \
    {                                                                                                            \
        bls24::SetEnabled(true);                                                                                 \
        function(bench, BLSCurve::Bls24_509, size, threshold);                                                   \
    }                                                                                                            \
    BENCHMARK(BLS12381_##name##_##threshold##of##size, priority)                                                 \
    BENCHMARK(BLS24509_##name##_##threshold##of##size, priority)

// The quorum of 400 is minutes of a sanitizer's time for some steps, and so is that of 100 for the heaviest: they run
// with -priority-level=low or all. Every bench keeps the quorum of 60 in the high priority.
#define BLS_QUORUM_SHAPES_WITH(name, function, priority_of_100)                                                  \
    BLS_QUORUM_BENCH(name, function, 60, 45, benchmark::PriorityLevel::HIGH)                                     \
    BLS_QUORUM_BENCH(name, function, 100, 67, priority_of_100)                                                   \
    BLS_QUORUM_BENCH(name, function, 400, 240, benchmark::PriorityLevel::LOW)
#define BLS_QUORUM_SHAPES(name, function) BLS_QUORUM_SHAPES_WITH(name, function, benchmark::PriorityLevel::HIGH)

BLS_CURVE_BENCH(Sign, Sign)
BLS_CURVE_BENCH(Verify, Verify)
BLS_CURVE_BENCH(PublicKeyOf, PublicKeyOf)
BLS_CURVE_BENCH(Decode, Decode)
BLS_CURVE_BENCH(KeyExchange, KeyExchange)
BLS_QUORUM_SHAPES(PublicKeyShare, PublicKeyShare)
BLS_QUORUM_SHAPES(Recover, Recover)
BLS_QUORUM_SHAPES(DkgContribute, DkgContribute)
BLS_QUORUM_SHAPES(DkgVerifyContribution, DkgVerifyContribution)
BLS_QUORUM_SHAPES(DkgVerifyJustification1, DkgVerifyJustification1)
BLS_QUORUM_SHAPES(DkgVerifyJustification4, DkgVerifyJustification4)
BLS_QUORUM_SHAPES(DkgVerifyJustification10, DkgVerifyJustification10)
BLS_QUORUM_SHAPES(DkgVerifyJustification10InTwoParts, DkgVerifyJustification10InTwoParts)
BLS_QUORUM_SHAPES(DkgVerifyJustificationAll, DkgVerifyJustificationAll)
BLS_QUORUM_SHAPES(DkgAggregateVerificationVectors, DkgAggregateVerificationVectors)
BLS_QUORUM_SHAPES(DkgDecodeContribution, DkgDecodeContribution)
BLS_QUORUM_SHAPES(DkgAuthenticateContribution, DkgAuthenticateContribution)
BLS_QUORUM_SHAPES(CommitmentSignatures, CommitmentSignatures)
BLS_QUORUM_SHAPES(CommitmentInBlock, CommitmentInBlock)
BLS_QUORUM_SHAPES(MemberKeysFirstUse, MemberKeysFirstUse)
BLS_QUORUM_SHAPES(DkgAggregateMembersSig, DkgAggregateMembersSig)
BLS_QUORUM_SHAPES_WITH(DkgCheckCommitmentsSerial, DkgCheckCommitmentsSerial, benchmark::PriorityLevel::LOW)
BLS_QUORUM_SHAPES_WITH(DkgCheckCommitmentsOnPool, DkgCheckCommitmentsOnPool, benchmark::PriorityLevel::LOW)
