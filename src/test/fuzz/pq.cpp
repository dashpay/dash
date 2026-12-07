// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <addresstype.h>
#include <key_io.h>
#include <policy/policy.h>
#include <pqsig/pqscript.h>
#include <pqsig/pqsig.h>
#include <pqsig/retirement.h>
#include <pqsig/shrincs.h>
#include <primitives/transaction.h>
#include <script/interpreter.h>
#include <script/script.h>
#include <script/solver.h>
#include <test/fuzz/FuzzedDataProvider.h>
#include <test/fuzz/fuzz.h>
#include <test/fuzz/util.h>
#include <test/util/setup_common.h>
#include <uint256.h>

#include <array>
#include <cassert>
#include <optional>
#include <vector>

namespace {

struct ValidSignatures {
    std::vector<uint8_t> message;
    shrincs::PubKey shrincs_pubkey{};
    std::vector<uint8_t> shrincs_stateful;
    std::vector<uint8_t> shrincs_stateless;
    pqsig::SlhDsaPubKey slhdsa_pubkey{};
    std::vector<uint8_t> slhdsa;
    pqsig::MlDsa44PubKey mldsa_pubkey{};
    std::vector<uint8_t> mldsa;
    pqsig::MlDsa65PubKey mldsa65_pubkey{};
    std::vector<uint8_t> mldsa65;
};

const ValidSignatures& Valid()
{
    static const ValidSignatures valid = [] {
        ValidSignatures v;
        v.message.assign(32, 0x5a);
        shrincs::Seed seed;
        for (size_t i = 0; i < seed.size(); ++i) seed[i] = static_cast<uint8_t>(i);
        shrincs::SecKey sk;
        bool ok{shrincs::KeyGen(seed, shrincs::SHAPE_UNBALANCED, 8, sk, v.shrincs_pubkey)};
        assert(ok);
        v.shrincs_stateful = *shrincs::Sign(v.message, {}, sk, 3);
        v.shrincs_stateless = *shrincs::Sign(v.message, {}, sk, std::nullopt);
        pqsig::SlhDsaSecKey slh_sk;
        ok = pqsig::SlhDsaKeyGen(seed, slh_sk, v.slhdsa_pubkey);
        assert(ok);
        ok = pqsig::SlhDsaSign(v.message, slh_sk, {}, v.slhdsa);
        assert(ok);
        pqsig::MlDsa44SecKey mldsa_sk;
        ok = pqsig::MlDsa44KeyGen(Span{seed}.first(pqsig::MLDSA44_SEED_SIZE), mldsa_sk, v.mldsa_pubkey);
        assert(ok);
        ok = pqsig::MlDsa44Sign(v.message, mldsa_sk, std::vector<uint8_t>(pqsig::MLDSA44_RND_SIZE, 0), v.mldsa);
        assert(ok);
        pqsig::MlDsa65SecKey mldsa65_sk;
        ok = pqsig::MlDsa65KeyGen(Span{seed}.first(pqsig::MLDSA65_SEED_SIZE), mldsa65_sk, v.mldsa65_pubkey);
        assert(ok);
        ok = pqsig::MlDsa65Sign(v.message, mldsa65_sk, std::vector<uint8_t>(pqsig::MLDSA65_RND_SIZE, 0), v.mldsa65);
        assert(ok);
        return v;
    }();
    return valid;
}

/** Change bytes of a valid signature as the fuzzer says. Returns whether anything changed. */
bool Mutate(FuzzedDataProvider& provider, std::vector<uint8_t>& sig)
{
    const std::vector<uint8_t> original{sig};
    LIMITED_WHILE(provider.remaining_bytes() > 0, 16)
    {
        CallOneOf(
            provider,
            [&] {
                if (sig.empty()) return;
                sig[provider.ConsumeIntegralInRange<size_t>(0, sig.size() - 1)] ^= provider.ConsumeIntegral<uint8_t>();
            },
            [&] { sig.resize(provider.ConsumeIntegralInRange<size_t>(0, sig.size() + 64)); },
            [&] {
                if (sig.empty()) return;
                sig.erase(sig.begin() + provider.ConsumeIntegralInRange<size_t>(0, sig.size() - 1));
            });
    }
    return sig != original;
}

void initialize_pq()
{
    static const auto testing_setup = MakeNoLogFileContext<>();
    SetPQOutputsKnown(true);
    Valid();
}

void initialize_pq_scripts()
{
    SetPQOutputsKnown(true);
}

} // namespace

FUZZ_TARGET(pq_shrincs_verify)
{
    FuzzedDataProvider provider(buffer.data(), buffer.size());
    const std::vector<uint8_t> message{provider.ConsumeBytes<uint8_t>(provider.ConsumeIntegralInRange<size_t>(0, 64))};
    const std::vector<uint8_t> ctx{provider.ConsumeBytes<uint8_t>(provider.ConsumeIntegralInRange<size_t>(0, 300))};
    const std::vector<uint8_t> pubkey{provider.ConsumeBytes<uint8_t>(provider.ConsumeIntegralInRange<size_t>(0, 64))};
    const uint8_t shape{provider.ConsumeIntegral<uint8_t>()};
    const uint8_t depth{provider.ConsumeIntegral<uint8_t>()};
    const std::vector<uint8_t> sig{provider.ConsumeRemainingBytes<uint8_t>()};

    const bool valid{shrincs::Verify(message, sig, ctx, pubkey)};
    assert(valid == shrincs::Verify(message, sig, ctx, pubkey));
    (void)pqsig::ShrincsVerify(message, sig, pubkey);
    (void)shrincs::IsStatelessSignature(sig);
    const std::optional<uint64_t> counter{shrincs::StateCounterFromSignature(sig, shape, depth)};
    if (counter) assert(*counter < shrincs::StatefulCapacity(shape, depth));
    (void)shrincs::SignatureSize(shape, depth, provider.ConsumeBool() ? std::optional<uint64_t>{depth} : std::nullopt);
}

FUZZ_TARGET(pq_shrincs_mutated_signature, .init = initialize_pq)
{
    FuzzedDataProvider provider(buffer.data(), buffer.size());
    const ValidSignatures& valid{Valid()};
    std::vector<uint8_t> sig{provider.ConsumeBool() ? valid.shrincs_stateful : valid.shrincs_stateless};
    std::vector<uint8_t> message{valid.message};
    if (provider.ConsumeBool()) message[provider.ConsumeIntegralInRange<size_t>(0, message.size() - 1)] ^= 1;
    const bool changed{Mutate(provider, sig) || message != valid.message};
    // No other signature of the message, and no signature of another message, may verify
    assert(shrincs::Verify(message, sig, {}, valid.shrincs_pubkey) == !changed);
}

FUZZ_TARGET(pq_slhdsa_verify, .init = initialize_pq)
{
    FuzzedDataProvider provider(buffer.data(), buffer.size());
    const ValidSignatures& valid{Valid()};
    if (provider.ConsumeBool()) {
        std::vector<uint8_t> sig{valid.slhdsa};
        std::vector<uint8_t> message{valid.message};
        if (provider.ConsumeBool()) message[provider.ConsumeIntegralInRange<size_t>(0, message.size() - 1)] ^= 1;
        const bool changed{Mutate(provider, sig) || message != valid.message};
        assert(pqsig::SlhDsaVerify(message, sig, valid.slhdsa_pubkey) == !changed);
    } else {
        const std::vector<uint8_t> message{provider.ConsumeBytes<uint8_t>(provider.ConsumeIntegralInRange<size_t>(0, 64))};
        const std::vector<uint8_t> pubkey{provider.ConsumeBytes<uint8_t>(provider.ConsumeIntegralInRange<size_t>(0, 64))};
        const std::vector<uint8_t> sig{provider.ConsumeRemainingBytes<uint8_t>()};
        (void)pqsig::SlhDsaVerify(message, sig, pubkey);
    }
}

template <typename PubKey, typename VerifyFn>
void FuzzMlDsaVerify(FuzzedDataProvider& provider, const std::vector<uint8_t>& valid_message, const PubKey& valid_pubkey,
                     const std::vector<uint8_t>& valid_sig, VerifyFn verify)
{
    if (provider.ConsumeBool()) {
        std::vector<uint8_t> sig{valid_sig};
        std::vector<uint8_t> message{valid_message};
        if (provider.ConsumeBool()) message[provider.ConsumeIntegralInRange<size_t>(0, message.size() - 1)] ^= 1;
        const bool changed{Mutate(provider, sig) || message != valid_message};
        // The scheme is strongly unforgeable and a signature has one encoding
        assert(verify(message, sig, valid_pubkey, {}) == !changed);
    } else {
        const std::vector<uint8_t> message{provider.ConsumeBytes<uint8_t>(provider.ConsumeIntegralInRange<size_t>(0, 64))};
        const std::vector<uint8_t> context{provider.ConsumeBytes<uint8_t>(provider.ConsumeIntegralInRange<size_t>(0, 300))};
        // A key of the right size, so that the signature is parsed, or of any size
        std::vector<uint8_t> pubkey{valid_pubkey.begin(), valid_pubkey.end()};
        if (provider.ConsumeBool()) {
            (void)Mutate(provider, pubkey);
        } else {
            pubkey = provider.ConsumeBytes<uint8_t>(provider.ConsumeIntegralInRange<size_t>(0, 2 * valid_pubkey.size()));
        }
        std::vector<uint8_t> sig{provider.ConsumeRemainingBytes<uint8_t>()};
        if (!sig.empty() && sig[0] & 1) sig.resize(valid_sig.size());
        const bool verified{verify(message, sig, pubkey, context)};
        assert(verified == verify(message, sig, pubkey, context));
    }
}

FUZZ_TARGET(pq_mldsa_verify, .init = initialize_pq)
{
    FuzzedDataProvider provider(buffer.data(), buffer.size());
    const ValidSignatures& valid{Valid()};
    FuzzMlDsaVerify(provider, valid.message, valid.mldsa_pubkey, valid.mldsa, pqsig::MlDsa44Verify);
}

FUZZ_TARGET(pq_mldsa65_verify, .init = initialize_pq)
{
    FuzzedDataProvider provider(buffer.data(), buffer.size());
    const ValidSignatures& valid{Valid()};
    FuzzMlDsaVerify(provider, valid.message, valid.mldsa65_pubkey, valid.mldsa65, pqsig::MlDsa65Verify);
}

FUZZ_TARGET(pq_leaf_script, .init = initialize_pq_scripts)
{
    FuzzedDataProvider provider(buffer.data(), buffer.size());
    std::vector<CScript> leaves;
    LIMITED_WHILE(provider.ConsumeBool(), 40)
    {
        const std::vector<uint8_t> bytes{provider.ConsumeBytes<uint8_t>(provider.ConsumeIntegralInRange<size_t>(0, 200))};
        leaves.emplace_back(bytes.begin(), bytes.end());

        const CScript& script{leaves.back()};
        if (const auto keys{pqsig::ParseAllOfLeafScript(script)}) {
            assert(!keys->empty());
            for (const pqsig::TypedPubKey& key : *keys) assert(pqsig::IsValidTypedPubKey(key));
            assert(pqsig::AllOfLeafScript(*keys) == script);
        }
        (void)pqsig::IsValidTypedPubKey(bytes);
    }

    const std::optional<pqsig::ScriptTree> tree{pqsig::BuildScriptTree(leaves)};
    assert(tree.has_value() == !leaves.empty());
    if (!tree) return;
    assert(tree->leaves.size() == leaves.size());
    const CScript script_pubkey{pqsig::ScriptForMerkleRoot(tree->root)};
    assert(script_pubkey.IsPayToMerkleRoot());
    CTxDestination dest;
    assert(ExtractDestination(script_pubkey, dest));
    assert(std::get<PQMerkleRoot>(dest) == PQMerkleRoot{tree->root});
    assert(GetScriptForDestination(dest) == script_pubkey);
    for (size_t i = 0; i < leaves.size(); ++i) {
        assert(tree->leaves[i].script == leaves[i]);
        const uint256 leaf_hash{ComputePQLeafHash(PQ_LEAF_VERSION, leaves[i])};
        assert(ComputePQMerkleRoot(tree->leaves[i].control, leaf_hash) == tree->root);
    }
}

FUZZ_TARGET(pq_script_spend, .init = initialize_pq)
{
    FuzzedDataProvider provider(buffer.data(), buffer.size());
    const ValidSignatures& valid{Valid()};

    // A leaf of the fuzzer's choosing, under a root that either commits to it or does not
    const std::vector<uint8_t> leaf_bytes{provider.ConsumeBytes<uint8_t>(provider.ConsumeIntegralInRange<size_t>(0, 600))};
    CScript leaf{leaf_bytes.begin(), leaf_bytes.end()};
    if (provider.ConsumeBool()) {
        leaf = pqsig::AllOfLeafScript({provider.PickValueInArray<pqsig::TypedPubKey>({pqsig::TypedShrincsPubKey(valid.shrincs_pubkey),
                                                                                    pqsig::TypedSlhDsaPubKey(valid.slhdsa_pubkey),
                                                                                    pqsig::TypedMlDsa44PubKey(valid.mldsa_pubkey),
                                                                                    pqsig::TypedMlDsa65PubKey(valid.mldsa65_pubkey)})});
    }
    std::vector<unsigned char> control{static_cast<unsigned char>(provider.ConsumeBool() ? (PQ_LEAF_VERSION | 1) : provider.ConsumeIntegral<uint8_t>())};
    const std::vector<uint8_t> path{provider.ConsumeBytes<uint8_t>(provider.ConsumeIntegralInRange<size_t>(0, 4) * 32 + provider.ConsumeIntegralInRange<size_t>(0, 1))};
    control.insert(control.end(), path.begin(), path.end());

    // The root the control block leads to, if it has a form that leads anywhere: the verifier
    // rejects other sizes before it folds the path, and the function relies on that.
    const bool control_well_formed{(control.size() - PQ_CONTROL_BASE_SIZE) % PQ_CONTROL_NODE_SIZE == 0};
    uint256 root{control_well_formed ? ComputePQMerkleRoot(control, ComputePQLeafHash(control[0] & PQ_LEAF_VERSION_MASK, leaf))
                                     : ConsumeUInt256(provider)};
    if (provider.ConsumeBool()) root = ConsumeUInt256(provider);

    CMutableTransaction tx;
    tx.nVersion = provider.ConsumeIntegralInRange<int16_t>(1, 3);
    tx.nLockTime = provider.ConsumeIntegral<uint32_t>();
    const size_t inputs{provider.ConsumeIntegralInRange<size_t>(1, 3)};
    const size_t in{provider.ConsumeIntegralInRange<size_t>(0, inputs - 1)};
    std::vector<CTxOut> spent;
    for (size_t i = 0; i < inputs; ++i) {
        tx.vin.emplace_back(COutPoint{uint256{static_cast<uint8_t>(i)}, static_cast<uint32_t>(i)}, CScript{}, provider.ConsumeIntegral<uint32_t>());
        spent.emplace_back(ConsumeMoney(provider), pqsig::ScriptForMerkleRoot(root));
    }
    const size_t outputs{provider.ConsumeIntegralInRange<size_t>(0, 2)};
    for (size_t i = 0; i < outputs; ++i) tx.vout.emplace_back(ConsumeMoney(provider), CScript{} << OP_TRUE);

    CScriptWitness witness;
    LIMITED_WHILE(provider.ConsumeBool(), 8)
    {
        CallOneOf(
            provider,
            [&] { witness.stack.push_back(provider.ConsumeBytes<uint8_t>(provider.ConsumeIntegralInRange<size_t>(0, 80))); },
            [&] {
                std::vector<uint8_t> sig{provider.PickValueInArray<std::vector<uint8_t>>({valid.shrincs_stateful, valid.slhdsa, valid.mldsa, valid.mldsa65})};
                sig.push_back(provider.ConsumeIntegral<uint8_t>());
                witness.stack.push_back(std::move(sig));
            });
    }
    if (provider.ConsumeBool()) {
        witness.stack.emplace_back(leaf.begin(), leaf.end());
        witness.stack.push_back(control);
    }
    // The scriptSig that commits to the witness, or something else
    const CScript script_sig{provider.ConsumeBool() ? WitnessCommitmentScript(witness) : ConsumeScript(provider)};
    if (provider.ConsumeBool()) witness.stack.push_back(provider.ConsumeBytes<uint8_t>(provider.ConsumeIntegralInRange<size_t>(0, 80)));
    tx.vin[in].scriptSig = script_sig;
    tx.vin[in].scriptWitness = witness;

    unsigned int flags{provider.ConsumeIntegral<unsigned int>() | SCRIPT_VERIFY_PQ};
    // Callers never ask for a clean stack without P2SH, and the interpreter relies on it
    if (flags & SCRIPT_VERIFY_CLEANSTACK) flags |= SCRIPT_VERIFY_P2SH;
    PrecomputedTransactionData txdata;
    const bool with_spent{provider.ConsumeBool()};
    txdata.Init(tx, with_spent ? std::vector<CTxOut>{spent} : std::vector<CTxOut>{}, /*force=*/provider.ConsumeBool());
    const MutableTransactionSignatureChecker checker{&tx, static_cast<unsigned int>(in), spent[in].nValue, txdata, MissingDataBehavior::FAIL};
    ScriptError err;
    const bool ok{VerifyScript(script_sig, spent[in].scriptPubKey, &witness, flags, checker, &err)};
    assert(ok == (err == SCRIPT_ERR_OK));
    // Nothing is spent but through the scriptSig that commits to the witness it is spent with
    if (ok) assert(script_sig == WitnessCommitmentScript(witness));
    ScriptError err_again;
    assert(VerifyScript(script_sig, spent[in].scriptPubKey, &witness, flags, checker, &err_again) == ok);
    assert(err == err_again);
    // Whatever passes with more rules passes with fewer of the rules that only restrict
    if (ok) {
        const unsigned int relaxed{flags & ~(SCRIPT_VERIFY_ECDSA_RETIRED | SCRIPT_VERIFY_DISCOURAGE_UPGRADABLE_PQ)};
        assert(VerifyScript(script_sig, spent[in].scriptPubKey, &witness, relaxed, checker));
    }
    // Without the post-quantum rules the output is what it was before them: no witness-like
    // program, so its spend does not run the leaf at all.
    (void)VerifyScript(script_sig, spent[in].scriptPubKey, &witness, flags & ~SCRIPT_VERIFY_PQ, checker);

    // The policy and standardness helpers take the same untrusted scripts
    std::vector<std::vector<unsigned char>> solutions;
    (void)Solver(spent[in].scriptPubKey, solutions);
    (void)pqsig::IsTripwireScript(script_sig, pqsig::TripwirePubKey());
}
