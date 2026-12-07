// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <bench/bench.h>
#include <consensus/consensus.h>
#include <key.h>
#include <policy/policy.h>
#include <pqsig/pqscript.h>
#include <pqsig/pqsig.h>
#include <pqsig/shrincs.h>
#include <primitives/transaction.h>
#include <script/interpreter.h>
#include <script/script.h>
#include <uint256.h>

#include <array>
#include <cassert>
#include <optional>
#include <vector>

namespace {

constexpr unsigned int PQ_BENCH_FLAGS{STANDARD_SCRIPT_VERIFY_FLAGS | SCRIPT_VERIFY_PQ};
//! The unbalanced tree depth the wallet uses for its SHRINCS keys.
constexpr uint8_t BENCH_SHRINCS_DEPTH{255};

const uint256 BENCH_MESSAGE{uint256S("0x5eed00000000000000000000000000000000000000000000000000000000beef")};

shrincs::Seed BenchSeed(uint8_t tweak)
{
    shrincs::Seed seed;
    for (size_t i = 0; i < seed.size(); ++i) seed[i] = static_cast<uint8_t>(i * 7 + tweak);
    return seed;
}

struct BenchKey {
    uint8_t type{0};
    std::vector<uint8_t> seckey;
    pqsig::TypedPubKey typed;
};

BenchKey BenchShrincsKey(uint8_t tweak = 1)
{
    shrincs::SecKey sk;
    shrincs::PubKey pk;
    const bool ok{shrincs::KeyGen(BenchSeed(tweak), shrincs::SHAPE_UNBALANCED, BENCH_SHRINCS_DEPTH, sk, pk)};
    assert(ok);
    return {pqsig::KEY_TYPE_SHRINCS, {sk.begin(), sk.end()}, pqsig::TypedShrincsPubKey(pk)};
}

BenchKey BenchSlhDsaKey(uint8_t tweak = 1)
{
    pqsig::SlhDsaSecKey sk;
    pqsig::SlhDsaPubKey pk;
    const bool ok{pqsig::SlhDsaKeyGen(BenchSeed(tweak), sk, pk)};
    assert(ok);
    return {pqsig::KEY_TYPE_SLHDSA_SHA2_128S, {sk.begin(), sk.end()}, pqsig::TypedSlhDsaPubKey(pk)};
}

BenchKey BenchMlDsaKey(uint8_t tweak = 1)
{
    pqsig::MlDsa44SecKey sk;
    pqsig::MlDsa44PubKey pk;
    const bool ok{pqsig::MlDsa44KeyGen(Span{BenchSeed(tweak)}.first(pqsig::MLDSA44_SEED_SIZE), sk, pk)};
    assert(ok);
    return {pqsig::KEY_TYPE_MLDSA44, {sk.begin(), sk.end()}, pqsig::TypedMlDsa44PubKey(pk)};
}

BenchKey BenchMlDsa65Key(uint8_t tweak = 1)
{
    pqsig::MlDsa65SecKey sk;
    pqsig::MlDsa65PubKey pk;
    const bool ok{pqsig::MlDsa65KeyGen(Span{BenchSeed(tweak)}.first(pqsig::MLDSA65_SEED_SIZE), sk, pk)};
    assert(ok);
    return {pqsig::KEY_TYPE_MLDSA65, {sk.begin(), sk.end()}, pqsig::TypedMlDsa65PubKey(pk)};
}

struct EccGuard {
    EccGuard() { ECC_Start(); }
    ~EccGuard() { ECC_Stop(); }
};

CKey BenchEcdsaKey()
{
    std::array<unsigned char, 32> secret;
    secret.fill(0x42);
    CKey key;
    key.Set(secret.begin(), secret.end(), /*fCompressedIn=*/true);
    assert(key.IsValid());
    return key;
}

/** A transaction whose every input spends a post-quantum output with one leaf: one that checks one key, unless another is given. */
struct BenchSpend {
    std::vector<CTxOut> spent;
    CMutableTransaction tx;
    PrecomputedTransactionData txdata;
    //! What each witness has below the signature
    std::vector<std::vector<unsigned char>> below_signature;

    BenchSpend(const pqsig::TypedPubKey& typed, size_t inputs, uint32_t salt = 0) : BenchSpend{pqsig::AllOfLeafScript({typed}), inputs, salt} {}

    BenchSpend(const CScript& leaf, size_t inputs, uint32_t salt = 0)
    {
        const auto tree{pqsig::BuildScriptTree({leaf})};
        assert(tree);
        tx.nVersion = 2;
        for (size_t i = 0; i < inputs; ++i) {
            spent.emplace_back(COIN, pqsig::ScriptForMerkleRoot(tree->root));
            tx.vin.emplace_back(COutPoint{uint256{static_cast<uint8_t>(salt + 1)}, static_cast<uint32_t>(i)});
        }
        tx.vout.emplace_back(COIN, CScript{} << OP_TRUE);
        m_leaf = tree->leaves[0];
    }

    template <typename SignFn>
    void SignInputs(uint8_t key_type, SignFn sign)
    {
        txdata = PrecomputedTransactionData{};
        txdata.Init(tx, std::vector<CTxOut>{spent}, /*force=*/true);
        ScriptExecutionData execdata;
        execdata.m_leaf_hash = ComputePQLeafHash(PQ_LEAF_VERSION, m_leaf.script);
        execdata.m_leaf_hash_init = true;
        for (size_t i = 0; i < tx.vin.size(); ++i) {
            uint256 sighash;
            const bool hashed{SignatureHashPQ(sighash, execdata, tx, i, SIGHASH_ALL, key_type, txdata)};
            assert(hashed);
            std::vector<unsigned char> sig{sign(sighash, i)};
            sig.push_back(SIGHASH_ALL);
            tx.vin[i].scriptWitness.stack = below_signature;
            tx.vin[i].scriptWitness.stack.insert(tx.vin[i].scriptWitness.stack.end(), {sig, std::vector<unsigned char>{m_leaf.script.begin(), m_leaf.script.end()}, m_leaf.control});
            tx.vin[i].scriptSig = WitnessCommitmentScript(tx.vin[i].scriptWitness);
        }
    }

    void SignInputs(const BenchKey& key, std::optional<uint64_t> shrincs_state)
    {
        SignInputs(key.type, [&](const uint256& sighash, size_t) {
            std::vector<unsigned char> sig;
            const std::array<unsigned char, pqsig::SIGN_RANDOM_SIZE> random{};
            const bool ok{pqsig::SignTyped(key.type, key.seckey, shrincs_state, random, sighash, sig)};
            assert(ok);
            return sig;
        });
    }

    bool Verify(size_t in) const
    {
        const MutableTransactionSignatureChecker checker{&tx, static_cast<unsigned int>(in), spent[in].nValue, txdata, MissingDataBehavior::ASSERT_FAIL};
        return VerifyScript(tx.vin[in].scriptSig, spent[in].scriptPubKey, &tx.vin[in].scriptWitness, PQ_BENCH_FLAGS, checker);
    }

    size_t InputSize(size_t in) const { return ::GetSerializeSize(tx.vin[in]); }

private:
    pqsig::LeafSpend m_leaf;
};

void ShrincsKeyGen(benchmark::Bench& bench)
{
    const shrincs::Seed seed{BenchSeed(3)};
    bench.run([&] {
        shrincs::SecKey sk;
        shrincs::PubKey pk;
        const bool ok{shrincs::KeyGen(seed, shrincs::SHAPE_UNBALANCED, BENCH_SHRINCS_DEPTH, sk, pk)};
        assert(ok);
    });
}

void ShrincsSign(benchmark::Bench& bench, std::optional<uint64_t> state)
{
    const BenchKey key{BenchShrincsKey()};
    shrincs::SecKey sk;
    std::copy(key.seckey.begin(), key.seckey.end(), sk.begin());
    bench.run([&] {
        const auto sig{shrincs::Sign(BENCH_MESSAGE, {}, sk, state)};
        assert(sig);
    });
}

void ShrincsVerify(benchmark::Bench& bench, std::optional<uint64_t> state)
{
    const BenchKey key{BenchShrincsKey()};
    shrincs::SecKey sk;
    std::copy(key.seckey.begin(), key.seckey.end(), sk.begin());
    const auto sig{shrincs::Sign(BENCH_MESSAGE, {}, sk, state)};
    assert(sig);
    const Span<const unsigned char> pubkey{Span{key.typed}.subspan(1)};
    bench.run([&] {
        const bool ok{pqsig::ShrincsVerify(BENCH_MESSAGE, *sig, pubkey)};
        assert(ok);
    });
}

void ShrincsSignStatefulFirst(benchmark::Bench& bench) { ShrincsSign(bench, 0); }
void ShrincsSignStatefulLast(benchmark::Bench& bench) { ShrincsSign(bench, 255); }
void ShrincsSignStateless(benchmark::Bench& bench) { ShrincsSign(bench, std::nullopt); }
void ShrincsVerifyStatefulFirst(benchmark::Bench& bench) { ShrincsVerify(bench, 0); }
void ShrincsVerifyStatefulLast(benchmark::Bench& bench) { ShrincsVerify(bench, 255); }
void ShrincsVerifyStateless(benchmark::Bench& bench) { ShrincsVerify(bench, std::nullopt); }

void SlhDsaKeyGen(benchmark::Bench& bench)
{
    const shrincs::Seed seed{BenchSeed(5)};
    bench.run([&] {
        pqsig::SlhDsaSecKey sk;
        pqsig::SlhDsaPubKey pk;
        const bool ok{pqsig::SlhDsaKeyGen(seed, sk, pk)};
        assert(ok);
    });
}

void SlhDsaSign(benchmark::Bench& bench)
{
    const BenchKey key{BenchSlhDsaKey()};
    pqsig::SlhDsaSecKey sk;
    std::copy(key.seckey.begin(), key.seckey.end(), sk.begin());
    bench.run([&] {
        std::vector<uint8_t> sig;
        const bool ok{pqsig::SlhDsaSign(BENCH_MESSAGE, sk, {}, sig)};
        assert(ok);
    });
}

void SlhDsaVerify(benchmark::Bench& bench)
{
    const BenchKey key{BenchSlhDsaKey()};
    pqsig::SlhDsaSecKey sk;
    std::copy(key.seckey.begin(), key.seckey.end(), sk.begin());
    std::vector<uint8_t> sig;
    const bool signed_ok{pqsig::SlhDsaSign(BENCH_MESSAGE, sk, {}, sig)};
    assert(signed_ok);
    const Span<const unsigned char> pubkey{Span{key.typed}.subspan(1)};
    bench.run([&] {
        const bool ok{pqsig::SlhDsaVerify(BENCH_MESSAGE, sig, pubkey)};
        assert(ok);
    });
}

const std::vector<uint8_t> BENCH_MLDSA_RND(pqsig::MLDSA44_RND_SIZE, 0);

void MlDsaKeyGen(benchmark::Bench& bench)
{
    const shrincs::Seed seed{BenchSeed(5)};
    bench.run([&] {
        pqsig::MlDsa44SecKey sk;
        pqsig::MlDsa44PubKey pk;
        const bool ok{pqsig::MlDsa44KeyGen(Span{seed}.first(pqsig::MLDSA44_SEED_SIZE), sk, pk)};
        assert(ok);
    });
}

void MlDsaSign(benchmark::Bench& bench)
{
    const BenchKey key{BenchMlDsaKey()};
    pqsig::MlDsa44SecKey sk;
    std::copy(key.seckey.begin(), key.seckey.end(), sk.begin());
    bench.run([&] {
        std::vector<uint8_t> sig;
        const bool ok{pqsig::MlDsa44Sign(BENCH_MESSAGE, sk, BENCH_MLDSA_RND, sig)};
        assert(ok);
    });
}

void MlDsaVerify(benchmark::Bench& bench)
{
    const BenchKey key{BenchMlDsaKey()};
    pqsig::MlDsa44SecKey sk;
    std::copy(key.seckey.begin(), key.seckey.end(), sk.begin());
    std::vector<uint8_t> sig;
    const bool signed_ok{pqsig::MlDsa44Sign(BENCH_MESSAGE, sk, BENCH_MLDSA_RND, sig)};
    assert(signed_ok);
    const Span<const unsigned char> pubkey{Span{key.typed}.subspan(1)};
    bench.run([&] {
        const bool ok{pqsig::MlDsa44Verify(BENCH_MESSAGE, sig, pubkey)};
        assert(ok);
    });
}

void MlDsa65Verify(benchmark::Bench& bench)
{
    const BenchKey key{BenchMlDsa65Key()};
    pqsig::MlDsa65SecKey sk;
    std::copy(key.seckey.begin(), key.seckey.end(), sk.begin());
    std::vector<uint8_t> sig;
    const bool signed_ok{pqsig::MlDsa65Sign(BENCH_MESSAGE, sk, BENCH_MLDSA_RND, sig)};
    assert(signed_ok);
    const Span<const unsigned char> pubkey{Span{key.typed}.subspan(1)};
    bench.run([&] {
        const bool ok{pqsig::MlDsa65Verify(BENCH_MESSAGE, sig, pubkey)};
        assert(ok);
    });
}

/** ECDSA over secp256k1, the scheme the others are compared with. */
void EcdsaVerifyBaseline(benchmark::Bench& bench)
{
    const EccGuard ecc;
    const CKey key{BenchEcdsaKey()};
    const CPubKey pubkey{key.GetPubKey()};
    std::vector<unsigned char> sig;
    const bool signed_ok{key.Sign(BENCH_MESSAGE, sig)};
    assert(signed_ok);
    bench.run([&] {
        const bool ok{pubkey.Verify(BENCH_MESSAGE, sig)};
        assert(ok);
    });
}

void EcdsaSignBaseline(benchmark::Bench& bench)
{
    const EccGuard ecc;
    const CKey key{BenchEcdsaKey()};
    bench.run([&] {
        std::vector<unsigned char> sig;
        const bool ok{key.Sign(BENCH_MESSAGE, sig)};
        assert(ok);
    });
}

/** One whole input: Merkle path, leaf script, signature hash and signature. */
void VerifyInput(benchmark::Bench& bench, const BenchKey& key, std::optional<uint64_t> state)
{
    BenchSpend spend{key.typed, 1};
    spend.SignInputs(key, state);
    bench.unit("input").run([&] {
        const bool ok{spend.Verify(0)};
        assert(ok);
    });
}

void PQVerifyInputShrincsStateful(benchmark::Bench& bench) { VerifyInput(bench, BenchShrincsKey(), 0); }
void PQVerifyInputShrincsStateless(benchmark::Bench& bench) { VerifyInput(bench, BenchShrincsKey(), std::nullopt); }
void PQVerifyInputSlhDsa(benchmark::Bench& bench) { VerifyInput(bench, BenchSlhDsaKey(), std::nullopt); }
void PQVerifyInputMlDsa(benchmark::Bench& bench) { VerifyInput(bench, BenchMlDsaKey(), std::nullopt); }
void PQVerifyInputMlDsa65(benchmark::Bench& bench) { VerifyInput(bench, BenchMlDsa65Key(), std::nullopt); }

void PQVerifyInputEcdsaLeaf(benchmark::Bench& bench)
{
    const EccGuard ecc;
    const CKey key{BenchEcdsaKey()};
    BenchSpend spend{pqsig::TypedEcdsaPubKey(key.GetPubKey()), 1};
    spend.SignInputs(pqsig::KEY_TYPE_ECDSA_EVEN | (key.GetPubKey()[0] & 1), [&](const uint256& sighash, size_t) {
        std::vector<unsigned char> sig;
        const bool ok{key.Sign(sighash, sig)};
        assert(ok);
        return sig;
    });
    bench.unit("input").run([&] {
        const bool ok{spend.Verify(0)};
        assert(ok);
    });
}

/**
 * One input whose leaf verifies one ECDSA signature a hundred times: the spend that asks for
 * the most verifications for its bytes. A check takes two bytes of leaf, and the validation
 * budget asks for fifty bytes of witness for each, which the first item of the witness is
 * for. It counts for 112 of the signature operations of a block (a hundred checks, and one
 * for each 400 bytes), so a block has room for 357 of it.
 */
void PQVerifyInputEcdsaRepeated(benchmark::Bench& bench)
{
    const EccGuard ecc;
    const CKey key{BenchEcdsaKey()};
    CScript leaf;
    leaf << OP_SWAP << OP_DROP << pqsig::TypedEcdsaPubKey(key.GetPubKey());
    for (int i = 0; i < 99; ++i) leaf << OP_2DUP << OP_CHECKSIGVERIFY;
    leaf << OP_CHECKSIG;
    BenchSpend spend{leaf, 1};
    spend.below_signature = {std::vector<unsigned char>(4700)};
    spend.SignInputs(pqsig::KEY_TYPE_ECDSA_EVEN | (key.GetPubKey()[0] & 1), [&](const uint256& sighash, size_t) {
        std::vector<unsigned char> sig;
        const bool ok{key.Sign(sighash, sig)};
        assert(ok);
        return sig;
    });
    assert(CountPQLeafSigChecks(spend.tx.vin[0].scriptWitness) == 100);
    assert(GetPQWitnessSigOpCount(spend.tx.vin[0].scriptWitness) == 112);
    bench.unit("input").run([&] {
        const bool ok{spend.Verify(0)};
        assert(ok);
    });
}

/**
 * The script checks of a block of the largest size, filled with the spends
 * that need the most signature checks for their bytes: first-use SHRINCS
 * signatures. Every input has its own signature, and every transaction is as
 * large as a transaction may be, so the signature hash is computed against
 * the largest set of spent outputs.
 */
void PQVerifyBlockOfShrincsSpends(benchmark::Bench& bench)
{
    const BenchKey key{BenchShrincsKey()};
    BenchSpend probe{key.typed, 1};
    probe.SignInputs(key, 0);
    const size_t input_size{probe.InputSize(0)};
    const size_t inputs_per_tx{(MAX_LEGACY_BLOCK_SIZE - 100) / input_size};
    const size_t tx_count{MaxBlockSize() / (inputs_per_tx * input_size + 100)};

    std::vector<BenchSpend> spends;
    spends.reserve(tx_count);
    for (size_t i = 0; i < tx_count; ++i) {
        spends.emplace_back(key.typed, inputs_per_tx, i);
        spends.back().SignInputs(key, 0);
    }
    bench.unit("block").epochs(3).epochIterations(1).run([&] {
        for (const BenchSpend& spend : spends) {
            // What validation does once per transaction
            PrecomputedTransactionData txdata;
            txdata.Init(spend.tx, std::vector<CTxOut>{spend.spent}, /*force=*/false);
            for (size_t in = 0; in < spend.tx.vin.size(); ++in) {
                const MutableTransactionSignatureChecker checker{&spend.tx, static_cast<unsigned int>(in), spend.spent[in].nValue, txdata, MissingDataBehavior::ASSERT_FAIL};
                const bool ok{VerifyScript(spend.tx.vin[in].scriptSig, spend.spent[in].scriptPubKey, &spend.tx.vin[in].scriptWitness, PQ_BENCH_FLAGS, checker)};
                assert(ok);
            }
        }
    });
}

} // namespace

BENCHMARK(ShrincsKeyGen, benchmark::PriorityLevel::HIGH);
BENCHMARK(ShrincsSignStatefulFirst, benchmark::PriorityLevel::HIGH);
BENCHMARK(ShrincsSignStatefulLast, benchmark::PriorityLevel::HIGH);
BENCHMARK(ShrincsSignStateless, benchmark::PriorityLevel::HIGH);
BENCHMARK(ShrincsVerifyStatefulFirst, benchmark::PriorityLevel::HIGH);
BENCHMARK(ShrincsVerifyStatefulLast, benchmark::PriorityLevel::HIGH);
BENCHMARK(ShrincsVerifyStateless, benchmark::PriorityLevel::HIGH);
BENCHMARK(SlhDsaKeyGen, benchmark::PriorityLevel::HIGH);
BENCHMARK(SlhDsaSign, benchmark::PriorityLevel::HIGH);
BENCHMARK(SlhDsaVerify, benchmark::PriorityLevel::HIGH);
BENCHMARK(MlDsaKeyGen, benchmark::PriorityLevel::HIGH);
BENCHMARK(MlDsaSign, benchmark::PriorityLevel::HIGH);
BENCHMARK(MlDsaVerify, benchmark::PriorityLevel::HIGH);
BENCHMARK(MlDsa65Verify, benchmark::PriorityLevel::HIGH);
BENCHMARK(EcdsaSignBaseline, benchmark::PriorityLevel::HIGH);
BENCHMARK(EcdsaVerifyBaseline, benchmark::PriorityLevel::HIGH);
BENCHMARK(PQVerifyInputShrincsStateful, benchmark::PriorityLevel::HIGH);
BENCHMARK(PQVerifyInputShrincsStateless, benchmark::PriorityLevel::HIGH);
BENCHMARK(PQVerifyInputSlhDsa, benchmark::PriorityLevel::HIGH);
BENCHMARK(PQVerifyInputMlDsa, benchmark::PriorityLevel::HIGH);
BENCHMARK(PQVerifyInputMlDsa65, benchmark::PriorityLevel::HIGH);
BENCHMARK(PQVerifyInputEcdsaLeaf, benchmark::PriorityLevel::HIGH);
BENCHMARK(PQVerifyInputEcdsaRepeated, benchmark::PriorityLevel::HIGH);
BENCHMARK(PQVerifyBlockOfShrincsSpends, benchmark::PriorityLevel::LOW);
