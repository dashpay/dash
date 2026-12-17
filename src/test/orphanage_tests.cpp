// Copyright (c) 2011-2022 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <arith_uint256.h>
#include <core_memusage.h>
#include <primitives/transaction.h>
#include <pubkey.h>
#include <script/sign.h>
#include <script/signingprovider.h>
#include <test/util/random.h>
#include <test/util/setup_common.h>
#include <txorphanage.h>

#include <algorithm>
#include <array>
#include <cstdint>

#include <boost/test/unit_test.hpp>

BOOST_FIXTURE_TEST_SUITE(orphanage_tests, TestingSetup)

class TxOrphanageTest : public TxOrphanage
{
public:
    inline size_t CountOrphans() const EXCLUSIVE_LOCKS_REQUIRED(!m_mutex)
    {
        LOCK(m_mutex);
        return m_orphans.size();
    }

    CTransactionRef RandomOrphan() EXCLUSIVE_LOCKS_REQUIRED(!m_mutex)
    {
        LOCK(m_mutex);
        std::map<Wtxid, OrphanTx>::iterator it;
        it = m_orphans.lower_bound(Wtxid::FromUint256(InsecureRand256()));
        if (it == m_orphans.end())
            it = m_orphans.begin();
        return it->second.tx;
    }
};

static void MakeNewKeyWithFastRandomContext(CKey& key)
{
    std::vector<unsigned char> keydata;
    keydata = g_insecure_rand_ctx.randbytes(32);
    key.Set(keydata.data(), keydata.data() + keydata.size(), /*fCompressedIn=*/true);
    assert(key.IsValid());
}

BOOST_AUTO_TEST_CASE(DoS_mapOrphans)
{
    // This test had non-deterministic coverage due to
    // randomly selected seeds.
    // This seed is chosen so that all branches of the function
    // ecdsa_signature_parse_der_lax are executed during this test.
    // Specifically branches that run only when an ECDSA
    // signature's R and S values have leading zeros.
    g_insecure_rand_ctx = FastRandomContext{uint256{33}};

    TxOrphanageTest orphanage;
    CKey key;
    MakeNewKeyWithFastRandomContext(key);
    FillableSigningProvider keystore;
    BOOST_CHECK(keystore.AddKey(key));

    // 50 orphan transactions:
    for (int i = 0; i < 50; i++)
    {
        CMutableTransaction tx;
        tx.vin.resize(1);
        tx.vin[0].prevout.n = 0;
        tx.vin[0].prevout.hash = Txid::FromUint256(InsecureRand256());
        tx.vin[0].scriptSig << OP_1;
        tx.vout.resize(1);
        tx.vout[0].nValue = 1*CENT;
        tx.vout[0].scriptPubKey = GetScriptForDestination(PKHash(key.GetPubKey()));

        orphanage.AddTx(MakeTransactionRef(tx), i);
    }

    // ... and 50 that depend on other orphans:
    for (int i = 0; i < 50; i++)
    {
        CTransactionRef txPrev = orphanage.RandomOrphan();

        CMutableTransaction tx;
        tx.vin.resize(1);
        tx.vin[0].prevout.n = 0;
        tx.vin[0].prevout.hash = txPrev->GetHash();
        tx.vout.resize(1);
        tx.vout[0].nValue = 1*CENT;
        tx.vout[0].scriptPubKey = GetScriptForDestination(PKHash(key.GetPubKey()));
        SignatureData empty;
        BOOST_CHECK(SignSignature(keystore, *txPrev, tx, 0, SIGHASH_ALL, empty));

        orphanage.AddTx(MakeTransactionRef(tx), i);
    }

    // This really-big orphan should be ignored:
    for (int i = 0; i < 10; i++)
    {
        CTransactionRef txPrev = orphanage.RandomOrphan();

        CMutableTransaction tx;
        tx.vout.resize(1);
        tx.vout[0].nValue = 1*CENT;
        tx.vout[0].scriptPubKey = GetScriptForDestination(PKHash(key.GetPubKey()));
        tx.vin.resize(2777);
        for (unsigned int j = 0; j < tx.vin.size(); j++)
        {
            tx.vin[j].prevout.n = j;
            tx.vin[j].prevout.hash = txPrev->GetHash();
        }
        SignatureData empty;
        BOOST_CHECK(SignSignature(keystore, *txPrev, tx, 0, SIGHASH_ALL, empty));
        // Reuse same signature for other inputs
        // (they don't have to be valid for this test)
        for (unsigned int j = 1; j < tx.vin.size(); j++)
            tx.vin[j].scriptSig = tx.vin[0].scriptSig;

        BOOST_CHECK(!orphanage.AddTx(MakeTransactionRef(tx), i));
    }

    // Test EraseOrphansFor:
    for (NodeId i = 0; i < 3; i++)
    {
        size_t sizeBefore = orphanage.CountOrphans();
        orphanage.EraseForPeer(i);
        BOOST_CHECK(orphanage.CountOrphans() < sizeBefore);
    }

    // Test LimitOrphanTxSize() function:
    FastRandomContext rng{/*fDeterministic=*/true};
    orphanage.LimitOrphans(40, rng);
    BOOST_CHECK(orphanage.CountOrphans() <= 40);
    orphanage.LimitOrphans(10, rng);
    BOOST_CHECK(orphanage.CountOrphans() <= 10);
    orphanage.LimitOrphans(0, rng);
    BOOST_CHECK(orphanage.CountOrphans() == 0);
}

BOOST_AUTO_TEST_CASE(SetCandidatesByBlock)
{
    constexpr CAmount tx_fee{1 * CENT};

    TxOrphanageTest orphanage;
    CKey key;
    MakeNewKeyWithFastRandomContext(key);
    CScript scriptPubKey{GetScriptForDestination(PKHash(key.GetPubKey()))};

    // Construct two transactions, the first transaction splits one input into multiple outputs
    // and the second transaction spends the last output of the first transaction (i.e. our orphan).
    // We want our orphan to try and spend from a transaction with more outputs than inputs.
    CMutableTransaction tx_input;
    tx_input.vin.resize(1);
    tx_input.vin[0].prevout.n = 0;
    tx_input.vin[0].prevout.hash = Txid::FromUint256(InsecureRand256());
    tx_input.vin[0].scriptSig << OP_1;
    tx_input.vout.resize(3);
    for (size_t idx{0}; idx < tx_input.vout.size(); idx++) {
        tx_input.vout[idx].nValue = 10 * CENT;
        tx_input.vout[idx].scriptPubKey = scriptPubKey;
    }
    tx_input.vout.back().nValue -= tx_fee;

    CMutableTransaction orphan;
    orphan.vin.resize(1);
    orphan.vin[0].prevout = COutPoint(tx_input.GetHash(), tx_input.vout.size() - 1);
    orphan.vin[0].scriptSig << OP_1;
    orphan.vout.resize(1);
    orphan.vout[0].nValue = tx_input.vout.back().nValue - tx_fee;
    orphan.vout[0].scriptPubKey = scriptPubKey;

    CBlock block;
    block.vtx.push_back(MakeTransactionRef(tx_input));

    // Reprocess orphans based on inclusion of input transaction in block
    BOOST_CHECK(orphanage.AddTx(MakeTransactionRef(orphan), /*peer=*/128));
    orphanage.SetCandidatesByBlock(block);

    // Old SetCandidatesByBlock() behavior cycled through vin instead of vout and would therefore miss the
    // orphan because there are more vouts than vins in the transaction the orphan is attempting to spend.
    // Let's check to make sure this isn't happening again.
    CTransactionRef ref = orphanage.GetTxToReconsider(/*peer=*/-1);
    BOOST_CHECK(orphanage.HaveTx(Assert(ref)->GetHash()));
    BOOST_CHECK_EQUAL(ref->GetHash(), orphan.GetHash());
}

BOOST_AUTO_TEST_CASE(copies_with_other_witnesses)
{
    // Copies of a txid with other witnesses are held apart, by wtxid
    TxOrphanageTest orphanage;
    CMutableTransaction tx;
    tx.vin.emplace_back(COutPoint{Txid::FromUint256(InsecureRand256()), 0});
    tx.vout.emplace_back(1 * CENT, CScript() << OP_TRUE);
    CMutableTransaction copy{tx};
    tx.vin[0].scriptWitness.stack = {{0x01}};
    copy.vin[0].scriptWitness.stack = {{0x02}};
    const CTransactionRef first{MakeTransactionRef(tx)};
    const CTransactionRef second{MakeTransactionRef(copy)};
    BOOST_REQUIRE(first->GetHash() == second->GetHash());
    BOOST_CHECK(orphanage.AddTx(first, /*peer=*/0));
    BOOST_CHECK(orphanage.AddTx(second, /*peer=*/1));
    BOOST_CHECK(!orphanage.AddTx(second, /*peer=*/1));
    BOOST_CHECK(orphanage.HaveTx(first->GetWitnessHash()) && orphanage.HaveTx(second->GetWitnessHash()));
    BOOST_CHECK(!orphanage.HaveTx(first->GetHash()));
    BOOST_CHECK_EQUAL(orphanage.EraseTx(first->GetWitnessHash()), 1);
    BOOST_CHECK(!orphanage.HaveTx(first->GetWitnessHash()) && orphanage.HaveTx(second->GetWitnessHash()));

    // Sizes count the witnesses: a transaction of more than MAX_STANDARD_TX_SIZE bytes with them is not held, and
    // the bound evicts by its bytes with witnesses, or by its memory where that is larger
    CMutableTransaction large{tx};
    large.vin[0].scriptWitness.stack.assign(7, std::vector<unsigned char>(15'000));
    BOOST_CHECK(!orphanage.AddTx(MakeTransactionRef(large), /*peer=*/2));
    CMutableTransaction heavy_mtx{tx};
    heavy_mtx.vin[0].scriptWitness.stack.assign(1, std::vector<unsigned char>(60'000));
    const CTransactionRef heavy{MakeTransactionRef(heavy_mtx)};
    BOOST_CHECK(orphanage.AddTx(heavy, /*peer=*/2));
    FastRandomContext rng{/*fDeterministic=*/true};
    orphanage.LimitOrphans(std::max(::GetSerializeSize(TX_WITH_WITNESS(*heavy)), RecursiveDynamicUsage(*heavy)), rng);
    BOOST_CHECK_EQUAL(orphanage.CountOrphans(), 1U);

    // A witness of many small items counts the memory it takes, which is far more than its bytes
    CMutableTransaction many{tx};
    many.vin[0].scriptWitness.stack.assign(100, std::vector<unsigned char>{0x01});
    const CTransactionRef many_ref{MakeTransactionRef(many)};
    BOOST_REQUIRE_GT(RecursiveDynamicUsage(*many_ref), 10 * ::GetSerializeSize(TX_WITH_WITNESS(*many_ref)));
    orphanage.LimitOrphans(0, rng);
    BOOST_CHECK(orphanage.AddTx(many_ref, /*peer=*/3));
    orphanage.LimitOrphans(2 * ::GetSerializeSize(TX_WITH_WITNESS(*many_ref)), rng);
    BOOST_CHECK_EQUAL(orphanage.CountOrphans(), 0U);
}

BOOST_AUTO_TEST_SUITE_END()
