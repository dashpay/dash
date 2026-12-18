// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <test/util/llmq_tests.h>
#include <test/util/setup_common.h>

#include <bls/bls.h>
#include <chain.h>
#include <chainparams.h>
#include <consensus/merkle.h>
#include <consensus/params.h>
#include <consensus/validation.h>
#include <deploymentstatus.h>
#include <evo/cbtx.h>
#include <evo/evochainstate.h>
#include <evo/evodb.h>
#include <evo/specialtx.h>
#include <evo/specialtxman.h>
#include <gsl/pointers.h>
#include <hash.h>
#include <llmq/blockprocessor.h>
#include <llmq/commitment.h>
#include <llmq/params.h>
#include <primitives/block.h>
#include <primitives/transaction.h>
#include <span.h>
#include <streams.h>
#include <sync.h>
#include <uint256.h>
#include <univalue.h>
#include <util/check.h>
#include <util/strencodings.h>
#include <validation.h>

#include <algorithm>
#include <cstdint>
#include <initializer_list>
#include <limits>
#include <memory>
#include <optional>
#include <stddef.h>
#include <utility>
#include <vector>

#include <boost/test/unit_test.hpp>

using namespace llmq;
using namespace llmq::testutils;

BOOST_AUTO_TEST_SUITE(evo_cbtx_tests)

// Out-of-range bestCLHeightDiff (>= pindex->nHeight) must be rejected with
// "bad-cbtx-cldiff" so that the subsequent GetAncestor() call sees a valid height.
//
// The defensive nullptr branch after GetAncestor() returns "bad-cbtx-cldiff-ancestor".
// That branch is unreachable in practice (the range check guarantees the requested
// ancestor height is in [0, pindex->nHeight - 1], for which GetAncestor() never returns
// nullptr) and cannot be exercised from a unit test: a fake CBlockIndex with no pprev
// would trip GetAncestor()'s `assert(pprev)` while walking, not return nullptr.
BOOST_FIXTURE_TEST_CASE(check_cbtx_best_chainlock_rejects_excessive_height_diff, RegTestingSetup)
{
    const auto& consensus_params = Params().GetConsensus();
    const auto& chain = *WITH_LOCK(::cs_main, return &m_node.chainman->ActiveChain());
    auto& qman = *m_node.chainman->ActiveEvo().qman;
    auto& chainlocks = *Assert(m_node.chainlocks);

    // Coinbase ChainLocks exist only from V20, which is after V19, so this signature is basic.
    // Standalone fake block index with no predecessor, so the prevBlockCoinbaseChainlock
    // branch is skipped and the validation path under test is reached directly.
    CBlockIndex pindex;
    pindex.nHeight = 5;

    // A structurally-valid BLS signature is required for the IsValid() guard.
    CBLSSecretKey sk;
    sk.MakeNewKey();
    CBLSSignature valid_sig = sk.Sign(uint256::ONE);
    BOOST_REQUIRE(valid_sig.IsValid());

    CCbTx cbTx;
    cbTx.nVersion = CCbTx::Version::CLSIG_AND_BALANCE;
    cbTx.bestCLSignature.Set(valid_sig);

    // bestCLHeightDiff == nHeight: lower boundary of the rejected range.
    cbTx.bestCLHeightDiff = static_cast<uint32_t>(pindex.nHeight);
    BlockValidationState state;
    BOOST_CHECK(!CheckCbTxBestChainlock(cbTx, &pindex, consensus_params, chain, qman, chainlocks, *m_node.chainman->ActiveEvo().special_tx, state));
    BOOST_CHECK_EQUAL(state.GetRejectReason(), "bad-cbtx-cldiff");

    // Upper boundary: uint32_t max.
    cbTx.bestCLHeightDiff = std::numeric_limits<uint32_t>::max();
    BlockValidationState state_big;
    BOOST_CHECK(!CheckCbTxBestChainlock(cbTx, &pindex, consensus_params, chain, qman, chainlocks, *m_node.chainman->ActiveEvo().special_tx, state_big));
    BOOST_CHECK_EQUAL(state_big.GetRejectReason(), "bad-cbtx-cldiff");

    // The signature is deserialized lazily, so the payload parser accepts any bytes in its
    // place and CheckCbTx rejects an encoding that is not a signature; the valid signature
    // above and the null encoding pass.
    TxValidationState tx_state;
    BOOST_CHECK(CheckCbTx(cbTx, /*pindexPrev=*/nullptr, CCbTx::Version::CLSIG_AND_BALANCE, tx_state));
    std::vector<uint8_t> sig_bytes(CBLSSignature::SerSize, 0xff);
    DataStream{sig_bytes} >> cbTx.bestCLSignature;
    BOOST_CHECK(!CheckCbTx(cbTx, /*pindexPrev=*/nullptr, CCbTx::Version::CLSIG_AND_BALANCE, tx_state));
    BOOST_CHECK_EQUAL(tx_state.GetRejectReason(), "bad-cbtx-payload");
    std::fill(sig_bytes.begin(), sig_bytes.end(), 0);
    DataStream{sig_bytes} >> cbTx.bestCLSignature;
    TxValidationState null_state;
    BOOST_CHECK(CheckCbTx(cbTx, /*pindexPrev=*/nullptr, CCbTx::Version::CLSIG_AND_BALANCE, null_state));
}

namespace {
CTransactionRef MakeCommitmentTx(const CFinalCommitment& qc, int height)
{
    CFinalCommitmentTxPayload payload;
    payload.nHeight = height;
    payload.commitment = qc;

    CMutableTransaction tx;
    tx.nVersion = 3;
    tx.nType = TRANSACTION_QUORUM_COMMITMENT;
    SetTxPayload(tx, payload);
    return MakeTransactionRef(std::move(tx));
}

uint256 CalcQuorumMerkleRootForCommitment(const CFinalCommitment& qc)
{
    std::vector<uint256> hashes{::SerializeHash(qc)};
    bool mutated{false};
    return ComputeMerkleRoot(hashes, &mutated);
}

CFinalCommitment MakeDistinctCommitment(const Consensus::LLMQParams& params, const uint256& quorum_hash, uint8_t salt)
{
    CFinalCommitment qc = CreateValidCommitment(params, quorum_hash);
    // Force a deterministic difference even if random BLS material collides.
    qc.quorumVvecHash = uint256{std::vector<unsigned char>(32, salt)};
    return qc;
}

CBlock MakeEmptyBlock()
{
    CBlock block;
    block.vtx.emplace_back(MakeTransactionRef(CMutableTransaction{}));
    return block;
}

void ExpectQuorumMerkleRoot(const CBlock& block, const CBlockIndex* pindex, const CQuorumBlockProcessor& qblockman,
                            const CFinalCommitment& qc)
{
    uint256 merkle_root;
    BlockValidationState state;
    BOOST_REQUIRE(CalcCbTxMerkleRootQuorums(block, pindex, qblockman, merkle_root, state));
    BOOST_CHECK_EQUAL(merkle_root.ToString(), CalcQuorumMerkleRootForCommitment(qc).ToString());
}

const CBlockIndex* GenesisIndex(const node::NodeContext& node)
{
    LOCK(cs_main);
    return node.chainman->ActiveChain()[0];
}
} // anonymous namespace

// Activate DIP0003 immediately so GetCommitmentsFromBlock accepts the payload
// at a low height without a long fake chain.
struct Dip3ActiveSetup : public RegTestingSetup {
    Dip3ActiveSetup() :
        RegTestingSetup({"-dip3params=1:1"})
    {
    }
};

// Version 6 is version 5 followed by the witness root and the three fields of the BLS24-509 quorums:
// bestCLScheme (1 byte), bestCLProof (a compact size and its bytes), bls24SwitchHeight (4 bytes)
BOOST_FIXTURE_TEST_CASE(payload_version6_layout, BasicTestingSetup)
{
    const auto repeat{[](const std::string& hex, size_t times) {
        std::string out;
        for (size_t i{0}; i < times; ++i)
            out += hex;
        return out;
    }};
    const auto bytes{[](unsigned char value) { return uint256{std::vector<unsigned char>(32, value)}; }};
    CCbTx cbtx;
    cbtx.nVersion = CCbTx::Version::MERKLE_ROOT_WITNESSES;
    cbtx.nHeight = 160;
    cbtx.merkleRootMNList = bytes(0x11);
    cbtx.merkleRootQuorums = bytes(0x22);
    cbtx.bestCLHeightDiff = 3;
    cbtx.creditPoolBalance = 1000;
    cbtx.merkleRootAssetUnlocks = bytes(0x44);
    cbtx.blockSizeControl = 0x0102030405060708;
    cbtx.blockSizeBuffer = 0x1112131415161718;
    cbtx.blockSizeCounted = 0x21222324;
    cbtx.merkleRootWitnesses = bytes(0x55);
    const std::string version5_fields{"a0000000" + repeat("11", 32) + repeat("22", 32) + "03" + repeat("00", 96) +
                                      "e803000000000000" + repeat("44", 32) + "0807060504030201" + "1817161514131211" +
                                      "24232221"};
    const std::string expected{"0600" + version5_fields + repeat("55", 32) + "00" + "00" + "00000000"};
    BOOST_CHECK_EQUAL(expected.size(), 2U * 265);

    const auto encode{[](const CCbTx& payload) {
        DataStream ss;
        ss << payload;
        return HexStr(ss);
    }};
    const auto decode{[](const std::string& hex) {
        CMutableTransaction tx;
        tx.nVersion = 3;
        tx.nType = TRANSACTION_COINBASE;
        tx.vin.emplace_back(COutPoint{});
        tx.vExtraPayload = ParseHex(hex);
        return DecodeCbTxPayload(CTransaction{tx});
    }};
    BOOST_CHECK_EQUAL(encode(cbtx), expected);
    CCbTx version5{cbtx};
    version5.nVersion = CCbTx::Version::BLOCK_SIZE_STATE;
    BOOST_CHECK_EQUAL(encode(version5), "0500" + version5_fields);

    const auto read{decode(expected)};
    BOOST_REQUIRE(read.has_value());
    BOOST_CHECK(read->HasBlockSizeState());
    BOOST_CHECK(read->HasMerkleRootWitnesses());
    BOOST_CHECK(read->merkleRootWitnesses == cbtx.merkleRootWitnesses);
    BOOST_CHECK_EQUAL(read->blockSizeCounted, cbtx.blockSizeCounted);
    BOOST_CHECK_EQUAL(encode(*read), expected);
    // Neither fewer nor more bytes
    BOOST_CHECK(!decode(expected.substr(0, expected.size() - 2)).has_value());
    BOOST_CHECK(!decode(expected + "00").has_value());

    // The BLS24-509 fields are read and written whatever they hold
    CCbTx quorum_fields{cbtx};
    quorum_fields.bestCLScheme = 1;
    quorum_fields.bestCLProof = {0xab, 0xcd};
    quorum_fields.bls24SwitchHeight = 0x01020304;
    const std::string with_quorum_fields{"0600" + version5_fields + repeat("55", 32) + "01" + "02abcd" + "04030201"};
    BOOST_CHECK_EQUAL(encode(quorum_fields), with_quorum_fields);
    const auto read_quorum_fields{decode(with_quorum_fields)};
    BOOST_REQUIRE(read_quorum_fields.has_value());
    BOOST_CHECK(read_quorum_fields->bestCLProof == quorum_fields.bestCLProof);
    BOOST_CHECK_EQUAL(read_quorum_fields->bls24SwitchHeight, quorum_fields.bls24SwitchHeight);

    // and until that series gives them rules they have to be 0, empty and 0
    const auto check{[](const CCbTx& payload, CCbTx::Version version) {
        TxValidationState state;
        return CheckCbTx(payload, /*pindexPrev=*/nullptr, version, state) ? std::string{} : state.GetRejectReason();
    }};
    BOOST_CHECK_EQUAL(check(cbtx, CCbTx::Version::MERKLE_ROOT_WITNESSES), "");
    BOOST_CHECK_EQUAL(check(cbtx, CCbTx::Version::BLOCK_SIZE_STATE), "bad-cbtx-version");
    BOOST_CHECK_EQUAL(check(version5, CCbTx::Version::MERKLE_ROOT_WITNESSES), "bad-cbtx-version");
    BOOST_CHECK_EQUAL(check(quorum_fields, CCbTx::Version::MERKLE_ROOT_WITNESSES), "bad-cbtx-payload");
    for (int field{0}; field < 3; ++field) {
        CCbTx one{cbtx};
        if (field == 0) one.bestCLScheme = 1;
        if (field == 1) one.bestCLProof = {0};
        if (field == 2) one.bls24SwitchHeight = 1;
        BOOST_CHECK_EQUAL(check(one, CCbTx::Version::MERKLE_ROOT_WITNESSES), "bad-cbtx-payload");
    }
    // A later version is unknown
    CCbTx unknown{cbtx};
    unknown.nVersion = CCbTx::Version::UNKNOWN;
    BOOST_CHECK(decode(encode(unknown)).has_value());
    BOOST_CHECK_EQUAL(check(unknown, CCbTx::Version::MERKLE_ROOT_WITNESSES), "bad-cbtx-version");

    const UniValue json{cbtx.ToJson()};
    BOOST_CHECK_EQUAL(json["version"].getInt<int>(), 6);
    BOOST_CHECK_EQUAL(json["merkleRootWitnesses"].get_str(), cbtx.merkleRootWitnesses.ToString());
    BOOST_CHECK_EQUAL(json["bestCLScheme"].getInt<int>(), 0);
    BOOST_CHECK_EQUAL(json["bestCLProof"].get_str(), "");
    BOOST_CHECK_EQUAL(json["bls24SwitchHeight"].getInt<int>(), 0);
    BOOST_CHECK(version5.ToJson().find_value("merkleRootWitnesses").isNull());
}

// DIP0008 at a height above the first blocks, and v24 active without v20
struct QuorumRootAtSixSetup : public RegTestingSetup {
    QuorumRootAtSixSetup() :
        RegTestingSetup({"-testactivationheight=dip0008@6", "-testactivationheight=v24@1"})
    {
    }
};

// Before v20 a coinbase payload has version 1 until DIP0008 is active for the parent and version 2
// from then on; version 2 is valid before that as well, and v24 changes nothing without v20.
BOOST_FIXTURE_TEST_CASE(cbtx_version_before_v20, QuorumRootAtSixSetup)
{
    const ChainstateManager& chainman{*m_node.chainman};
    std::vector<CBlockIndex> chain(9);
    for (size_t i{0}; i < chain.size(); ++i) {
        chain[i].nHeight = static_cast<int>(i);
        chain[i].pprev = i > 0 ? &chain[i - 1] : nullptr;
    }

    LOCK(::cs_main);
    for (size_t i{0}; i < chain.size(); ++i) {
        const CBlockIndex* const parent{&chain[i]};
        BOOST_REQUIRE(DeploymentActiveAfter(parent, chainman, Consensus::DEPLOYMENT_V24));
        BOOST_REQUIRE(!DeploymentActiveAfter(parent, chainman.GetConsensus(), Consensus::DEPLOYMENT_V20));
        const bool quorum_root{parent->nHeight >= 6};
        const CCbTx::Version version{GetSpecialTxRules(parent, chainman).cbtx_version};
        BOOST_CHECK(version == (quorum_root ? CCbTx::Version::MERKLE_ROOT_QUORUMS : CCbTx::Version::MERKLE_ROOT_MNLIST));

        for (const auto payload_version : {CCbTx::Version::MERKLE_ROOT_MNLIST, CCbTx::Version::MERKLE_ROOT_QUORUMS,
                                           CCbTx::Version::CLSIG_AND_BALANCE, CCbTx::Version::MERKLE_ROOT_ASSETUNLOCKS,
                                           CCbTx::Version::BLOCK_SIZE_STATE}) {
            CCbTx cbtx;
            cbtx.nVersion = payload_version;
            cbtx.nHeight = parent->nHeight + 1;
            TxValidationState state;
            const bool valid{payload_version == CCbTx::Version::MERKLE_ROOT_QUORUMS ||
                             (payload_version == CCbTx::Version::MERKLE_ROOT_MNLIST && !quorum_root)};
            BOOST_CHECK_EQUAL(CheckCbTx(cbtx, parent, version, state), valid);
            BOOST_CHECK_EQUAL(state.GetRejectReason(), valid ? "" : "bad-cbtx-version");
        }
    }
}

// End to end: disconnecting the block that mined a commitment must make a replacement
// commitment for the same quorum base visible, even though the active base-block list
// that keys the caches is unchanged across the swap.
BOOST_FIXTURE_TEST_CASE(qc_hash_cache_invalidated_by_undoblock, Dip3ActiveSetup)
{
    auto& evoDb = *m_node.chainman->ActiveEvo().evodb;
    auto& qblockman = *m_node.chainman->ActiveEvo().quorum_block_processor;
    const auto& params = GetLLMQParams(Consensus::LLMQType::LLMQ_TEST);

    const CBlockIndex* pindex_genesis = GenesisIndex(m_node);
    BOOST_REQUIRE(pindex_genesis != nullptr);
    const uint256 quorum_hash = pindex_genesis->GetBlockHash();

    const CFinalCommitment qc_a = MakeDistinctCommitment(params, quorum_hash, /*salt=*/0x33);
    const CFinalCommitment qc_b = MakeDistinctCommitment(params, quorum_hash, /*salt=*/0x44);
    BOOST_REQUIRE(::SerializeHash(qc_a) != ::SerializeHash(qc_b));

    const uint256 mined_hash_a = GetTestBlockHash(11);
    const uint256 mined_hash_b = GetTestBlockHash(12);
    constexpr int mined_height = 1;

    {
        LOCK(::cs_main);
        auto dbTx = evoDb.BeginTransaction();
        WriteMinedCommitment(evoDb, qc_a, mined_hash_a, mined_height, /*quorum_height=*/0);
        dbTx->Commit();
    }

    CBlockIndex pindex_mined;
    pindex_mined.nHeight = mined_height;
    pindex_mined.pprev = const_cast<CBlockIndex*>(pindex_genesis);
    pindex_mined.phashBlock = &mined_hash_a;

    CBlock block_with_qc = MakeEmptyBlock();
    block_with_qc.vtx.emplace_back(MakeCommitmentTx(qc_a, mined_height));
    const CBlock empty_block = MakeEmptyBlock();

    ExpectQuorumMerkleRoot(empty_block, &pindex_mined, qblockman, qc_a);

    {
        LOCK(cs_main);
        auto dbTx = evoDb.BeginTransaction();
        BOOST_REQUIRE(qblockman.UndoBlock(m_node.chainman->ActiveChainstate(), block_with_qc, &pindex_mined));
        // Install the replacement while the disconnect transaction is still open.
        WriteMinedCommitment(evoDb, qc_b, mined_hash_b, mined_height, /*quorum_height=*/0);
        dbTx->Commit();
    }

    ExpectQuorumMerkleRoot(empty_block, &pindex_mined, qblockman, qc_b);
}

BOOST_AUTO_TEST_SUITE_END()
