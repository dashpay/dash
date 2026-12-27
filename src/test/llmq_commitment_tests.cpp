// Copyright (c) 2025 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <test/util/bls.h>
#include <test/util/llmq_tests.h>
#include <test/util/masternode.h>
#include <test/util/mining.h>
#include <test/util/setup_common.h>

#include <bls/bls.h>
#include <bls/scheme.h>
#include <chain.h>
#include <chainparams.h>
#include <checkqueue.h>
#include <consensus/merkle.h>
#include <consensus/params.h>
#include <consensus/validation.h>
#include <core_io.h>
#include <deploymentstatus.h>
#include <evo/deterministicmns.h>
#include <evo/evochainstate.h>
#include <evo/specialtx.h>
#include <gsl/pointers.h>
#include <key.h>
#include <llmq/blockprocessor.h>
#include <llmq/commitment.h>
#include <llmq/params.h>
#include <llmq/utils.h>
#include <logging.h>
#include <pow.h>
#include <primitives/block.h>
#include <primitives/transaction.h>
#include <script/script.h>
#include <script/solver.h>
#include <span.h>
#include <streams.h>
#include <sync.h>
#include <uint256.h>
#include <univalue.h>
#include <util/check.h>
#include <util/strencodings.h>
#include <validation.h>
#include <validationinterface.h>

#include <boost/test/unit_test.hpp>

#include <algorithm>
#include <array>
#include <functional>
#include <list>
#include <memory>
#include <optional>
#include <stddef.h>
#include <stdint.h>
#include <utility>
#include <vector>

using namespace llmq;
using namespace llmq::testutils;

BOOST_FIXTURE_TEST_SUITE(llmq_commitment_tests, BasicTestingSetup)

// Get test params for use in tests
static const Consensus::LLMQParams& TEST_PARAMS = GetLLMQParams(Consensus::LLMQType::LLMQ_TEST_V17);

BOOST_AUTO_TEST_CASE(commitment_counting_test)
{
    CFinalCommitment commitment;

    // Test empty vectors
    BOOST_CHECK_EQUAL(commitment.CountSigners(), 0);
    BOOST_CHECK_EQUAL(commitment.CountValidMembers(), 0);

    // Test with various patterns
    commitment.signers = {true, false, true, true, false};
    commitment.validMembers = {true, true, false, true, true};

    BOOST_CHECK_EQUAL(commitment.CountSigners(), 3);
    BOOST_CHECK_EQUAL(commitment.CountValidMembers(), 4);

    // Test all true
    commitment.signers = std::vector<bool>(10, true);
    commitment.validMembers = std::vector<bool>(10, true);

    BOOST_CHECK_EQUAL(commitment.CountSigners(), 10);
    BOOST_CHECK_EQUAL(commitment.CountValidMembers(), 10);

    // Test all false
    commitment.signers = std::vector<bool>(10, false);
    commitment.validMembers = std::vector<bool>(10, false);

    BOOST_CHECK_EQUAL(commitment.CountSigners(), 0);
    BOOST_CHECK_EQUAL(commitment.CountValidMembers(), 0);
}

BOOST_AUTO_TEST_CASE(commitment_verify_sizes_test)
{
    CFinalCommitment commitment;
    commitment.llmqType = TEST_PARAMS.type;

    // Test with incorrect sizes (TEST_PARAMS.size is 3, so use a different size)
    commitment.validMembers = std::vector<bool>(5, true);
    commitment.signers = std::vector<bool>(5, true);
    BOOST_CHECK(!commitment.VerifySizes(TEST_PARAMS));

    // Test with correct sizes
    commitment.validMembers = std::vector<bool>(TEST_PARAMS.size, true);
    commitment.signers = std::vector<bool>(TEST_PARAMS.size, true);
    BOOST_CHECK(commitment.VerifySizes(TEST_PARAMS));

    // Test with mismatched sizes
    commitment.validMembers = std::vector<bool>(TEST_PARAMS.size, true);
    commitment.signers = std::vector<bool>(TEST_PARAMS.size + 1, true);
    BOOST_CHECK(!commitment.VerifySizes(TEST_PARAMS));
}

BOOST_FIXTURE_TEST_CASE(commitment_check_undersized_bitset_debug_log_test, RegTestingSetup)
{
    // Catches the OOB-read regression in CheckLLMQCommitment's debug-log loop
    // by capturing log output rather than relying on undefined behaviour to
    // trip a sanitizer. The wire-format validMembers DYNBITSET can deserialize
    // smaller than llmq_params.size; before the clamp the loop iterated up to
    // llmq_params.size and emitted v[0], v[1], ... reading past the bitset.
    // With the clamp an empty bitset must produce "validMembers[]".
    struct LogCaptureGuard {
        const BCLog::CategoryMask saved_categories{LogInstance().GetCategoryMask()};
        std::list<std::function<void(const std::string&)>>::iterator it;
        explicit LogCaptureGuard(std::vector<std::string>& sink)
        {
            LogInstance().EnableCategory(BCLog::LLMQ);
            it = LogInstance().PushBackCallback(
                [&sink](const std::string& msg) { sink.push_back(msg); });
        }
        ~LogCaptureGuard()
        {
            LogInstance().DeleteCallback(it);
            if (!(saved_categories & BCLog::LLMQ)) {
                LogInstance().DisableCategory(BCLog::LLMQ);
            }
        }
    };

    std::vector<std::string> log_lines;
    std::optional<LogCaptureGuard> guard{std::in_place, log_lines};
    BOOST_REQUIRE(LogAcceptDebug(BCLog::LLMQ));

    CFinalCommitmentTxPayload payload;
    payload.nVersion = CFinalCommitmentTxPayload::CURRENT_VERSION;
    // base_index below sits at height 0, so CheckLLMQCommitment expects
    // qcTx.nHeight == 1. Setting it to 2 forces the function to fail with
    // "bad-qc-height" after the pre-validation debug-log block but before
    // LookupBlockIndex / Verify / VerifySizes, which is the path the clamp
    // is meant to harden.
    payload.nHeight = 2;
    payload.commitment.nVersion = CFinalCommitment::LEGACY_BLS_NON_INDEXED_QUORUM_VERSION;
    payload.commitment.llmqType = TEST_PARAMS.type;
    payload.commitment.quorumHash = GetTestQuorumHash(1);
    // TEST_PARAMS.size is 3; an empty bitset models a malformed mined commitment.
    payload.commitment.signers      = std::vector<bool>();
    payload.commitment.validMembers = std::vector<bool>();

    CMutableTransaction mtx;
    mtx.nVersion = CTransaction::SPECIAL_VERSION;
    mtx.nType    = TRANSACTION_QUORUM_COMMITMENT;
    SetTxPayload(mtx, payload);
    const CTransaction tx{mtx};

    // Sanity check that the undersized bitsets survive payload round-trip,
    // so the call below is genuinely exercising the OOB-prone code path.
    const auto opt_round_trip = GetTxPayload<CFinalCommitmentTxPayload>(tx);
    BOOST_REQUIRE(opt_round_trip.has_value());
    BOOST_CHECK_LT(opt_round_trip->commitment.validMembers.size(), static_cast<size_t>(TEST_PARAMS.size));
    BOOST_CHECK_LT(opt_round_trip->commitment.signers.size(),     static_cast<size_t>(TEST_PARAMS.size));

    CBlockIndex base_index;
    base_index.nHeight = 0;

    const llmq::UtilParameters util_params{*m_node.chainman->ActiveEvo().dmnman,
                                           *m_node.chainman->ActiveEvo().qsnapman,
                                           *Assert(m_node.chainman),
                                           &base_index};

    TxValidationState state;
    BOOST_CHECK(!llmq::CheckLLMQCommitment(util_params, *opt_round_trip, state));
    BOOST_CHECK(state.IsInvalid());
    BOOST_CHECK_EQUAL(state.GetRejectReason(), "bad-qc-height");

    // Remove the callback before reading log_lines: callbacks run under the
    // logger mutex from whichever thread logs, and RegTestingSetup has
    // background threads that log concurrently. DeleteCallback takes the same
    // mutex, so after this reset no thread can still be mutating log_lines.
    guard.reset();

    // Locate the validMembers debug line emitted by CheckLLMQCommitment and
    // assert the loop was clamped: with an empty bitset the rendered list must
    // be empty. Old code emitted "v[0]=..." here even though the bitset had no
    // elements, so checking for the absence of "v[0]" pins down the regression.
    const std::string marker = "CFinalCommitment -- CheckLLMQCommitment";
    const auto it = std::find_if(log_lines.begin(), log_lines.end(),
                                 [&marker](const std::string& s) {
                                     return s.find(marker) != std::string::npos;
                                 });
    BOOST_REQUIRE_MESSAGE(it != log_lines.end(),
                          "CheckLLMQCommitment debug line not captured");
    BOOST_CHECK_MESSAGE(it->find("validMembers[]") != std::string::npos,
                        "expected clamped 'validMembers[]', got: " + *it);
    BOOST_CHECK_MESSAGE(it->find("v[0]") == std::string::npos,
                        "unexpected v[0] in clamped log line: " + *it);
}

BOOST_AUTO_TEST_CASE(commitment_serialization_test)
{
    // Test with valid commitment
    CFinalCommitment commitment = CreateValidCommitment(TEST_PARAMS, GetTestQuorumHash(1));

    // Test serialization preserves all fields
    DataStream ss{};
    ss << commitment;

    CFinalCommitment deserialized;
    ss >> deserialized;

    BOOST_CHECK_EQUAL(commitment.llmqType, deserialized.llmqType);
    BOOST_CHECK(commitment.quorumHash == deserialized.quorumHash);
    BOOST_CHECK(commitment.validMembers == deserialized.validMembers);
    BOOST_CHECK(commitment.signers == deserialized.signers);
    BOOST_CHECK(commitment.quorumVvecHash == deserialized.quorumVvecHash);
    BOOST_CHECK(commitment.quorumPublicKey == deserialized.quorumPublicKey);
    BOOST_CHECK(commitment.quorumSig == deserialized.quorumSig);
    BOOST_CHECK(commitment.membersSig == deserialized.membersSig);
    BOOST_CHECK_EQUAL(commitment.IsNull(), deserialized.IsNull());
}

BOOST_AUTO_TEST_CASE(commitment_version_test)
{
    struct Row {
        uint16_t version;
        bool known;
        bool indexed;
        BLSScheme scheme;
    };
    const std::array<Row, 6> rows{{
        {0, false, false, BLSScheme::Basic},
        {1, true, false, BLSScheme::Legacy},
        {2, true, true, BLSScheme::Legacy},
        {3, true, false, BLSScheme::Basic},
        {4, true, true, BLSScheme::Basic},
        {5, false, false, BLSScheme::Basic},
    }};
    for (const auto& row : rows) {
        BOOST_TEST_CONTEXT("version " << row.version)
        {
            CFinalCommitment commitment;
            commitment.nVersion = row.version;
            BOOST_CHECK_EQUAL(commitment.HasKnownVersion(), row.known);
            BOOST_CHECK_EQUAL(commitment.IsIndexed(), row.indexed);
            BOOST_CHECK(commitment.GetBLSScheme() == row.scheme);
            if (row.known) {
                BOOST_CHECK_EQUAL(CFinalCommitment::GetVersion(row.indexed, row.scheme), row.version);
            }
        }
    }
}

BOOST_AUTO_TEST_CASE(commitment_json_test)
{
    CFinalCommitment commitment = CreateValidCommitment(TEST_PARAMS, GetTestQuorumHash(1));

    UniValue json = commitment.ToJson();

    // Verify JSON contains expected fields
    BOOST_CHECK(json.exists("llmqType"));
    BOOST_CHECK(json.exists("quorumHash"));
    BOOST_CHECK(json.exists("signers"));
    BOOST_CHECK(json.exists("validMembers"));
    BOOST_CHECK(json.exists("quorumPublicKey"));
    BOOST_CHECK(json.exists("quorumVvecHash"));
    BOOST_CHECK(json.exists("quorumSig"));
    BOOST_CHECK(json.exists("membersSig"));

    // Verify counts are included
    BOOST_CHECK(json.exists("signersCount"));
    BOOST_CHECK(json.exists("validMembersCount"));

    BOOST_CHECK_EQUAL(json["signersCount"].getInt<int>(), commitment.CountSigners());
    BOOST_CHECK_EQUAL(json["validMembersCount"].getInt<int>(), commitment.CountValidMembers());
}

BOOST_AUTO_TEST_CASE(commitment_bitvector_json_test)
{
    // Test bit vector serialization through JSON output
    CFinalCommitment commitment;
    commitment.llmqType = TEST_PARAMS.type;
    commitment.quorumHash = GetTestQuorumHash(1);

    // Test empty vectors
    commitment.validMembers.clear();
    commitment.signers.clear();
    UniValue json = commitment.ToJson();
    BOOST_CHECK_EQUAL(json["validMembers"].get_str(), "");
    BOOST_CHECK_EQUAL(json["signers"].get_str(), "");

    // Test single byte patterns
    commitment.validMembers = std::vector<bool>(8, false);
    commitment.signers = std::vector<bool>(8, false);
    json = commitment.ToJson();
    BOOST_CHECK_EQUAL(json["validMembers"].get_str(), "00");
    BOOST_CHECK_EQUAL(json["signers"].get_str(), "00");

    commitment.validMembers = std::vector<bool>(8, true);
    commitment.signers = std::vector<bool>(8, true);
    json = commitment.ToJson();
    BOOST_CHECK_EQUAL(json["validMembers"].get_str(), "ff");
    BOOST_CHECK_EQUAL(json["signers"].get_str(), "ff");

    // Test specific patterns
    // Note: Bit order in serialization is LSB first within each byte
    commitment.validMembers = {true, false, true, false, true, false, true, false}; // 0x55 (01010101 in LSB)
    commitment.signers = {false, true, false, true, false, true, false, true};      // 0xAA (10101010 in LSB)
    json = commitment.ToJson();
    BOOST_CHECK_EQUAL(json["validMembers"].get_str(), "55");
    BOOST_CHECK_EQUAL(json["signers"].get_str(), "aa");

    // Test non-byte-aligned sizes (should pad with zeros)
    commitment.validMembers = {true, true, true, true, true}; // 0x1F padded
    commitment.signers = commitment.validMembers;
    json = commitment.ToJson();
    BOOST_CHECK_EQUAL(json["validMembers"].get_str(), "1f");
    BOOST_CHECK_EQUAL(json["signers"].get_str(), "1f");
}

BOOST_AUTO_TEST_CASE(commitment_verify_null_edge_cases)
{
    CFinalCommitment commitment;

    // Fresh commitment should be null
    BOOST_CHECK(commitment.IsNull());

    // Setting quorumHash alone doesn't make it non-null
    // (IsNull() doesn't check quorumHash)
    commitment.quorumHash = GetTestQuorumHash(1);
    BOOST_CHECK(commitment.IsNull());
    commitment.quorumHash.SetNull();

    // Setting llmqType alone doesn't make it non-null
    commitment.llmqType = Consensus::LLMQType::LLMQ_TEST;
    BOOST_CHECK(commitment.IsNull());
    commitment.llmqType = Consensus::LLMQType::LLMQ_NONE;

    // Setting validMembers with true values makes it non-null
    commitment.validMembers = {true};
    BOOST_CHECK(!commitment.IsNull());
    commitment.validMembers.clear();

    // Setting signers with only false values keeps it null
    commitment.signers = {false};
    BOOST_CHECK(commitment.IsNull());

    // Setting signers with true values makes it non-null
    commitment.signers = {true};
    BOOST_CHECK(!commitment.IsNull());
    commitment.signers.clear();

    // Setting quorumPublicKey makes it non-null
    commitment.quorumPublicKey = CreateRandomBLSPublicKey();
    BOOST_CHECK(!commitment.IsNull());

    // Reset and test quorumVvecHash
    commitment = CFinalCommitment{};
    commitment.quorumVvecHash = GetTestQuorumHash(2);
    BOOST_CHECK(!commitment.IsNull());

    // Reset and test signatures
    commitment = CFinalCommitment{};
    commitment.membersSig = CreateRandomBLSSignature();
    BOOST_CHECK(!commitment.IsNull());

    commitment = CFinalCommitment{};
    commitment.quorumSig = CreateRandomBLSSignature();
    BOOST_CHECK(!commitment.IsNull());
}

namespace {

CFinalCommitment NullSizedCommitment(uint16_t version, const CBLSPublicKey& pubkey)
{
    const auto params = Params().GetLLMQ(Consensus::LLMQType::LLMQ_50_60);
    BOOST_REQUIRE(params);
    CFinalCommitment commitment;
    commitment.nVersion = version;
    commitment.llmqType = params->type;
    commitment.signers.assign(params->size, false);
    commitment.validMembers.assign(params->size, false);
    commitment.quorumPublicKey = pubkey;
    return commitment;
}

CFinalCommitment RoundTripWithVersion(const CFinalCommitment& commitment, uint16_t wire_version)
{
    std::vector<unsigned char> buf;
    VectorWriter ds{buf, 0};
    ds << commitment;
    BOOST_REQUIRE_GE(buf.size(), 2U);
    BOOST_REQUIRE_EQUAL(buf[0], static_cast<unsigned char>(commitment.nVersion));
    BOOST_REQUIRE_EQUAL(buf[1], 0);
    buf[0] = static_cast<unsigned char>(wire_version);
    buf[1] = static_cast<unsigned char>(wire_version >> 8);
    DataStream in{buf};
    CFinalCommitment out;
    BOOST_CHECK_NO_THROW(in >> out);
    BOOST_CHECK(in.empty());
    return out;
}

} // namespace

BOOST_AUTO_TEST_CASE(commitment_opposite_scheme_pubkey_deserializes_null)
{
    // Scalar 1's legacy encoding is canonical only under legacy. A basic-version
    // commitment carrying those bytes must drop the key instead of throwing.
    const auto legacy_only = NullSizedCommitment(CFinalCommitment::LEGACY_BLS_NON_INDEXED_QUORUM_VERSION,
                                                 SecretFromScalar(1).GetPublicKey());
    const auto as_basic = RoundTripWithVersion(legacy_only, CFinalCommitment::BASIC_BLS_NON_INDEXED_QUORUM_VERSION);
    BOOST_CHECK(!as_basic.quorumPublicKey.IsValid());
    BOOST_CHECK(!as_basic.quorumSig.IsValid());
    BOOST_CHECK(!as_basic.membersSig.IsValid());
    BOOST_CHECK(as_basic.IsNull());
    BOOST_CHECK(as_basic.VerifyNull(*Params().GetLLMQ(as_basic.llmqType)));

    // Scalar 2's basic encoding is canonical only under basic. Mirror case.
    const auto basic_only = NullSizedCommitment(CFinalCommitment::BASIC_BLS_NON_INDEXED_QUORUM_VERSION,
                                                SecretFromScalar(2).GetPublicKey());
    const auto as_legacy = RoundTripWithVersion(basic_only, CFinalCommitment::LEGACY_BLS_NON_INDEXED_QUORUM_VERSION);
    BOOST_CHECK(!as_legacy.quorumPublicKey.IsValid());
    BOOST_CHECK(!as_legacy.quorumSig.IsValid());
    BOOST_CHECK(!as_legacy.membersSig.IsValid());
    BOOST_CHECK(as_legacy.IsNull());
    BOOST_CHECK(as_legacy.VerifyNull(*Params().GetLLMQ(as_legacy.llmqType)));
}

BOOST_AUTO_TEST_CASE(commitment_mainnet_pre_v19_verifies_legacy_only)
{
    // Mainnet height 1898412, txid 2f9731e46562f18dd1b135b14433b3927e4d3ccc0fb89ecdf27ec8532b44b8d0.
    const std::string raw_tx =
        "03000600000000000000fd55010100acf71c00010004ecf84b2fa47aa7a68074c6002e40d27650465704c0e386700f0000000000000064"
        "ffffffffffffffffffffffff0f64ffffffffffffffffffffffff0f0ee6b155297c084fd6ae7a1551ed69587479c8210007fd86275723a5"
        "f1ea9816faa80da16d18563489e450b9e6fbbb880e1334987cccb3bda273adc5e9d0c335d664e9bb25208ac80e304c1fcdf207db827bd1"
        "63b2a93ea99df01c01c4fb892fe1207ec35f126fc0fe6e52698f59d5005f03af5b0aafd109822d3e1ba616c63a0f0fb3081c4b615696cd"
        "f2b28af910790b89791ebad4b747607195f91b95d4b60596c69aee3845cc49ff4818323d358f806458face507e60f8412792251a7d5b9b"
        "edd62cb27dd48378dd97b52e585845b7c7fa9fe54afe024fb5ca481e38b5d10dd928dd3b459d0057cda002b52d4819f3e37b4cf2a1319d"
        "a0c4142aff6d244109907c9757fed010503d746c4a6ec6e7";
    CMutableTransaction mtx;
    BOOST_REQUIRE(DecodeHexTx(mtx, raw_tx));
    const auto payload = GetTxPayload<CFinalCommitmentTxPayload>(CTransaction{mtx});
    BOOST_REQUIRE(payload);
    const auto& qc = payload->commitment;
    const auto json = qc.ToJson();
    BOOST_CHECK_EQUAL(payload->nHeight, 1898412U);
    BOOST_CHECK_EQUAL(json["version"].getInt<int>(), 1);
    BOOST_CHECK_EQUAL(json["llmqType"].getInt<int>(), 4);
    BOOST_CHECK_EQUAL(json["quorumHash"].get_str(), "000000000000000f7086e3c00457465076d2402e00c67480a6a77aa42f4bf8ec");
    BOOST_CHECK_EQUAL(json["quorumPublicKey"].get_str(), "0ee6b155297c084fd6ae7a1551ed69587479c8210007fd86275723a5f1ea9"
                                                         "816faa80da16d18563489e450b9e6fbbb88");
    BOOST_CHECK_EQUAL(json["quorumVvecHash"].get_str(),
                      "db07f2cd1f4c300ec88a2025bbe964d635c3d0e9c5ad73a2bdb3cc7c9834130e");
    BOOST_CHECK_EQUAL(json["quorumSig"].get_str(), "827bd163b2a93ea99df01c01c4fb892fe1207ec35f126fc0fe6e52698f59d5005f0"
                                                   "3af5b0aafd109822d3e1ba616c63a0f0fb3081c4b615696cdf2b28af910790b8979"
                                                   "1ebad4b747607195f91b95d4b60596c69aee3845cc49ff4818323d358f");
    BOOST_CHECK_EQUAL(json["validMembers"].get_str(), "ffffffffffffffffffffffff0f");
    BOOST_CHECK_EQUAL(json["validMembersCount"].getInt<int>(), 100);

    const uint256 hash_legacy{BuildCommitmentHash(qc.llmqType, qc.quorumHash, qc.validMembers, qc.quorumPublicKey,
                                                  qc.quorumVvecHash, BLSScheme::Legacy)};
    const uint256 hash_basic{BuildCommitmentHash(qc.llmqType, qc.quorumHash, qc.validMembers, qc.quorumPublicKey,
                                                 qc.quorumVvecHash, BLSScheme::Basic)};
    BOOST_CHECK(hash_legacy != hash_basic);
    BOOST_CHECK(qc.quorumSig.VerifyInsecure(qc.quorumPublicKey, hash_legacy, BLSScheme::Legacy));
    BOOST_CHECK(!qc.quorumSig.VerifyInsecure(qc.quorumPublicKey, hash_legacy, BLSScheme::Basic));
    BOOST_CHECK(!qc.quorumSig.VerifyInsecure(qc.quorumPublicKey, hash_basic, BLSScheme::Legacy));
    BOOST_CHECK(!qc.quorumSig.VerifyInsecure(qc.quorumPublicKey, hash_basic, BLSScheme::Basic));
}

namespace {

//! By default v19 activates between the LLMQ_TEST quorum bases at 120 and 168. Each configuration
//! uses a checkpoint matching its null commitment sizes and registers a masternode afterwards.
struct CommitmentSchemeSetup : public TestChainSetup {
    CBLSSecretKey operator_key;

    CommitmentSchemeSetup() :
        CommitmentSchemeSetup{101, {"-dip3params=2:500", "-testactivationheight=v19@150", "-llmqtestparams=1:1"}}
    {
    }

    CommitmentSchemeSetup(int height, const std::vector<const char*>& args) :
        TestChainSetup{height, ChainType::REGTEST, args}
    {
        // Two coinbases have to be mature before a 1000 DASH collateral can be funded.
        mineBlocks(8);
        auto utxos = BuildSimpleUtxoMap(m_coinbase_txns);
        CKey owner_key;
        const auto tx_reg = CreateProRegTx(*Assert(m_node.chainman), utxos, /*port=*/21001, GenerateRandomAddress(),
                                           coinbaseKey, owner_key, operator_key);
        CreateAndProcessBlock({tx_reg}, GetScriptForRawPubKey(coinbaseKey.GetPubKey()));
    }

    //! Member and quorum signatures are chosen separately. Passing the same scheme for both matches
    //! a commitment signed entirely under one scheme.
    CFinalCommitment MakeCommitment(const CBlockIndex* base, BLSScheme member_scheme, BLSScheme quorum_scheme) const
    {
        const auto& chainman = *Assert(m_node.chainman);
        const auto& consensus = chainman.GetConsensus();
        const auto llmq_params = *Assert(Params().GetLLMQ(Consensus::LLMQType::LLMQ_TEST));
        CFinalCommitment qc(llmq_params, base->GetBlockHash());
        qc.nVersion = CFinalCommitment::GetVersion(/*is_rotation_enabled=*/false, BLSSchemeAfter(base, consensus));
        qc.quorumIndex = 0;
        qc.signers.assign(llmq_params.size, true);
        qc.validMembers.assign(llmq_params.size, true);
        qc.quorumPublicKey = operator_key.GetPublicKey();
        const uint256 member_hash = BuildCommitmentHash(llmq_params.type, qc.quorumHash, qc.validMembers,
                                                        qc.quorumPublicKey, qc.quorumVvecHash, member_scheme);
        const uint256 quorum_hash = BuildCommitmentHash(llmq_params.type, qc.quorumHash, qc.validMembers,
                                                        qc.quorumPublicKey, qc.quorumVvecHash, quorum_scheme);
        qc.membersSig = SignBLS(operator_key, member_hash, member_scheme);
        qc.quorumSig = SignBLS(operator_key, quorum_hash, quorum_scheme);
        return qc;
    }

    // An invalid commitment is spliced into the assembler's block. It is never cached, so a
    // rejected fully-signed commitment cannot block the good one.
    std::string RejectReason(const CFinalCommitment& qc, bool wrong_index = false)
    {
        auto& chainman = *Assert(m_node.chainman);
        const auto coinbase_pk = GetScriptForRawPubKey(coinbaseKey.GetPubKey());
        const auto tip_height = [&] { return WITH_LOCK(::cs_main, return chainman.ActiveHeight()); };
        const int height = tip_height() + 1;
        bool replaced = false;
        const auto replace = [&](CBlock& assembled) {
            for (auto& tx : assembled.vtx) {
                if (!tx->IsSpecialTxVersion() || tx->nType != TRANSACTION_QUORUM_COMMITMENT) continue;
                const auto payload = GetTxPayload<CFinalCommitmentTxPayload>(*tx);
                if (!payload || payload->commitment.llmqType != qc.llmqType) continue;
                CFinalCommitmentTxPayload next;
                next.nVersion = CFinalCommitmentTxPayload::CURRENT_VERSION;
                next.nHeight = height;
                next.commitment = qc;
                CMutableTransaction mtx{*tx};
                SetTxPayload(mtx, next);
                tx = MakeTransactionRef(std::move(mtx));
                replaced = true;
                break;
            }
        };
        CBlock block;
        if (wrong_index) {
            // The fixture rebuilds the masternode list and requires a consistent index, so change it afterwards.
            block = CreateBlock({}, coinbase_pk, chainman.ActiveChainstate());
            replace(block);
            block.hashMerkleRoot = BlockMerkleRoot(block);
            while (!CheckProofOfWork(block.GetHash(), block.nBits, chainman.GetConsensus())) ++block.nNonce;
        } else {
            block = CreateBlock({}, coinbase_pk, chainman.ActiveChainstate(), replace);
        }
        BOOST_REQUIRE(replaced);

        const auto shared = std::make_shared<const CBlock>(block);
        BlockValidationStateCatcher catcher{shared->GetHash()};
        const int tip = tip_height();
        m_node.validation_signals->RegisterValidationInterface(&catcher);
        chainman.ProcessNewBlock(shared, /*force_processing=*/true, /*new_block=*/nullptr);
        m_node.validation_signals->UnregisterValidationInterface(&catcher);
        m_node.validation_signals->SyncWithValidationInterfaceQueue();
        BOOST_CHECK_EQUAL(tip_height(), tip);
        BOOST_REQUIRE(catcher.m_state);
        return catcher.m_state->GetRejectReason();
    }
};

struct SingleSignerCommitmentSetup : public CommitmentSchemeSetup {
    SingleSignerCommitmentSetup() :
        CommitmentSchemeSetup{103, {"-dip3params=100:500", "-testactivationheight=v19@109", "-testactivationheight=v20@109",
                                    "-testactivationheight=mn_rr@109", "-llmqtestparams=3:1", "-llmqtestdip0024params=4:1"}}
    {
    }
};

} // namespace

BOOST_FIXTURE_TEST_CASE(commitment_signatures_follow_the_given_scheme, CommitmentSchemeSetup)
{
    ChainstateManager& chainman = *Assert(m_node.chainman);
    auto& dmnman = *m_node.chainman->ActiveEvo().dmnman;
    const CScript coinbase_pk = GetScriptForRawPubKey(coinbaseKey.GetPubKey());

    mineBlocks(168 - WITH_LOCK(::cs_main, return chainman.ActiveHeight()));
    dmnman.UpdatedBlockTip(WITH_LOCK(::cs_main, return chainman.ActiveChain().Tip()));

    const CBlockIndex* legacy_base{WITH_LOCK(::cs_main, return chainman.ActiveChain()[120])};
    const CBlockIndex* basic_base{WITH_LOCK(::cs_main, return chainman.ActiveChain()[168])};
    const auto& consensus = chainman.GetConsensus();
    BOOST_REQUIRE(!DeploymentActiveAfter(legacy_base, consensus, Consensus::DEPLOYMENT_V19));
    BOOST_REQUIRE(DeploymentActiveAfter(basic_base, consensus, Consensus::DEPLOYMENT_V19));

    // The commitment's version, and with it the encoding of its BLS fields, follows the quorum
    // base. The scheme it is signed under is chosen separately.
    auto verify = [&](const CBlockIndex* base, BLSScheme sign_scheme, BLSScheme verify_scheme) {
        const UtilParameters util_params{dmnman, *m_node.chainman->ActiveEvo().qsnapman, chainman, base};
        const CFinalCommitment qc{MakeCommitment(base, sign_scheme, sign_scheme)};
        const bool direct{qc.Verify(util_params, verify_scheme)};

        // Block validation queues the checks instead of running them inline.
        CCheckQueue<utils::BlsCheck> queue{/*batch_size=*/4, /*worker_threads_num=*/0};
        CCheckQueueControl<utils::BlsCheck> control{&queue};
        const bool queued{qc.VerifySignatureAsync(util_params, &control, verify_scheme) && control.Wait()};
        BOOST_CHECK_EQUAL(direct, queued);
        return direct;
    };

    struct Case {
        const CBlockIndex* base;
        BLSScheme sign_scheme;
        BLSScheme verify_scheme;
        bool expected;
    };
    const Case cases[]{
        {legacy_base, BLSScheme::Legacy, BLSScheme::Legacy, true},
        {legacy_base, BLSScheme::Legacy, BLSScheme::Basic, false},
        {legacy_base, BLSScheme::Basic, BLSScheme::Legacy, false},
        // A legacy-version commitment mined after v19 is verified under basic.
        {legacy_base, BLSScheme::Basic, BLSScheme::Basic, true},
        {basic_base, BLSScheme::Basic, BLSScheme::Basic, true},
        {basic_base, BLSScheme::Legacy, BLSScheme::Basic, false},
    };
    for (const auto& c : cases) {
        BOOST_TEST_CONTEXT("base=" << c.base->nHeight << " signed_legacy=" << (c.sign_scheme == BLSScheme::Legacy)
                                   << " verified_legacy=" << (c.verify_scheme == BLSScheme::Legacy))
        {
            BOOST_CHECK_EQUAL(verify(c.base, c.sign_scheme, c.verify_scheme), c.expected);
        }
    }
}

BOOST_FIXTURE_TEST_CASE(mined_commitment_scheme_follows_the_block, CommitmentSchemeSetup)
{
    ChainstateManager& chainman = *Assert(m_node.chainman);
    auto& dmnman = *m_node.chainman->ActiveEvo().dmnman;
    auto& qblockman = *Assert(m_node.chainman->ActiveEvo().quorum_block_processor);
    const CScript coinbase_pk = GetScriptForRawPubKey(coinbaseKey.GetPubKey());
    const auto& consensus = chainman.GetConsensus();

    const auto tip_height = [&] { return WITH_LOCK(::cs_main, return chainman.ActiveHeight()); };
    mineBlocks(129 - tip_height());
    BOOST_REQUIRE_EQUAL(tip_height(), 129);
    dmnman.UpdatedBlockTip(WITH_LOCK(::cs_main, return chainman.ActiveChain().Tip()));

    // A size-1 quorum checks the member signature inline and returns before queueing the quorum
    // signature. ProcessBlock only fails the block from the queue, so the member signature is made
    // under the block scheme and the quorum signature is the one under test.
    const auto accept = [&](const CFinalCommitment& qc, const CBlockIndex* base) {
        BOOST_REQUIRE(qblockman.AddMineableCommitment(qc));
        const int tip = tip_height();
        CreateAndProcessBlock({}, coinbase_pk);
        BOOST_CHECK_EQUAL(tip_height(), tip + 1);
        BOOST_CHECK(WITH_LOCK(::cs_main,
                              return qblockman.HasMinedCommitment(Consensus::LLMQType::LLMQ_TEST, base->GetBlockHash())));
    };

    const CBlockIndex* base_120{WITH_LOCK(::cs_main, return chainman.ActiveChain()[120])};
    BOOST_REQUIRE(!DeploymentActiveAfter(base_120, consensus, Consensus::DEPLOYMENT_V19));
    BOOST_REQUIRE(BLSSchemeAfter(WITH_LOCK(::cs_main, return chainman.ActiveChain().Tip()), consensus) == BLSScheme::Legacy);
    BOOST_CHECK_EQUAL(RejectReason(MakeCommitment(base_120, BLSScheme::Legacy, BLSScheme::Basic)), "bad-qc-invalid");
    BOOST_CHECK(!WITH_LOCK(::cs_main, return qblockman.HasMinedCommitment(Consensus::LLMQType::LLMQ_TEST,
                                                                          base_120->GetBlockHash())));
    accept(MakeCommitment(base_120, BLSScheme::Legacy, BLSScheme::Legacy), base_120);

    mineBlocks(153 - tip_height());
    BOOST_REQUIRE_EQUAL(tip_height(), 153);
    dmnman.UpdatedBlockTip(WITH_LOCK(::cs_main, return chainman.ActiveChain().Tip()));
    const CBlockIndex* base_144{WITH_LOCK(::cs_main, return chainman.ActiveChain()[144])};
    BOOST_REQUIRE(!DeploymentActiveAfter(base_144, consensus, Consensus::DEPLOYMENT_V19));
    BOOST_REQUIRE(BLSSchemeAfter(WITH_LOCK(::cs_main, return chainman.ActiveChain().Tip()), consensus) == BLSScheme::Basic);
    const auto basic_signed = MakeCommitment(base_144, BLSScheme::Basic, BLSScheme::Basic);
    BOOST_CHECK_EQUAL(basic_signed.nVersion,
                      CFinalCommitment::GetVersion(/*is_rotation_enabled=*/false, BLSScheme::Legacy));
    BOOST_CHECK_EQUAL(RejectReason(MakeCommitment(base_144, BLSScheme::Basic, BLSScheme::Legacy)), "bad-qc-invalid");
    accept(basic_signed, base_144);
}

BOOST_FIXTURE_TEST_CASE(single_signer_commitment_signatures, SingleSignerCommitmentSetup)
{
    auto& chainman = *Assert(m_node.chainman);
    auto& evo = chainman.ActiveEvo();
    mineBlocks(179 - WITH_LOCK(::cs_main, return chainman.ActiveHeight()));
    evo.dmnman->UpdatedBlockTip(WITH_LOCK(::cs_main, return chainman.ActiveChain().Tip()));

    for (const auto type : {Consensus::LLMQType::LLMQ_TEST, Consensus::LLMQType::LLMQ_TEST_DIP0024}) {
        const auto params = *Assert(Params().GetLLMQ(type));
        const int index = params.useRotation ? 1 : 0;
        const auto* base = WITH_LOCK(::cs_main, return chainman.ActiveChain()[168 + index]);
        const UtilParameters util_params{*evo.dmnman, *evo.qsnapman, chainman, base};
        CFinalCommitment qc(params, base->GetBlockHash());
        qc.nVersion = CFinalCommitment::GetVersion(params.useRotation, BLSScheme::Basic);
        qc.quorumIndex = index;
        qc.signers[0] = qc.validMembers[0] = true;
        qc.quorumPublicKey = operator_key.GetPublicKey();
        const uint256 hash = BuildCommitmentHash(type, qc.quorumHash, qc.validMembers, qc.quorumPublicKey,
                                                 qc.quorumVvecHash, BLSScheme::Basic);
        qc.quorumSig = operator_key.Sign(hash);
        std::array sigs{qc.quorumSig};
        std::array keys{qc.quorumPublicKey};
        qc.membersSig = CBLSSignature::AggregateSecure(sigs, keys, hash);

        const auto check = [&](const CFinalCommitment& commitment, bool expected) {
            BOOST_CHECK_EQUAL(commitment.Verify(util_params, BLSScheme::Basic), expected);
            CCheckQueue<utils::BlsCheck> queue{4, 1};
            CCheckQueueControl<utils::BlsCheck> control{&queue};
            BOOST_REQUIRE(commitment.VerifySignatureAsync(util_params, &control, BLSScheme::Basic));
            BOOST_CHECK_EQUAL(control.Wait(), expected);
            if (!expected && params.useRotation) BOOST_CHECK_EQUAL(RejectReason(commitment), "bad-qc-invalid");
        };
        check(qc, true);
        auto bad = qc;
        bad.membersSig = qc.quorumSig;
        check(bad, false);
        bad = qc;
        bad.quorumSig = qc.membersSig;
        check(bad, false);
        if (params.useRotation) {
            // The index is checked against the base height, outside the signature queue.
            qc.quorumIndex = 0;
            BOOST_CHECK(!qc.Verify(util_params, BLSScheme::Basic));
            BOOST_CHECK_EQUAL(RejectReason(qc, /*wrong_index=*/true), "bad-qc-invalid");
        }
    }
}

struct DevnetSingleMemberSetup : public TestingSetup {
    DevnetSingleMemberSetup() :
        // Devnet loads two genesis blocks before activating the chain. CheckBlockIndex assumes at most one.
        TestingSetup{ChainType::DEVNET, {"-devnet=single", "-port=21001", "-checkblockindex=0", "-llmqdevnetparams=1:1",
                                         "-minimumdifficultyblocks=200", "-highsubsidyblocks=10", "-highsubsidyfactor=1000"}}
    {
    }
};

BOOST_FIXTURE_TEST_CASE(devnet_single_member_keeps_plain_signature, DevnetSingleMemberSetup)
{
    auto& chainman = *Assert(m_node.chainman);
    auto& evo = chainman.ActiveEvo();
    CKey miner, owner;
    miner.MakeNewKey(true);
    const auto script = GetScriptForRawPubKey(miner.GetPubKey());
    const auto height = [&] { return WITH_LOCK(::cs_main, return chainman.ActiveHeight()); };
    auto first = PrepareBlock(m_node, script);
    BOOST_REQUIRE(!MineBlock(m_node, first).IsNull());
    auto utxos = BuildSimpleUtxoMap({first->vtx[0]});
    while (height() < 105) MineBlock(m_node, script);
    CBLSSecretKey key;
    const auto spent = utxos;
    auto registration = CreateProRegTx(chainman, utxos, 21001, GenerateRandomAddress(), miner, owner, key);
    registration.vout.at(1).nValue -= 10000;
    SignTransaction(registration, spent, miner);
    const auto result = WITH_LOCK(::cs_main, return chainman.ProcessTransaction(MakeTransactionRef(registration)));
    BOOST_REQUIRE_MESSAGE(result.m_result_type == MempoolAcceptResult::ResultType::VALID, result.m_state.ToString());
    while (height() < 120) MineBlock(m_node, script);
    const auto* base = WITH_LOCK(::cs_main, return chainman.ActiveChain().Tip());
    evo.dmnman->UpdatedBlockTip(base);
    const UtilParameters util_params{*evo.dmnman, *evo.qsnapman, chainman, base};
    const auto params = *Assert(Params().GetLLMQ(Consensus::LLMQType::LLMQ_DEVNET));
    CFinalCommitment qc(params, base->GetBlockHash());
    qc.nVersion = CFinalCommitment::GetVersion(false, BLSScheme::Basic);
    qc.signers[0] = qc.validMembers[0] = true;
    qc.quorumPublicKey = key.GetPublicKey();
    qc.membersSig = qc.quorumSig = key.Sign(BuildCommitmentHash(params.type, qc.quorumHash, qc.validMembers,
                                                               qc.quorumPublicKey, qc.quorumVvecHash, BLSScheme::Basic));
    BOOST_CHECK(qc.Verify(util_params, BLSScheme::Basic));
    CCheckQueue<utils::BlsCheck> queue{4, 1};
    CCheckQueueControl<utils::BlsCheck> control{&queue};
    BOOST_REQUIRE(qc.VerifySignatureAsync(util_params, &control, BLSScheme::Basic));
    BOOST_CHECK(control.Wait());
}

BOOST_AUTO_TEST_SUITE_END()
