// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <banman.h>
#include <bls/bls.h>
#include <bls/bls_ies.h>
#include <bls24/bls24.h>
#include <chain.h>
#include <chainlock/chainlock.h>
#include <chainlock/clsig.h>
#include <chainparams.h>
#include <coins.h>
#include <consensus/validation.h>
#include <dbwrapper.h>
#include <deploymentstatus.h>
#include <evo/assetlocktx.h>
#include <evo/cbtx.h>
#include <evo/dmnstate.h>
#include <evo/evochainstate.h>
#include <evo/mnhftx.h>
#include <evo/smldiff.h>
#include <evo/specialtx.h>
#include <evo/specialtxman.h>
#include <hash.h>
#include <instantsend/db.h>
#include <instantsend/lock.h>
#include <llmq/blockprocessor.h>
#include <llmq/commitment.h>
#include <llmq/dkgmessages.h>
#include <llmq/dkgsession.h>
#include <llmq/net_quorum.h>
#include <llmq/params.h>
#include <llmq/signhash.h>
#include <llmq/signing.h>
#include <llmq/signing_shares.h>
#include <llmq/utils.h>
#include <masternode/meta.h>
#include <net.h>
#include <net_processing.h>
#include <netmessagemaker.h>
#include <node/protocol_version.h>
#include <primitives/transaction.h>
#include <streams.h>
#include <test/data/bls24_vectors.json.h>
#include <test/util/json.h>
#include <test/util/net.h>
#include <test/util/random.h>
#include <test/util/setup_common.h>
#include <txmempool.h>
#include <util/strencodings.h>
#include <util/time.h>
#include <util/translation.h>
#include <validationinterface.h>
#include <versionbits.h>

#include <univalue.h>

#include <boost/test/unit_test.hpp>

#include <algorithm>
#include <array>
#include <deque>
#include <map>
#include <set>
#include <thread>
#include <vector>

// The structures that carry keys and signatures of the quorums on BLS24-509: what they are
// written as, that what is written is read back as the same, and what they refuse to read.

namespace {
constexpr size_t PK{256};
constexpr size_t SIG{64};
constexpr size_t SK{52};
constexpr size_t PK_381{48};
constexpr size_t SIG_381{96};

CBLSSecretKey NewKey(BLSCurve curve = BLSCurve::Bls24_509)
{
    CBLSSecretKey sk;
    sk.MakeNewKey(curve);
    return sk;
}

template <typename T>
std::vector<uint8_t> Bytes(const T& obj)
{
    DataStream ss{};
    ss << obj;
    return {UCharCast(ss.data()), UCharCast(ss.data() + ss.size())};
}

template <typename T>
T Read(const std::vector<uint8_t>& bytes)
{
    DataStream ss{bytes};
    T obj;
    ss >> obj;
    BOOST_CHECK(ss.empty());
    return obj;
}

template <typename T>
bool Reads(const std::vector<uint8_t>& bytes)
{
    try {
        DataStream ss{bytes};
        T obj;
        ss >> obj;
        return ss.empty();
    } catch (const std::ios_base::failure&) {
        return false;
    }
}

//! Written, read and written again gives the same bytes, of the size given
template <typename T>
std::vector<uint8_t> RoundTrip(const T& obj, size_t expected_size)
{
    const std::vector<uint8_t> bytes{Bytes(obj)};
    BOOST_CHECK_EQUAL(bytes.size(), expected_size);
    BOOST_CHECK(Bytes(Read<T>(bytes)) == bytes);
    return bytes;
}

constexpr Consensus::LLMQType BLS24_TYPE{Consensus::LLMQType::LLMQ_TEST_BLS24};
constexpr Consensus::LLMQType BLS24_ROTATED_TYPE{Consensus::LLMQType::LLMQ_TEST_DIP0024_BLS24};
constexpr Consensus::LLMQType BASE_TYPE{Consensus::LLMQType::LLMQ_TEST};
} // namespace

//! The curve is off on a network that has not configured it, as regtest has not by default
struct Bls24TestingSetup : BasicTestingSetup {
    //! What the parameters that BasicTestingSetup selected say
    const bool m_was_enabled{bls24::Enabled()};
    Bls24TestingSetup() { bls24::SetEnabled(true); }
    ~Bls24TestingSetup() { bls24::SetEnabled(m_was_enabled); }
};

BOOST_FIXTURE_TEST_SUITE(bls24_llmq_tests, Bls24TestingSetup)

BOOST_AUTO_TEST_CASE(quorum_types_name_their_curve)
{
    // 111 is taken by another implementation and stays unused
    BOOST_CHECK(!Consensus::IsBls24LLMQ(static_cast<Consensus::LLMQType>(111)));
    size_t count{0};
    for (const auto& params : Consensus::available_llmqs) {
        const uint8_t value{static_cast<uint8_t>(params.type)};
        // The numbers reserved for the curve: 110 to 119 and 140 to 149. 140 and 141 are retired
        BOOST_CHECK_EQUAL(params.bls24, value == 110 || (value >= 112 && value <= 119) || (value >= 142 && value <= 144));
        BOOST_CHECK(value != 140 && value != 141);
        BOOST_CHECK_EQUAL(Consensus::IsBls24LLMQ(params.type), params.bls24);
        BOOST_CHECK(llmq::GetBLSScheme(params.type) == (params.bls24 ? BLSScheme::Bls24 : BLSScheme::Basic));
        // A member left out of a commitment is penalised by a type on BLS12-381 until the quorums on BLS24-509 sign,
        // and by a type on BLS24-509 from then: by one curve at a time. A type on BLS24-509 penalises by its own
        // default: the regtest and devnet shapes do, the shapes whose DKG has not been measured do not.
        Consensus::Params consensus;
        const bool measured{params.size <= 12};
        BOOST_CHECK_EQUAL(params.dkgPoSePenalty, !params.bls24 || measured);
        for (const bool bls24_signing : {false, true}) {
            BOOST_CHECK_EQUAL(llmq::CommitmentPenalisesMembers(consensus, params, bls24_signing, /*height=*/1000, /*switch_height=*/500),
                              params.bls24 ? measured && bls24_signing : !bls24_signing);
        }
        // A network turns the penalty of a type on BLS24-509 on from a height, or off, and that of no other type.
        // No height that it names makes such a type penalise before the quorums on BLS24-509 sign.
        consensus.bls24DkgPoSeHeights[params.type] = 1000;
        BOOST_CHECK_EQUAL(llmq::CommitmentPenalisesMembers(consensus, params, /*bls24_signing=*/true, 999, /*switch_height=*/500), false);
        BOOST_CHECK_EQUAL(llmq::CommitmentPenalisesMembers(consensus, params, /*bls24_signing=*/true, 1000, /*switch_height=*/500), params.bls24);
        BOOST_CHECK_EQUAL(llmq::CommitmentPenalisesMembers(consensus, params, /*bls24_signing=*/false, 999, /*switch_height=*/500), !params.bls24);
        BOOST_CHECK_EQUAL(llmq::CommitmentPenalisesMembers(consensus, params, /*bls24_signing=*/false, 1000, /*switch_height=*/500),
                          !params.bls24);
        consensus.bls24DkgPoSeHeights[params.type] = 0;
        BOOST_CHECK_EQUAL(llmq::CommitmentPenalisesMembers(consensus, params, /*bls24_signing=*/false, 1000, /*switch_height=*/500),
                          !params.bls24);
        consensus.bls24DkgPoSeHeights[params.type] = -1;
        BOOST_CHECK_EQUAL(llmq::CommitmentPenalisesMembers(consensus, params, /*bls24_signing=*/true, 1000000, /*switch_height=*/500), false);
        BOOST_CHECK_EQUAL(llmq::CommitmentPenalisesMembers(consensus, params, /*bls24_signing=*/false, 1000000, /*switch_height=*/500),
                          !params.bls24);
        // Or from a number of blocks after the switch that the chain decides, for a network that knows no height of
        // its switch when its release is made: not before that block, and never on a chain that has decided none
        consensus.bls24DkgPoSeHeights.erase(params.type);
        consensus.bls24DkgPoSeAfterSwitch[params.type] = 300;
        BOOST_CHECK_EQUAL(llmq::CommitmentPenalisesMembers(consensus, params, /*bls24_signing=*/true, 799, /*switch_height=*/500), false);
        BOOST_CHECK_EQUAL(llmq::CommitmentPenalisesMembers(consensus, params, /*bls24_signing=*/true, 800, /*switch_height=*/500), params.bls24);
        BOOST_CHECK_EQUAL(llmq::CommitmentPenalisesMembers(consensus, params, /*bls24_signing=*/true, 800, /*switch_height=*/501), false);
        BOOST_CHECK_EQUAL(llmq::CommitmentPenalisesMembers(consensus, params, /*bls24_signing=*/true, 1000000, /*switch_height=*/0), false);
        BOOST_CHECK_EQUAL(llmq::CommitmentPenalisesMembers(consensus, params, /*bls24_signing=*/false, 800, /*switch_height=*/0), !params.bls24);
        if (params.bls24) BOOST_CHECK_EQUAL(consensus.Bls24DkgPoSeHeight(params), -1);
        // The largest number of blocks a network can name means never, at every height
        consensus.bls24DkgPoSeAfterSwitch[params.type] = std::numeric_limits<int>::max();
        for (const int height : {800, 1'000'000, std::numeric_limits<int>::max()}) {
            BOOST_CHECK_EQUAL(llmq::CommitmentPenalisesMembers(consensus, params, /*bls24_signing=*/true, height, /*switch_height=*/500), false);
        }
        consensus.bls24DkgPoSeAfterSwitch[params.type] = 300;
        // What a type of mainnet's sizes is, for the members' connections and the relay of a recovered signature
        BOOST_CHECK_EQUAL(Consensus::IsMainnetSizedLLMQ(params.type),
                          params.size >= 100 || params.type == Consensus::LLMQType::LLMQ_NONE);
        if (!params.bls24) continue;
        count++;
        const std::string_view name{params.name};
        BOOST_REQUIRE(name.ends_with("_bls24"));
        // A complaint may name as many members as the quorum has above its threshold. Not fewer: members too few
        // to keep the quorum from signing could then deal a member wrong shares that it may not complain of.
        const size_t names{llmq::CDKGSession::MaxComplaintsOfMember(params, params.size)};
        BOOST_CHECK_EQUAL(names + params.threshold, static_cast<size_t>(params.size));
        BOOST_CHECK(names >= 1 && names >= static_cast<size_t>(params.size - params.minSize));
        BOOST_CHECK_EQUAL(llmq::CDKGSession::MaxComplaintsOfMember(params, params.minSize),
                          names - (params.size - params.minSize));
        BOOST_CHECK_EQUAL(llmq::CDKGSession::MaxComplaintsOfMember(params, params.threshold), 0U);
        BOOST_CHECK_EQUAL(params.dkgMiningWindowStart,
                          5 * params.dkgPhaseBlocks + (params.useRotation ? params.signingActiveQuorumCount : 0));
        BOOST_CHECK(params.dkgMiningWindowEnd < params.dkgInterval);
        // Two types are shapes of their own, for the roles that types of 400 members have on BLS12-381: the life
        // and the turnover of those, a quarter of the members, and phases as long as a member of 100 needs
        if (params.type == Consensus::LLMQType::LLMQ_100_67_CL_BLS24 || params.type == Consensus::LLMQType::LLMQ_100_85_BLS24) {
            const bool chainlocks{params.type == Consensus::LLMQType::LLMQ_100_67_CL_BLS24};
            const auto& role{*std::ranges::find_if(Consensus::available_llmqs, [&](const auto& other) {
                return other.type == (chainlocks ? Consensus::LLMQType::LLMQ_400_60 : Consensus::LLMQType::LLMQ_400_85);
            })};
            BOOST_CHECK_EQUAL(params.size, 100);
            BOOST_CHECK_EQUAL(params.threshold, chainlocks ? 67 : 85);
            BOOST_CHECK_EQUAL(params.minSize, chainlocks ? 80 : 88);
            BOOST_CHECK(!params.useRotation);
            BOOST_CHECK_EQUAL(params.dkgInterval, role.dkgInterval);
            BOOST_CHECK_EQUAL(params.signingActiveQuorumCount, role.signingActiveQuorumCount);
            BOOST_CHECK_EQUAL(params.keepOldConnections, role.keepOldConnections);
            BOOST_CHECK_EQUAL(params.keepOldKeys, role.keepOldKeys);
            BOOST_CHECK_EQUAL(params.dkgMiningWindowEnd - params.dkgMiningWindowStart,
                              role.dkgMiningWindowEnd - role.dkgMiningWindowStart);
            BOOST_CHECK_EQUAL(params.dkgPhaseBlocks, chainlocks ? 10 : 11);
            BOOST_CHECK_EQUAL(names, chainlocks ? 33U : 15U);
            continue;
        }
        // Every other has the shape of the type whose name it extends
        const auto base{std::ranges::find_if(Consensus::available_llmqs, [&](const auto& other) {
            return other.name == name.substr(0, name.size() - 6);
        })};
        BOOST_REQUIRE(base != Consensus::available_llmqs.end());
        BOOST_CHECK_EQUAL(base->size, params.size);
        BOOST_CHECK_EQUAL(base->minSize, params.minSize);
        BOOST_CHECK_EQUAL(base->threshold, params.threshold);
        BOOST_CHECK_EQUAL(base->useRotation, params.useRotation);
        // The phases of a DKG are as long as a member of the shape needs on this curve: those of the type on
        // BLS12-381 for the shapes of regtest and devnets and for 25 members, longer for 50 and more, and longer
        // again for the rotating type of 60, whose 32 DKGs of a cycle begin a block apart and overlap at a member.
        // A DKG is six phases and the blocks in which its commitment is mined, and all of it lies between two DKGs.
        const int phase_blocks{params.size >= 100 ? 5
                               : params.size >= 50  ? (params.useRotation ? 6 : 3)
                                                    : 2};
        BOOST_CHECK_EQUAL(params.dkgPhaseBlocks, phase_blocks);
        BOOST_CHECK(params.dkgPhaseBlocks >= base->dkgPhaseBlocks);
        BOOST_CHECK_EQUAL(params.dkgMiningWindowEnd - params.dkgMiningWindowStart,
                          base->dkgMiningWindowEnd - base->dkgMiningWindowStart);
        // One shape does not fit the time between two DKGs of its type on BLS12-381 and has twice that, with half
        // as many quorums for the same time
        const int stretch{params.type == Consensus::LLMQType::LLMQ_100_67_BLS24 ? 2 : 1};
        BOOST_CHECK_EQUAL(params.dkgInterval, stretch * base->dkgInterval);
        BOOST_CHECK_EQUAL(params.signingActiveQuorumCount * stretch, base->signingActiveQuorumCount);
        if (params.type == Consensus::LLMQType::LLMQ_100_67_BLS24) BOOST_CHECK_EQUAL(names, 33U);
        if (params.type == Consensus::LLMQType::LLMQ_TEST_DIP0024_BLS24) BOOST_CHECK_EQUAL(names, 1U);
    }
    BOOST_CHECK_EQUAL(count, 12U);
    BOOST_CHECK(!Consensus::IsBls24LLMQ(Consensus::LLMQType::LLMQ_NONE));

    // The data of old quorums is cleaned up at a block at which no type of the chain is in a phase of a DKG. With
    // mainnet's types, which are on BLS12-381, that is block 58 of every 576, as develop has it. With the six
    // shapes on BLS24-509 beside them it is 87: at 58 the last indices of the rotating type are in their
    // commitment phase, and the next block at which every type is past its phases is the 40th of a DKG of the
    // Platform shape, which runs one every 48 blocks.
    const auto main_params{CreateChainParams(ArgsManager{}, ChainType::MAIN)};
    std::vector<Consensus::LLMQParams> llmqs{main_params->GetConsensus().llmqs};
    BOOST_CHECK(std::ranges::none_of(llmqs, [](const auto& params) { return params.bls24; }));
    BOOST_CHECK_EQUAL(llmq::QuorumDataCleanupOffset(llmqs), 58);
    for (const auto& params : Consensus::available_llmqs) {
        if (params.bls24 && params.size >= 25) llmqs.push_back(params);
    }
    BOOST_CHECK_EQUAL(llmqs.size(), main_params->GetConsensus().llmqs.size() + 6);
    const int offset{llmq::QuorumDataCleanupOffset(llmqs)};
    BOOST_CHECK_EQUAL(offset, 87);
    for (const auto& params : llmqs) {
        BOOST_CHECK(offset % params.dkgInterval >= params.dkgMiningWindowStart);
        if (params.type == Consensus::LLMQType::LLMQ_60_75_BLS24) BOOST_CHECK(58 < params.dkgMiningWindowStart);
    }
    // The block is one of every 576. A type whose DKGs do not repeat with that has its phases at another block of
    // each 576, and nothing is said for it: develop's block
    llmqs.back().dkgInterval = 100;
    BOOST_CHECK_EQUAL(llmq::QuorumDataCleanupOffset(llmqs), 58);
}

BOOST_AUTO_TEST_CASE(pqai2_and_the_types_go_together)
{
    // Mainnet has neither the deployment nor the quorum types on the curve
    const auto& defaults{Params().GetConsensus()};
    BOOST_CHECK_EQUAL(VersionBitsCache::Mask(defaults, Consensus::DEPLOYMENT_PQAI2), uint32_t{1} << 17);
    BOOST_CHECK_EQUAL(defaults.vDeployments[Consensus::DEPLOYMENT_PQAI2].nStartTime, Consensus::BIP9Deployment::NEVER_ACTIVE);
    BOOST_CHECK(!defaults.HasBls24Quorums());

    // Regtest and devnets have both. The types that take over a role run DKGs, and a test may leave a role with
    // BLS12-381. On a devnet the shapes of the other networks are there and have no role
    CChainParams::RegTestOptions options;
    const auto regtest{CChainParams::RegTest(options)};
    BOOST_CHECK(regtest->GetConsensus().HasBls24Quorums());
    BOOST_CHECK(regtest->GetConsensus().HasBls24Role(Consensus::LLMQType::LLMQ_TEST_PLATFORM_BLS24));
    options.bls24.llmq_platform = "none";
    const auto without_platform{CChainParams::RegTest(options)};
    BOOST_CHECK(!without_platform->GetConsensus().HasBls24Role(Consensus::LLMQType::LLMQ_TEST_PLATFORM_BLS24));
    BOOST_CHECK(without_platform->GetConsensus().HasBls24Role(BLS24_TYPE));
    BOOST_CHECK(!without_platform->GetConsensus().HasBls24Role(Consensus::LLMQType::LLMQ_NONE));
    CChainParams::DevNetOptions devnet_options;
    devnet_options.name = "bls24";
    const auto devnet{CChainParams::DevNet(devnet_options)};
    BOOST_CHECK(devnet->GetConsensus().HasBls24Quorums());
    for (const auto& params : devnet->GetConsensus().llmqs) {
        if (params.bls24 && params.size > 12) BOOST_CHECK(!devnet->GetConsensus().HasBls24Role(params.type));
    }
    BOOST_CHECK(devnet->GetConsensus().HasBls24Role(Consensus::LLMQType::LLMQ_DEVNET_BLS24));
    // The retired names are names of nothing
    for (const char* retired : {"llmq_400_60_bls24", "llmq_400_85_bls24"}) {
        CChainParams::RegTestOptions with_retired;
        with_retired.bls24.llmq_dip0024_instantsend = retired;
        BOOST_CHECK_THROW(CChainParams::RegTest(with_retired), std::runtime_error);
    }

    // What a block's EHF signals and asset unlocks are signed on follows the type of the role: BLS12-381 until the
    // quorums on BLS24-509 sign, and after that too where the role was left with it
    for (const bool signing : {false, true}) {
        BOOST_CHECK_EQUAL(regtest->GetConsensus().MnhfOnBls24(signing), signing);
        BOOST_CHECK_EQUAL(regtest->GetConsensus().PlatformOnBls24(signing), signing);
        BOOST_CHECK_EQUAL(without_platform->GetConsensus().MnhfOnBls24(signing), signing);
        BOOST_CHECK(!without_platform->GetConsensus().PlatformOnBls24(signing));
        BOOST_CHECK(!defaults.MnhfOnBls24(signing));
        BOOST_CHECK(!defaults.PlatformOnBls24(signing));
    }

    // A test may have it active from a height, with no signal
    CChainParams::RegTestOptions at_height;
    at_height.bls24.pqai2_activation_height = 37;
    const auto fixed_params{CChainParams::RegTest(at_height)};
    const auto& fixed{fixed_params->GetConsensus().vDeployments[Consensus::DEPLOYMENT_PQAI2]};
    BOOST_CHECK_EQUAL(fixed.nFixedActivationHeight, 37);
    BOOST_CHECK(!fixed.useEHF);

    // A test may keep the deployment from starting, as the test framework does unless a test asks for it: the types
    // are there and take no role
    CChainParams::RegTestOptions never;
    never.version_bits_parameters[Consensus::DEPLOYMENT_PQAI2] = {.start_time = Consensus::BIP9Deployment::NEVER_ACTIVE,
                                                                 .timeout = Consensus::BIP9Deployment::NO_TIMEOUT,
                                                                 .min_activation_height = 0};
    BOOST_CHECK(CChainParams::RegTest(never)->GetConsensus().HasBls24Quorums());
}

BOOST_AUTO_TEST_CASE(dkg_messages)
{
    const size_t members{3};
    const size_t threshold{2};
    const uint256 quorum_hash{InsecureRand256()};
    const uint256 pro_tx_hash{InsecureRand256()};
    const CBLSSecretKey operator_key{NewKey()};
    const size_t prefix{1 + 32 + 32};

    llmq::CDKGContribution contribution;
    contribution.llmqType = BLS24_TYPE;
    contribution.quorumHash = quorum_hash;
    contribution.proTxHash = pro_tx_hash;
    std::vector<CBLSPublicKey> vvec;
    for (size_t i{0}; i < threshold; i++) vvec.push_back(NewKey().GetPublicKey());
    contribution.vvec = std::make_shared<std::vector<CBLSPublicKey>>(vvec);
    contribution.contributions = std::make_shared<CBLSIESMultiRecipientObjects<CBLSSecretKey>>();
    contribution.contributions->curve = BLSCurve::Bls24_509;
    contribution.contributions->InitEncrypt(members);
    std::vector<CBLSSecretKey> recipients;
    std::vector<CBLSSecretKey> shares;
    for (size_t i{0}; i < members; i++) {
        recipients.push_back(NewKey());
        shares.push_back(NewKey());
        BOOST_REQUIRE(contribution.contributions->Encrypt(i, recipients[i].GetPublicKey(), shares[i]));
    }
    contribution.sig = operator_key.Sign(contribution.GetSignHash());
    // A share of 52 bytes is padded to 64, four blocks of the cipher
    const size_t blob{1 + 64};
    const auto contribution_bytes{
        RoundTrip(contribution, prefix + 1 + threshold * PK + PK + 32 + 1 + members * blob + SIG)};
    const auto read_contribution{Read<llmq::CDKGContribution>(contribution_bytes)};
    BOOST_CHECK(read_contribution.sig.VerifyInsecure(operator_key.GetPublicKey(), read_contribution.GetSignHash()));
    // What is signed can be had from the bytes of the message, without decoding a key of it: a
    // session authenticates the sender on that before it decodes the verification vector
    BOOST_CHECK(llmq::CDKGSession::ContributionSignHash(MakeByteSpan(contribution_bytes), SIG) == contribution.GetSignHash());
    {
        std::vector<uint8_t> other_vvec{contribution_bytes};
        other_vvec[prefix + 1 + 5] ^= 1;
        BOOST_CHECK(llmq::CDKGSession::ContributionSignHash(MakeByteSpan(other_vvec), SIG) != contribution.GetSignHash());
        std::vector<uint8_t> other_sig{contribution_bytes};
        other_sig.back() ^= 1;
        BOOST_CHECK(llmq::CDKGSession::ContributionSignHash(MakeByteSpan(other_sig), SIG) == contribution.GetSignHash());
    }
    for (size_t i{0}; i < members; i++) {
        CBLSSecretKey share;
        BOOST_REQUIRE(read_contribution.contributions->Decrypt(i, recipients[i], share));
        BOOST_CHECK(share == shares[i]);
        BOOST_CHECK(share.IsBls24());
        // Not with the key of another member
        CBLSSecretKey other;
        BOOST_CHECK(!read_contribution.contributions->Decrypt(i, recipients[(i + 1) % members], other) || other != shares[i]);
    }
    // The same fields of a quorum on BLS12-381 are smaller keys and a larger signature
    llmq::CDKGContribution contribution_381;
    contribution_381.llmqType = BASE_TYPE;
    contribution_381.vvec = std::make_shared<std::vector<CBLSPublicKey>>();
    for (size_t i{0}; i < threshold; i++) contribution_381.vvec->push_back(NewKey(BLSCurve::Bls12_381).GetPublicKey());
    contribution_381.contributions = std::make_shared<CBLSIESMultiRecipientObjects<CBLSSecretKey>>();
    contribution_381.contributions->InitEncrypt(members);
    for (size_t i{0}; i < members; i++) {
        BOOST_REQUIRE(contribution_381.contributions->Encrypt(i, NewKey(BLSCurve::Bls12_381).GetPublicKey(),
                                                              NewKey(BLSCurve::Bls12_381)));
    }
    contribution_381.sig = NewKey(BLSCurve::Bls12_381).Sign(contribution_381.GetSignHash());
    RoundTrip(contribution_381, prefix + 1 + threshold * PK_381 + PK_381 + 32 + 1 + members * (1 + 32) + SIG_381);

    llmq::CDKGComplaint complaint;
    complaint.llmqType = BLS24_TYPE;
    complaint.quorumHash = quorum_hash;
    complaint.proTxHash = pro_tx_hash;
    complaint.badMembers.assign(members, false);
    complaint.complainForMembers.assign(members, false);
    complaint.complainForMembers[1] = true;
    complaint.sig = operator_key.Sign(complaint.GetSignHash());
    const auto complaint_bytes{RoundTrip(complaint, prefix + 2 * (1 + 1) + SIG)};
    const auto read_complaint{Read<llmq::CDKGComplaint>(complaint_bytes)};
    BOOST_CHECK(read_complaint.sig.VerifyInsecure(operator_key.GetPublicKey(), read_complaint.GetSignHash()));

    llmq::CDKGJustification justification;
    justification.llmqType = BLS24_TYPE;
    justification.quorumHash = quorum_hash;
    justification.proTxHash = pro_tx_hash;
    justification.contributions.push_back({1, shares[1]});
    justification.contributions.push_back({2, shares[2]});
    justification.sig = operator_key.Sign(justification.GetSignHash());
    const auto justification_bytes{RoundTrip(justification, prefix + 1 + 2 * (4 + SK) + SIG)};
    const auto read_justification{Read<llmq::CDKGJustification>(justification_bytes)};
    BOOST_CHECK(read_justification.contributions[1].key == shares[2]);
    BOOST_CHECK(read_justification.sig.VerifyInsecure(operator_key.GetPublicKey(), read_justification.GetSignHash()));

    llmq::CDKGPrematureCommitment commitment;
    commitment.llmqType = BLS24_TYPE;
    commitment.quorumHash = quorum_hash;
    commitment.proTxHash = pro_tx_hash;
    commitment.validMembers.assign(members, true);
    commitment.quorumPublicKey = vvec[0];
    commitment.quorumVvecHash = InsecureRand256();
    commitment.quorumSig = shares[0].Sign(commitment.GetSignHash());
    commitment.sig = operator_key.Sign(commitment.GetSignHash());
    const auto commitment_bytes{RoundTrip(commitment, prefix + (1 + 1) + PK + 32 + SIG + SIG)};
    const auto read_commitment{Read<llmq::CDKGPrematureCommitment>(commitment_bytes)};
    BOOST_CHECK(read_commitment.quorumPublicKey == vvec[0]);
    BOOST_CHECK(read_commitment.sig.VerifyInsecure(operator_key.GetPublicKey(), read_commitment.GetSignHash()));
    BOOST_CHECK(read_commitment.quorumSig.VerifyInsecure(shares[0].GetPublicKey(), read_commitment.GetSignHash()));

    // Bytes that are no point of the group fail the read of every one of them
    for (const auto* bytes : {&contribution_bytes, &complaint_bytes, &justification_bytes, &commitment_bytes}) {
        std::vector<uint8_t> bad{*bytes};
        bad[bad.size() - 5] ^= 0x01;
        const bool reads{bytes == &contribution_bytes   ? Reads<llmq::CDKGContribution>(bad) :
                         bytes == &complaint_bytes      ? Reads<llmq::CDKGComplaint>(bad) :
                         bytes == &justification_bytes  ? Reads<llmq::CDKGJustification>(bad) :
                                                          Reads<llmq::CDKGPrematureCommitment>(bad)};
        // The byte changed is of the x coordinate of the signature: about half of all values are the
        // coordinate of a point of the curve, and one in 2^101 of those is in the group
        BOOST_CHECK(!reads);
    }
    // A message of the size of the other curve is not read
    std::vector<uint8_t> as_other_type{commitment_bytes};
    as_other_type[0] = static_cast<uint8_t>(BASE_TYPE);
    BOOST_CHECK(!Reads<llmq::CDKGPrematureCommitment>(as_other_type));
}

BOOST_AUTO_TEST_CASE(final_commitment_versions)
{
    const size_t members{3};
    const CBLSSecretKey quorum_key{NewKey()};
    for (const bool indexed : {false, true}) {
        llmq::CFinalCommitment qc;
        qc.nVersion = indexed ? llmq::CFinalCommitment::BLS24_INDEXED_QUORUM_VERSION
                              : llmq::CFinalCommitment::BLS24_NON_INDEXED_QUORUM_VERSION;
        qc.llmqType = indexed ? BLS24_ROTATED_TYPE : BLS24_TYPE;
        qc.quorumHash = InsecureRand256();
        qc.quorumIndex = indexed ? 1 : 0;
        qc.signers.assign(members, true);
        qc.validMembers.assign(members, true);
        qc.quorumPublicKey = quorum_key.GetPublicKey();
        qc.quorumVvecHash = InsecureRand256();
        qc.quorumSig = quorum_key.Sign(InsecureRand256());
        qc.membersSig = quorum_key.Sign(InsecureRand256());
        BOOST_CHECK(qc.GetBLSScheme() == BLSScheme::Bls24);
        BOOST_CHECK_EQUAL(qc.IsIndexed(), indexed);
        const auto bytes{RoundTrip(qc, 2 + 1 + 32 + (indexed ? 2 : 0) + 2 * (1 + 1) + PK + 32 + SIG + SIG)};
        const auto read{Read<llmq::CFinalCommitment>(bytes)};
        BOOST_CHECK(read.quorumPublicKey == qc.quorumPublicKey);
        BOOST_CHECK(read.quorumSig == qc.quorumSig);
        BOOST_CHECK(read.membersSig == qc.membersSig);

        // The same commitment with a version of BLS12-381 is not read: the sizes differ
        std::vector<uint8_t> other_version{bytes};
        other_version[0] = indexed ? llmq::CFinalCommitment::BASIC_BLS_INDEXED_QUORUM_VERSION
                                   : llmq::CFinalCommitment::BASIC_BLS_NON_INDEXED_QUORUM_VERSION;
        BOOST_CHECK(!Reads<llmq::CFinalCommitment>(other_version));

        // A message that names the type before the deployment is active is read as on a network without the
        // curve: there the version is an unknown one, of a commitment without an index and with the key and the
        // signatures of BLS12-381. The layout of the curve is not read so, and the other one is.
        {
            const bls24::WithoutCurve as_without_the_curve;
            BOOST_CHECK(!bls24::Enabled());
            {
                const bls24::WithoutCurve again;
                BOOST_CHECK(!bls24::Enabled());
            }
            BOOST_CHECK(!bls24::Enabled());
            bool enabled_elsewhere{false};
            std::thread{[&] { enabled_elsewhere = bls24::Enabled(); }}.join();
            BOOST_CHECK(enabled_elsewhere);
            BOOST_CHECK(!Reads<llmq::CFinalCommitment>(bytes));
            const CBLSSecretKey key_381{NewKey(BLSCurve::Bls12_381)};
            llmq::CFinalCommitment unknown{qc};
            unknown.quorumPublicKey = key_381.GetPublicKey();
            unknown.quorumSig = key_381.Sign(InsecureRand256());
            unknown.membersSig = unknown.quorumSig;
            BOOST_CHECK(!unknown.IsBls24Version() && !unknown.IsIndexed());
            BOOST_CHECK(unknown.GetBLSScheme() == BLSScheme::Basic);
            RoundTrip(unknown, 2 + 1 + 32 + 2 * (1 + 1) + 48 + 32 + 96 + 96);
        }
        BOOST_CHECK(bls24::Enabled());
    }
    const auto& params{*std::ranges::find_if(Consensus::available_llmqs, [](const auto& p) { return p.type == BLS24_TYPE; })};
    BOOST_CHECK_EQUAL(llmq::CFinalCommitment::GetVersion(params, false, true), 5);
    BOOST_CHECK_EQUAL(llmq::CFinalCommitment::GetVersion(params, true, true), 6);
    BOOST_CHECK_EQUAL(llmq::CFinalCommitment::GetVersion(params, false, false), 5);
}

BOOST_AUTO_TEST_CASE(members_signature_of_a_commitment)
{
    // The signers of a commitment sign its hash with their operator keys, and the commitment carries one signature
    // for them all. On BLS12-381 it is the aggregate with factors. On BLS24-509 it is the sum, verified against
    // the sum of the keys: every such key was registered with a proof of possession.
    constexpr size_t N{5};
    const uint256 hash{InsecureRand256()};
    for (const BLSScheme scheme : {BLSScheme::Basic, BLSScheme::Bls24}) {
        std::vector<CBLSPublicKey> pks;
        std::vector<CBLSSignature> sigs;
        for (size_t i{0}; i < N; i++) {
            const CBLSSecretKey sk{NewKey(BLSCurveOf(scheme))};
            pks.push_back(sk.GetPublicKey());
            sigs.push_back(sk.Sign(hash));
        }
        const CBLSSignature members_sig{llmq::utils::AggregateMembersSig(sigs, pks, hash, scheme)};
        BOOST_REQUIRE(members_sig.IsValid());
        BOOST_CHECK(llmq::utils::VerifyMembersSig(members_sig, pks, hash, scheme));
        BOOST_CHECK((llmq::utils::BlsCheck{members_sig, pks, hash, "members", scheme})());
        // Not of fewer signers, of another hash, or of one signer more than signed
        BOOST_CHECK(!llmq::utils::VerifyMembersSig(members_sig, Span{pks}.first(N - 1), hash, scheme));
        BOOST_CHECK(!llmq::utils::VerifyMembersSig(members_sig, pks, InsecureRand256(), scheme));
        BOOST_CHECK(!llmq::utils::VerifyMembersSig(llmq::utils::AggregateMembersSig(Span{sigs}.first(N - 1),
                                                                                    Span{pks}.first(N - 1), hash, scheme),
                                                   pks, hash, scheme));
        // Each curve has its rule and refuses what the other's rule makes
        const CBLSSignature sum{CBLSSignature::AggregateInsecure(sigs)};
        if (scheme == BLSScheme::Bls24) {
            BOOST_CHECK(members_sig == sum);
            BOOST_CHECK(!CBLSSignature::AggregateSecure(sigs, pks, hash).IsValid());
            BOOST_CHECK(!members_sig.VerifySecureAggregated(pks, hash));
            BOOST_CHECK(!llmq::utils::VerifyMembersSig(members_sig, pks, hash, BLSScheme::Basic));
        } else {
            BOOST_CHECK(members_sig == CBLSSignature::AggregateSecure(sigs, pks, hash));
            BOOST_CHECK(!llmq::utils::VerifyMembersSig(sum, pks, hash, scheme));
            BOOST_CHECK(!(llmq::utils::BlsCheck{sum, pks, hash, "sum", scheme})());
            BOOST_CHECK(!llmq::utils::VerifyMembersSig(members_sig, pks, hash, BLSScheme::Bls24));
        }
    }
}

BOOST_AUTO_TEST_CASE(recovered_signatures_and_signature_shares)
{
    const CBLSSecretKey key{NewKey()};
    const uint256 hash{InsecureRand256()};
    CBLSLazySignature lazy;
    lazy.Set(key.Sign(hash));
    const llmq::CRecoveredSig recovered{BLS24_TYPE, InsecureRand256(), InsecureRand256(), hash, lazy};
    const auto bytes{Bytes(recovered)};
    BOOST_CHECK_EQUAL(bytes.size(), 1 + 32 + 32 + 32 + SIG);
    DataStream ss{bytes};
    llmq::CRecoveredSig read;
    ss >> read;
    BOOST_CHECK(ss.empty());
    BOOST_CHECK(read.sig.Get() == key.Sign(hash));
    BOOST_CHECK(read.GetHash() == recovered.GetHash());

    // That of a quorum on BLS12-381 is as it was
    const CBLSSecretKey key_381{NewKey(BLSCurve::Bls12_381)};
    CBLSLazySignature lazy_381;
    lazy_381.Set(key_381.Sign(hash));
    const llmq::CRecoveredSig recovered_381{BASE_TYPE, InsecureRand256(), InsecureRand256(), hash, lazy_381};
    BOOST_CHECK_EQUAL(Bytes(recovered_381).size(), 1 + 32 + 32 + 32 + SIG_381);

    // A signature share names its quorum type as a recovered signature does
    const llmq::CSigShare share{BLS24_TYPE, InsecureRand256(), InsecureRand256(), hash, 2, lazy};
    const auto share_bytes{Bytes(share)};
    BOOST_CHECK_EQUAL(share_bytes.size(), 1 + 32 + 2 + 32 + 32 + SIG);
    BOOST_CHECK(Read<llmq::CSigShare>(share_bytes).sigShare.Get() == key.Sign(hash));

    llmq::CBatchedSigShares batch;
    batch.scheme = BLSScheme::Bls24;
    batch.sessionId = 7;
    for (uint16_t member{0}; member < 3; member++) {
        CBLSLazySignature share;
        share.Set(NewKey().Sign(hash));
        batch.sigShares.emplace_back(member, share);
    }
    const auto batch_bytes{Bytes(batch)};
    BOOST_CHECK_EQUAL(batch_bytes.size(), 1 + 1 + 3 * (2 + SIG));
    llmq::CBatchedSigShares read_batch;
    read_batch.scheme = BLSScheme::Bls24;
    DataStream batch_stream{batch_bytes};
    batch_stream >> read_batch;
    BOOST_CHECK(batch_stream.empty());
    BOOST_CHECK(read_batch.sigShares[2].second.Get() == batch.sigShares[2].second.Get());
    // Read as shares of BLS12-381 the batch does not end where it should
    llmq::CBatchedSigShares wrong;
    DataStream wrong_stream{batch_bytes};
    BOOST_CHECK_THROW(wrong_stream >> wrong, std::ios_base::failure);
}

BOOST_AUTO_TEST_CASE(chainlock_message_forms)
{
    const uint256 block_hash{InsecureRand256()};
    const int32_t height{1234};

    // BLS12-381: what the "clsig" message always carried
    const CBLSSignature sig_381{NewKey(BLSCurve::Bls12_381).Sign(block_hash)};
    const chainlock::ChainLockSig clsig_381{height, block_hash, sig_381};
    BOOST_CHECK_EQUAL(clsig_381.GetScheme(), chainlock::ChainLockSig::SCHEME_BLS12_381);
    const auto bytes_381{Bytes(clsig_381)};
    BOOST_CHECK_EQUAL(bytes_381.size(), 4 + 32 + SIG_381);
    BOOST_CHECK(Bytes(Read<chainlock::ChainLockSig>(bytes_381)) == bytes_381);

    // BLS24-509: a scheme id and the proof as a byte string
    const CBLSSignature sig{NewKey().Sign(block_hash)};
    const chainlock::ChainLockSig clsig{height, block_hash, sig};
    BOOST_CHECK_EQUAL(clsig.GetScheme(), chainlock::ChainLockSig::SCHEME_BLS24_509);
    const auto bytes{Bytes(clsig)};
    BOOST_CHECK_EQUAL(bytes.size(), 4 + 32 + 1 + 1 + SIG);
    BOOST_CHECK_EQUAL(bytes[36], 1);
    BOOST_CHECK_EQUAL(bytes[37], SIG);

    const auto read_with_scheme = [](const std::vector<uint8_t>& data, chainlock::ChainLockSig& out) {
        try {
            DataStream ss{data};
            out.UnserializeWithScheme(ss);
            return ss.empty();
        } catch (const std::ios_base::failure&) {
            return false;
        }
    };
    chainlock::ChainLockSig read;
    BOOST_REQUIRE(read_with_scheme(bytes, read));
    BOOST_CHECK(read.getSig() == sig);
    BOOST_CHECK_EQUAL(read.getHeight(), height);
    BOOST_CHECK(read.getBlockHash() == block_hash);
    BOOST_CHECK(Bytes(read) == bytes);
    BOOST_CHECK(::SerializeHash(read) == ::SerializeHash(clsig));
    BOOST_CHECK(::SerializeHash(clsig) != ::SerializeHash(clsig_381));

    // Up to the last checkpoint of a release the chain is given by the release: a ChainLock of BLS12-381 there is
    // left aside, one of BLS24-509 is not
    BOOST_CHECK(clsig_381.IsSupersededByCheckpoint(height + 1));
    BOOST_CHECK(clsig_381.IsSupersededByCheckpoint(height));
    BOOST_CHECK(!clsig_381.IsSupersededByCheckpoint(height - 1));
    BOOST_CHECK(!clsig.IsSupersededByCheckpoint(height + 1));

    chainlock::ChainLockSig rejected;
    std::vector<uint8_t> bad{bytes};
    bad[36] = 0; // the scheme of BLS12-381 has its own message
    BOOST_CHECK(!read_with_scheme(bad, rejected));
    bad[36] = 2; // a scheme that is not known
    BOOST_CHECK(!read_with_scheme(bad, rejected));
    bad = bytes;
    bad[37] = SIG - 1; // a proof that is too short
    bad.pop_back();
    BOOST_CHECK(!read_with_scheme(bad, rejected));
    bad = bytes;
    bad.back() ^= 1; // not a point of the group
    BOOST_CHECK(!read_with_scheme(bad, rejected));
    bad = bytes;
    std::fill(bad.begin() + 38, bad.end(), 0); // no signature
    BOOST_CHECK(!read_with_scheme(bad, rejected));
    bad = bytes;
    bad.push_back(0); // more than the proof
    BOOST_CHECK(!read_with_scheme(bad, rejected));
    // A proof longer than any known is refused before it is read
    bad.assign(bytes.begin(), bytes.begin() + 37);
    bad.push_back(97);
    bad.resize(bad.size() + 97, 1);
    BOOST_CHECK(!read_with_scheme(bad, rejected));
    // The form of BLS12-381 is not that of a scheme
    BOOST_CHECK(!read_with_scheme(bytes_381, rejected));
    // The other way round the 64 bytes are not the 96 of the old form
    BOOST_CHECK(!Reads<chainlock::ChainLockSig>(bytes));
}

BOOST_AUTO_TEST_CASE(coinbase_payload_version_6)
{
    const uint256 block_hash{InsecureRand256()};
    CCbTx v4;
    v4.nVersion = CCbTx::Version::MERKLE_ROOT_ASSETUNLOCKS;
    v4.nHeight = 1000;
    v4.merkleRootMNList = InsecureRand256();
    v4.merkleRootQuorums = InsecureRand256();
    v4.bestCLHeightDiff = 3;
    v4.bestCLSignature.Set(NewKey(BLSCurve::Bls12_381).Sign(block_hash));
    v4.creditPoolBalance = 123456789;
    v4.merkleRootAssetUnlocks = InsecureRand256();
    const auto v4_bytes{RoundTrip(v4, 2 + 4 + 32 + 32 + 1 + SIG_381 + 8 + 32)};

    // Version 6 with a ChainLock of BLS12-381: the fields of version 4, those of version 5 where
    // they exist, then scheme 0, no proof and the switch height
    const size_t SWITCH{4};
    const size_t v6_start{v4_bytes.size() + (CCbTx::BlockSizeFieldsExist() ? 8 + 8 + 4 : 0)};
    CCbTx v5{v4};
    v5.nVersion = CCbTx::Version::CLSIG_SCHEME;
    v5.bls24SwitchHeight = 0x01020304;
    const auto v5_bytes{RoundTrip(v5, v6_start + 1 + 1 + SWITCH)};
    BOOST_CHECK(std::equal(v4_bytes.begin() + 2, v4_bytes.end(), v5_bytes.begin() + 2));
    BOOST_CHECK_EQUAL(v5_bytes[v6_start], CCbTx::CL_SCHEME_BLS12_381);
    BOOST_CHECK_EQUAL(v5_bytes[v6_start + 1], 0);
    BOOST_CHECK_EQUAL(HexStr(Span{v5_bytes}.last(SWITCH)), "04030201");
    BOOST_CHECK_EQUAL(Read<CCbTx>(v5_bytes).bls24SwitchHeight, 0x01020304U);

    // With one of BLS24-509: the 96 bytes are zero and nothing before the new fields has moved
    const CBLSSignature sig{NewKey().Sign(block_hash)};
    CCbTx v5_bls24{v5};
    v5_bls24.bestCLSignature.Set(sig);
    const auto v5_bls24_bytes{RoundTrip(v5_bls24, v6_start + 1 + 1 + SIG + SWITCH)};
    const size_t sig_offset{2 + 4 + 32 + 32 + 1};
    BOOST_CHECK(std::all_of(v5_bls24_bytes.begin() + sig_offset, v5_bls24_bytes.begin() + sig_offset + SIG_381,
                            [](uint8_t b) { return b == 0; }));
    // The credit pool balance and the root after it are where version 4 has them
    BOOST_CHECK(std::equal(v4_bytes.begin() + sig_offset + SIG_381, v4_bytes.end(),
                           v5_bls24_bytes.begin() + sig_offset + SIG_381));
    BOOST_CHECK_EQUAL(v5_bls24_bytes[v6_start], CCbTx::CL_SCHEME_BLS24_509);
    BOOST_CHECK_EQUAL(v5_bls24_bytes[v6_start + 1], SIG);
    const CCbTx read{Read<CCbTx>(v5_bls24_bytes)};
    BOOST_CHECK(read.bestCLSignature.Get() == sig);
    BOOST_CHECK(read.bestCLSignature.Get().IsBls24());
    BOOST_CHECK_EQUAL(read.creditPoolBalance, v4.creditPoolBalance);
    BOOST_CHECK(read.merkleRootAssetUnlocks == v4.merkleRootAssetUnlocks);

    // No ChainLock at all
    CCbTx v5_null{v5};
    v5_null.bestCLHeightDiff = 0;
    v5_null.bestCLSignature = CBLSLazySignature();
    const auto v5_null_bytes{RoundTrip(v5_null, v6_start + 2 + SWITCH)};
    BOOST_CHECK(!Read<CCbTx>(v5_null_bytes).bestCLSignature.Get().IsValid());

    TxValidationState state;
    BOOST_CHECK(CheckCbTx(Read<CCbTx>(v5_bls24_bytes), /*pindexPrev=*/nullptr, /*is_v24_active=*/true, /*is_adaptive_blocksize_active=*/false, state));
    BOOST_CHECK(CheckCbTx(Read<CCbTx>(v5_bytes), /*pindexPrev=*/nullptr, /*is_v24_active=*/true, /*is_adaptive_blocksize_active=*/false, state));

    // What version 6 does not read
    std::vector<uint8_t> bad{v5_bls24_bytes};
    bad[v6_start] = 2; // a scheme that is not known
    BOOST_CHECK(!Reads<CCbTx>(bad));
    bad = v5_bls24_bytes;
    bad[v6_start] = CCbTx::CL_SCHEME_BLS12_381; // a proof next to the scheme that has none
    BOOST_CHECK(!Reads<CCbTx>(bad));
    bad = v5_bls24_bytes;
    std::copy(v4_bytes.begin() + sig_offset, v4_bytes.begin() + sig_offset + SIG_381, bad.begin() + sig_offset);
    BOOST_CHECK(!Reads<CCbTx>(bad)); // two ChainLocks
    bad = v5_bls24_bytes;
    std::fill(bad.end() - SWITCH - SIG, bad.end() - SWITCH, 0); // a proof of zeros
    BOOST_CHECK(!Reads<CCbTx>(bad));
    bad = v5_bls24_bytes;
    bad[v6_start + 1] = SIG - 1; // a proof of the wrong size
    bad.erase(bad.end() - SWITCH - 1);
    BOOST_CHECK(!Reads<CCbTx>(bad));
    bad = v5_bytes;
    bad[v6_start] = CCbTx::CL_SCHEME_BLS24_509; // the scheme without its proof
    BOOST_CHECK(!Reads<CCbTx>(bad));
    bad = v5_bytes;
    bad.pop_back(); // a switch height that is cut short
    BOOST_CHECK(!Reads<CCbTx>(bad));
    bad = v5_bytes;
    bad.resize(v6_start + 2); // version 6 without the switch height
    BOOST_CHECK(!Reads<CCbTx>(bad));
    bad.resize(v4_bytes.size()); // and without any field after version 4
    BOOST_CHECK(!Reads<CCbTx>(bad));
    // A proof that is no point of the group is read, as the 96 bytes are, and fails the check
    bad = v5_bls24_bytes;
    bad[bad.size() - SWITCH - 1] ^= 1;
    BOOST_REQUIRE(Reads<CCbTx>(bad));
    TxValidationState bad_state;
    BOOST_CHECK(!CheckCbTx(Read<CCbTx>(bad), /*pindexPrev=*/nullptr, /*is_v24_active=*/true, /*is_adaptive_blocksize_active=*/false, bad_state));
    BOOST_CHECK_EQUAL(bad_state.GetRejectReason(), "bad-cbtx-payload");

    // Earlier versions never write a signature of BLS24-509 into the 96 bytes
    CCbTx v4_with_bls24{v4};
    v4_with_bls24.bestCLSignature.Set(sig);
    const auto v4_with_bls24_bytes{Bytes(v4_with_bls24)};
    BOOST_CHECK_EQUAL(v4_with_bls24_bytes.size(), v4_bytes.size());
    BOOST_CHECK(std::all_of(v4_with_bls24_bytes.begin() + sig_offset, v4_with_bls24_bytes.begin() + sig_offset + SIG_381,
                            [](uint8_t b) { return b == 0; }));
}

BOOST_AUTO_TEST_CASE(instantsend_lock_version_3)
{
    using instantsend::InstantSendLock;
    InstantSendLock lock;
    lock.inputs = {COutPoint{InsecureRand256(), 0}, COutPoint{InsecureRand256(), 1}};
    lock.txid = InsecureRand256();
    lock.cycleHash = InsecureRand256();
    const size_t without_sig{1 + 1 + 2 * 36 + 32 + 32};

    lock.sig.Set(NewKey(BLSCurve::Bls12_381).Sign(lock.txid));
    BOOST_CHECK_EQUAL(lock.nVersion, 1);
    const auto v1_bytes{RoundTrip(lock, without_sig + SIG_381)};

    // Version 3: the lock's epoch, whichever it is, then the signature of BLS24-509
    lock.nVersion = InstantSendLock::BLS24_VERSION;
    const CBLSSignature sig{NewKey().Sign(lock.txid)};
    lock.sig.Set(sig);
    std::vector<uint8_t> v3_bytes;
    for (const uint32_t epoch : {instantsend::EPOCH_DEVELOP, instantsend::EPOCH_ECDSA_RETIREMENT, instantsend::EventEpoch(instantsend::EVENT_RULE_COLLATERAL, false, 1234)}) {
        lock.epoch = epoch;
        const auto bytes{RoundTrip(lock, without_sig + sizeof(uint32_t) + SIG)};
        BOOST_CHECK_EQUAL(bytes[0], 3);
        const auto read{Read<InstantSendLock>(bytes)};
        BOOST_CHECK_EQUAL(read.epoch, epoch);
        BOOST_CHECK(read.sig.Get() == sig);
        BOOST_CHECK(read.HasKnownVersion());
        if (epoch == instantsend::EPOCH_DEVELOP) v3_bytes = bytes;
    }
    lock.epoch = instantsend::EPOCH_DEVELOP;
    // The request a lock is signed for depends on its epoch, not on its version
    BOOST_CHECK(Read<InstantSendLock>(v1_bytes).GetRequestId() == lock.GetRequestId());

    // The version of a lock: of BLS24-509 whatever its epoch, else develop's for epoch 0 and the epochs' for another
    BOOST_CHECK_EQUAL(InstantSendLock::VersionFor(BLS24_ROTATED_TYPE, instantsend::EPOCH_DEVELOP), 3);
    BOOST_CHECK_EQUAL(InstantSendLock::VersionFor(BLS24_ROTATED_TYPE, instantsend::EventEpoch(instantsend::EVENT_RULE_COLLATERAL, false, 7)), 3);
    BOOST_CHECK_EQUAL(InstantSendLock::VersionFor(Consensus::LLMQType::LLMQ_TEST_DIP0024, instantsend::EPOCH_DEVELOP), 1);
    BOOST_CHECK_EQUAL(InstantSendLock::VersionFor(Consensus::LLMQType::LLMQ_TEST_DIP0024, instantsend::EPOCH_ECDSA_RETIREMENT), 2);

    // A lock that names another version does not end where it should
    for (const uint8_t other : {1, 2}) {
        std::vector<uint8_t> bad{v3_bytes};
        bad[0] = other;
        BOOST_CHECK(!Reads<InstantSendLock>(bad));
    }
    std::vector<uint8_t> bad{v1_bytes};
    bad[0] = 3;
    BOOST_CHECK(!Reads<InstantSendLock>(bad));

    // On a network without the curve version 3 is a version that is not known
    bls24::SetEnabled(false);
    BOOST_CHECK(!lock.HasKnownVersion());
    bls24::SetEnabled(true);

    // Which quorums sign locks, and which locks a node takes, around a switch at height 1000: the curve of the
    // first until four blocks below it, nothing in those four, the second from the switch
    Consensus::Params consensus{Params().GetConsensus()};
    consensus.llmqTypeDIP0024InstantSend = Consensus::LLMQType::LLMQ_TEST_DIP0024;
    consensus.llmqTypeDIP0024InstantSendBls24 = BLS24_ROTATED_TYPE;
    const int switch_height{1000};
    for (const int next_height : {1, 995, 996, 1000, 1001}) {
        BOOST_CHECK(consensus.InstantSendSigningType(0, next_height) == consensus.llmqTypeDIP0024InstantSend);
        BOOST_CHECK(Consensus::Params::TakesInstantSendLock(false, 0, next_height));
        BOOST_CHECK(!Consensus::Params::TakesInstantSendLock(true, 0, next_height));
    }
    for (const int next_height : {977, 995}) {
        BOOST_CHECK(consensus.InstantSendSigningType(switch_height, next_height) == consensus.llmqTypeDIP0024InstantSend);
    }
    for (const int next_height : {996, 999}) {
        BOOST_CHECK(consensus.InstantSendSigningType(switch_height, next_height) == Consensus::LLMQType::LLMQ_NONE);
    }
    for (const int next_height : {1000, 1001, 1100}) {
        BOOST_CHECK(consensus.InstantSendSigningType(switch_height, next_height) ==
                    consensus.llmqTypeDIP0024InstantSendBls24);
    }
    // A lock of the first curve is taken for the blocks below the switch, the pause too; one of the second from
    // the decision on
    for (const int next_height : {977, 996, 999}) {
        BOOST_CHECK(Consensus::Params::TakesInstantSendLock(false, switch_height, next_height));
        BOOST_CHECK(Consensus::Params::TakesInstantSendLock(true, switch_height, next_height));
    }
    for (const int next_height : {1000, 1001, 1100}) {
        BOOST_CHECK(!Consensus::Params::TakesInstantSendLock(false, switch_height, next_height));
        BOOST_CHECK(Consensus::Params::TakesInstantSendLock(true, switch_height, next_height));
    }
}

BOOST_AUTO_TEST_CASE(ehf_signal_version_2)
{
    MNHFTxPayload payload;
    payload.signal.versionBit = 9;
    payload.signal.quorumHash = InsecureRand256();
    const uint256 request_id{payload.GetRequestId()};
    payload.signal.sig = NewKey(BLSCurve::Bls12_381).Sign(request_id);
    const auto v1_bytes{RoundTrip(payload, 1 + 1 + 32 + SIG_381)};

    payload.nVersion = MNHFTxPayload::BLS24_VERSION;
    payload.signal.sig = NewKey().Sign(request_id);
    const auto v2_bytes{RoundTrip(payload, 1 + 1 + 32 + SIG)};
    BOOST_CHECK(payload.GetRequestId() == request_id);
    TxValidationState state;
    BOOST_CHECK(payload.IsTriviallyValid(state));
    BOOST_CHECK(payload.GetBLSScheme() == BLSScheme::Bls24);

    // What is signed has the place of the signature, of the size of its version, as zeros
    MNHFTxPayload unsigned_payload{payload};
    unsigned_payload.signal.sig = CBLSSignature();
    const auto unsigned_bytes{Bytes(unsigned_payload)};
    BOOST_CHECK_EQUAL(unsigned_bytes.size(), v2_bytes.size());
    BOOST_CHECK(std::all_of(unsigned_bytes.end() - SIG, unsigned_bytes.end(), [](uint8_t b) { return b == 0; }));

    std::vector<uint8_t> bad{v2_bytes};
    bad[0] = 1;
    BOOST_CHECK(!Reads<MNHFTxPayload>(bad));
    bad = v1_bytes;
    bad[0] = 2;
    BOOST_CHECK(!Reads<MNHFTxPayload>(bad));
    payload.nVersion = 3;
    BOOST_CHECK(!payload.IsTriviallyValid(state));
    BOOST_CHECK_EQUAL(state.GetRejectReason(), "bad-mnhf-version");
}

BOOST_AUTO_TEST_CASE(asset_unlock_version_3)
{
    const uint256 quorum_hash{InsecureRand256()};
    const CBLSSecretKey key{NewKey()};
    const CBLSSignature sig{key.Sign(InsecureRand256())};

    const CAssetUnlockPayload v2{2, 77, 3000, 1500, quorum_hash, NewKey(BLSCurve::Bls12_381).Sign(quorum_hash)};
    const auto v2_bytes{RoundTrip(v2, ASSET_UNLOCK_PAYLOAD_SIZE)};

    const CAssetUnlockPayload v3{3, 77, 3000, 1500, quorum_hash, sig};
    const auto v3_bytes{RoundTrip(v3, 1 + 8 + 4 + 4 + 32 + 1 + 1 + SIG)};
    BOOST_CHECK(v3.IsBls24());
    BOOST_CHECK(!v2.IsBls24());
    BOOST_CHECK(std::equal(v2_bytes.begin() + 1, v2_bytes.begin() + 49, v3_bytes.begin() + 1));
    BOOST_CHECK_EQUAL(v3_bytes[49], CAssetUnlockPayload::SCHEME_BLS24_509);
    BOOST_CHECK_EQUAL(v3_bytes[50], SIG);
    BOOST_CHECK(Read<CAssetUnlockPayload>(v3_bytes).getQuorumSig() == sig);

    // What a quorum signs: the payload with its scheme and an empty proof
    const CAssetUnlockPayload unsigned_v3{3, 77, 3000, 1500, quorum_hash, CBLSSignature{}};
    const auto unsigned_bytes{RoundTrip(unsigned_v3, 1 + 8 + 4 + 4 + 32 + 1 + 1)};
    BOOST_CHECK(std::equal(unsigned_bytes.begin(), unsigned_bytes.begin() + 50, v3_bytes.begin()));
    BOOST_CHECK_EQUAL(unsigned_bytes[50], 0);

    std::vector<uint8_t> bad{v3_bytes};
    bad[49] = 0; // no scheme
    BOOST_CHECK(!Reads<CAssetUnlockPayload>(bad));
    bad[49] = 2; // a scheme that is not known
    BOOST_CHECK(!Reads<CAssetUnlockPayload>(bad));
    bad = v3_bytes;
    bad[50] = SIG - 1;
    bad.pop_back();
    BOOST_CHECK(!Reads<CAssetUnlockPayload>(bad));
    bad = v3_bytes;
    bad.back() ^= 1; // not a point of the group
    BOOST_CHECK(!Reads<CAssetUnlockPayload>(bad));
    bad = v3_bytes;
    bad.push_back(0);
    BOOST_CHECK(!Reads<CAssetUnlockPayload>(bad));
    bad.assign(v3_bytes.begin(), v3_bytes.begin() + 50);
    bad.push_back(SIG_381); // a signature of BLS12-381 as the proof
    bad.resize(bad.size() + SIG_381, 1);
    BOOST_CHECK(!Reads<CAssetUnlockPayload>(bad));
    bad = v2_bytes;
    bad[0] = 3; // version 2 renamed
    BOOST_CHECK(!Reads<CAssetUnlockPayload>(bad));

    // The transaction hash of version 3 leaves the signing info out, as that of version 2 zeroes it:
    // one withdrawal has one txid whoever signed it and for whichever height
    const auto unlock_tx = [](const CAssetUnlockPayload& payload) {
        CMutableTransaction tx;
        tx.nVersion = 3;
        tx.nType = TRANSACTION_ASSET_UNLOCK;
        tx.vout.emplace_back(1000, CScript() << OP_TRUE);
        SetTxPayload(tx, payload);
        return tx;
    };
    const CMutableTransaction tx_a{unlock_tx(v3)};
    const CMutableTransaction tx_b{unlock_tx(CAssetUnlockPayload{3, 77, 3000, 1600, InsecureRand256(), NewKey().Sign(quorum_hash)})};
    const CMutableTransaction tx_unsigned{unlock_tx(unsigned_v3)};
    const CMutableTransaction tx_other_index{unlock_tx(CAssetUnlockPayload{3, 78, 3000, 1500, quorum_hash, sig})};
    const CMutableTransaction tx_other_fee{unlock_tx(CAssetUnlockPayload{3, 77, 3001, 1500, quorum_hash, sig})};
    BOOST_CHECK(IsAssetUnlockPayload(tx_a) && IsAssetUnlockWithStableTxid(tx_a));
    BOOST_CHECK(IsAssetUnlockPayload(tx_unsigned) && IsAssetUnlockWithStableTxid(tx_unsigned));
    BOOST_CHECK(tx_a.GetHash() == tx_b.GetHash());
    BOOST_CHECK(tx_a.GetHash() == tx_unsigned.GetHash());
    BOOST_CHECK(tx_a.GetHash() != tx_other_index.GetHash());
    BOOST_CHECK(tx_a.GetHash() != tx_other_fee.GetHash());
    BOOST_CHECK(CTransaction{tx_a}.GetHash() == tx_a.GetHash());
    // Each instance still has its own hash for the commitment of the coinbase
    BOOST_CHECK(CTransaction{tx_a}.GetInstanceHash() != CTransaction{tx_b}.GetInstanceHash());
    // The outputs are part of the txid as before
    CMutableTransaction tx_other_output{tx_a};
    tx_other_output.vout[0].nValue++;
    BOOST_CHECK(tx_a.GetHash() != tx_other_output.GetHash());
    // And it is not the txid of the same withdrawal as version 2
    const CMutableTransaction tx_v2{unlock_tx(v2)};
    BOOST_CHECK(IsAssetUnlockWithStableTxid(tx_v2));
    BOOST_CHECK(tx_v2.GetHash() != tx_a.GetHash());
    BOOST_CHECK_EQUAL(GetAssetUnlockIndex(tx_a), 77U);
    // Payloads of other sizes are no asset unlock payloads, whatever their version byte
    CMutableTransaction tx_short{tx_a};
    tx_short.vExtraPayload.resize(ASSET_UNLOCK_SCHEME_PAYLOAD_MIN_SIZE - 1);
    BOOST_CHECK(!IsAssetUnlockPayload(tx_short));
    CMutableTransaction tx_long{tx_a};
    tx_long.vExtraPayload.resize(ASSET_UNLOCK_SCHEME_PAYLOAD_MAX_SIZE + 1);
    BOOST_CHECK(!IsAssetUnlockPayload(tx_long));
}

BOOST_AUTO_TEST_CASE(reference_vectors_of_messages)
{
    // What a quorum on BLS24-509 signs and how the signed objects are written, as src/bls24/reference/reference.py builds
    // them byte by byte (src/bls24/vectors/bls24_vectors.json, "messages"): this code's own objects serialise to those
    // bytes, hash to those hashes and verify those signatures.
    const UniValue all{read_json(json_tests::bls24_vectors)};
    const UniValue& vectors{all[0]["messages"]};
    const auto hash_of = [](const UniValue& hex) { return uint256{ParseHex(hex.get_str())}; };
    const auto key_of = [](const UniValue& hex) {
        CBLSPublicKey key;
        key.SetBytes(ParseHex(hex.get_str()), BLSScheme::Bls24);
        BOOST_REQUIRE(key.IsValid());
        return key;
    };
    const auto signature_of = [](const UniValue& hex) {
        CBLSSignature signature;
        signature.SetBytes(ParseHex(hex.get_str()), BLSScheme::Bls24);
        BOOST_REQUIRE(signature.IsValid());
        return signature;
    };
    const auto type_of = [](const UniValue& vector) {
        return static_cast<Consensus::LLMQType>(vector["llmq_type"].getInt<int>());
    };
    const auto transaction_of = [](const UniValue& hex) {
        CMutableTransaction tx;
        DataStream ss{ParseHex(hex.get_str())};
        ss >> TX_NO_WITNESS(tx);
        BOOST_CHECK(ss.empty());
        return tx;
    };
    const CBLSPublicKey quorum_key{key_of(vectors["quorum_public_key"])};
    const uint256 quorum_hash{hash_of(vectors["quorum_hash"])};

    {
        const UniValue& vector{vectors["chainlock"]};
        const CBLSSignature signature{signature_of(vector["signature"])};
        const chainlock::ChainLockSig clsig{vector["height"].getInt<int32_t>(), hash_of(vector["block_hash"]), signature};
        BOOST_CHECK_EQUAL(HexStr(Bytes(clsig)), vector["clsigbls24"].get_str());
        BOOST_CHECK(::SerializeHash(clsig) == hash_of(vector["inventory_hash"]));
        const uint256 request_id{chainlock::GenSigRequestId(clsig.getHeight())};
        BOOST_CHECK(request_id == hash_of(vector["request_id"]));
        const llmq::SignHash sign_hash{type_of(vector), quorum_hash, request_id, clsig.getBlockHash()};
        BOOST_CHECK(sign_hash.Get() == hash_of(vector["sign_hash"]));
        BOOST_CHECK(signature.VerifyInsecure(quorum_key, sign_hash.Get()));
    }
    // The lock of one transaction in epochs 0, 1 and a per-event epoch: version 3, the epoch, the signature
    BOOST_REQUIRE_EQUAL(vectors["instantsend_locks"].size(), 3U);
    for (const UniValue& vector : vectors["instantsend_locks"].getValues()) {
        instantsend::InstantSendLock lock;
        lock.nVersion = vector["version"].getInt<uint8_t>();
        BOOST_CHECK_EQUAL(lock.nVersion, instantsend::InstantSendLock::BLS24_VERSION);
        lock.epoch = vector["epoch"].getInt<uint32_t>();
        for (const UniValue& input : vector["inputs"].getValues()) {
            lock.inputs.emplace_back(Txid::FromUint256(hash_of(input["txid"])), input["index"].getInt<uint32_t>());
        }
        lock.txid = hash_of(vector["txid"]);
        lock.cycleHash = hash_of(vector["cycle_hash"]);
        const CBLSSignature signature{signature_of(vector["signature"])};
        lock.sig.Set(signature);
        BOOST_CHECK_EQUAL(HexStr(Bytes(lock)), vector["isdlock"].get_str());
        BOOST_CHECK(::SerializeHash(lock) == hash_of(vector["inventory_hash"]));
        BOOST_CHECK(lock.GetRequestId() == hash_of(vector["request_id"]));
        for (size_t i{0}; i < lock.inputs.size(); i++) {
            BOOST_CHECK(instantsend::GenInputLockRequestId(lock.inputs[i], lock.epoch) == hash_of(vector["input_request_ids"][i]));
        }
        const llmq::SignHash sign_hash{type_of(vector), quorum_hash, lock.GetRequestId(), lock.txid};
        BOOST_CHECK(sign_hash.Get() == hash_of(vector["sign_hash"]));
        BOOST_CHECK(signature.VerifyInsecure(quorum_key, sign_hash.Get()));
    }
    BOOST_REQUIRE_EQUAL(vectors["commitments"].size(), 2U);
    for (const UniValue& vector : vectors["commitments"].getValues()) {
        llmq::CFinalCommitment qc;
        qc.nVersion = vector["version"].getInt<uint16_t>();
        qc.llmqType = type_of(vector);
        qc.quorumHash = quorum_hash;
        qc.quorumIndex = vector["quorum_index"].isNull() ? 0 : vector["quorum_index"].getInt<int16_t>();
        std::vector<CBLSPublicKey> signers;
        for (size_t i{0}; i < vector["signers"].size(); i++) {
            qc.signers.push_back(vector["signers"][i].get_bool());
            qc.validMembers.push_back(vector["valid_members"][i].get_bool());
            if (qc.signers.back()) signers.push_back(key_of(vector["operator_public_keys"][i]));
        }
        qc.quorumPublicKey = quorum_key;
        qc.quorumVvecHash = hash_of(vector["verification_vector_hash"]);
        qc.quorumSig = signature_of(vector["quorum_signature"]);
        qc.membersSig = signature_of(vector["members_signature"]);
        BOOST_CHECK(qc.GetBLSScheme() == BLSScheme::Bls24);
        BOOST_CHECK_EQUAL(qc.IsIndexed(), !vector["quorum_index"].isNull());
        BOOST_CHECK_EQUAL(HexStr(Bytes(qc)), vector["serialised"].get_str());
        const uint256 commitment_hash{llmq::BuildCommitmentHash(qc.llmqType, qc.quorumHash, qc.validMembers,
                                                                qc.quorumPublicKey, qc.quorumVvecHash, BLSScheme::Bls24)};
        BOOST_CHECK(commitment_hash == hash_of(vector["commitment_hash"]));
        BOOST_CHECK(qc.quorumSig.VerifyInsecure(quorum_key, commitment_hash));
        BOOST_CHECK(llmq::utils::VerifyMembersSig(qc.membersSig, signers, commitment_hash, BLSScheme::Bls24));
        BOOST_CHECK_EQUAL(CBLSPublicKey::AggregateInsecure(signers).ToString(), vector["sum_of_signers_keys"].get_str());
        // Not under the keys of all the members where one of them did not sign
        std::vector<CBLSPublicKey> everyone;
        for (const UniValue& key : vector["operator_public_keys"].getValues()) {
            everyone.push_back(key_of(key));
        }
        BOOST_CHECK(!llmq::utils::VerifyMembersSig(qc.membersSig, everyone, commitment_hash, BLSScheme::Bls24));
    }
    BOOST_REQUIRE_EQUAL(vectors["coinbase_payloads"].size(), 2U);
    for (const UniValue& vector : vectors["coinbase_payloads"].getValues()) {
        CCbTx cbtx;
        cbtx.nVersion = CCbTx::Version::CLSIG_SCHEME;
        cbtx.nHeight = vector["height"].getInt<int32_t>();
        cbtx.merkleRootMNList = hash_of(vector["merkle_root_mn_list"]);
        cbtx.merkleRootQuorums = hash_of(vector["merkle_root_quorums"]);
        cbtx.bestCLHeightDiff = vector["best_cl_height_diff"].getInt<uint32_t>();
        cbtx.creditPoolBalance = vector["credit_pool_balance"].getInt<int64_t>();
        cbtx.merkleRootAssetUnlocks = hash_of(vector["merkle_root_asset_unlocks"]);
        cbtx.bls24SwitchHeight = vector["bls24_switch_height"].getInt<uint32_t>();
        const bool with_chainlock{vector["best_cl_scheme"].getInt<int>() == CCbTx::CL_SCHEME_BLS24_509};
        if (with_chainlock) cbtx.bestCLSignature.Set(signature_of(vector["best_cl_proof"]));
        // The library's vectors still number this payload 5, the version it had before lane 9's fields took that
        // number; what follows the two bytes of the version is the same
        std::string serialised{vector["serialised"].get_str()};
        if (serialised.starts_with("0500")) serialised.replace(0, 4, "0600");
        BOOST_CHECK_EQUAL(HexStr(Bytes(cbtx)), serialised);
        const CCbTx read{Read<CCbTx>(ParseHex(serialised))};
        BOOST_CHECK_EQUAL(read.bestCLSignature.Get().IsValid(), with_chainlock);
        BOOST_CHECK_EQUAL(read.bls24SwitchHeight, cbtx.bls24SwitchHeight);
        BOOST_CHECK_EQUAL(read.creditPoolBalance, cbtx.creditPoolBalance);
    }
    {
        const UniValue& vector{vectors["asset_unlock"]};
        const CBLSSignature signature{signature_of(vector["signature"])};
        const uint64_t index{vector["index"].getInt<uint64_t>()};
        const CAssetUnlockPayload payload{
            3,           index,    vector["fee"].getInt<uint32_t>(), vector["requested_height"].getInt<uint32_t>(),
            quorum_hash, signature};
        BOOST_CHECK_EQUAL(HexStr(Bytes(payload)), vector["payload"].get_str());
        const CAssetUnlockPayload without_proof{
            3, index, payload.getFee(), payload.getRequestedHeight(), quorum_hash, CBLSSignature{}};
        BOOST_CHECK_EQUAL(HexStr(Bytes(without_proof)), vector["payload_without_proof"].get_str());
        CMutableTransaction tx{transaction_of(vector["transaction"])};
        BOOST_CHECK_EQUAL(tx.nType, TRANSACTION_ASSET_UNLOCK);
        BOOST_CHECK_EQUAL(HexStr(tx.vExtraPayload), vector["payload"].get_str());
        // The id of the transaction is that of its first 13 bytes of payload: whichever quorum signs it, and when
        BOOST_CHECK(tx.GetHash().ToUint256() == hash_of(vector["txid"]));
        BOOST_CHECK(CTransaction{tx}.GetHash().ToUint256() == hash_of(vector["txid"]));
        // What the quorum signs is the transaction with the proof left out (CheckAssetUnlockTx)
        CMutableTransaction unsigned_tx{tx};
        SetTxPayload(unsigned_tx, without_proof);
        const uint256 message_hash{::SerializeHash(unsigned_tx)};
        BOOST_CHECK(message_hash == hash_of(vector["message_hash"]));
        const uint256 request_id{::SerializeHash(std::make_pair(std::string{"plwdtx"}, index))};
        BOOST_CHECK(request_id == hash_of(vector["request_id"]));
        const llmq::SignHash sign_hash{type_of(vector), quorum_hash, request_id, message_hash};
        BOOST_CHECK(sign_hash.Get() == hash_of(vector["sign_hash"]));
        BOOST_CHECK(signature.VerifyInsecure(quorum_key, sign_hash.Get()));
    }
    {
        const UniValue& vector{vectors["ehf_signal"]};
        const CBLSSignature signature{signature_of(vector["signature"])};
        MNHFTxPayload payload;
        payload.nVersion = MNHFTxPayload::BLS24_VERSION;
        payload.signal.versionBit = vector["version_bit"].getInt<uint8_t>();
        payload.signal.quorumHash = quorum_hash;
        payload.signal.sig = signature;
        BOOST_CHECK_EQUAL(HexStr(Bytes(payload)), vector["payload"].get_str());
        BOOST_CHECK(payload.GetRequestId() == hash_of(vector["request_id"]));
        CMutableTransaction tx{transaction_of(vector["transaction"])};
        BOOST_CHECK_EQUAL(tx.nType, TRANSACTION_MNHF_SIGNAL);
        MNHFTxPayload unsigned_payload{payload};
        unsigned_payload.signal.sig = CBLSSignature();
        BOOST_CHECK_EQUAL(HexStr(Bytes(unsigned_payload)), vector["payload_without_signature"].get_str());
        SetTxPayload(tx, unsigned_payload);
        const uint256 message_hash{tx.GetHash().ToUint256()};
        BOOST_CHECK(message_hash == hash_of(vector["message_hash"]));
        const llmq::SignHash sign_hash{type_of(vector), quorum_hash, payload.GetRequestId(), message_hash};
        BOOST_CHECK(sign_hash.Get() == hash_of(vector["sign_hash"]));
        BOOST_CHECK(signature.VerifyInsecure(quorum_key, sign_hash.Get()));
    }
    {
        const UniValue& vector{vectors["recovered_signature"]};
        CBLSLazySignature lazy;
        lazy.Set(signature_of(vector["signature"]));
        const llmq::CRecoveredSig recovered{type_of(vector), quorum_hash, hash_of(vector["request_id"]),
                                            hash_of(vector["message_hash"]), lazy};
        BOOST_CHECK_EQUAL(HexStr(Bytes(recovered)), vector["qsigrec"].get_str());
        BOOST_CHECK(recovered.GetHash() == hash_of(vector["inventory_hash"]));
        BOOST_CHECK(recovered.buildSignHash().Get() == hash_of(vectors["chainlock"]["sign_hash"]));
    }
}

BOOST_AUTO_TEST_CASE(masternode_list_diff_version_2)
{
    const auto params{ProtocolSerParams::Network(PROTOCOL_VERSION)};
    const auto bytes_of = [&](const CSimplifiedMNListDiff& diff) {
        DataStream ss{};
        ss << params(diff);
        return std::vector<uint8_t>{UCharCast(ss.data()), UCharCast(ss.data() + ss.size())};
    };
    const auto read = [&](const std::vector<uint8_t>& bytes, CSimplifiedMNListDiff& diff) {
        try {
            DataStream ss{bytes};
            ss >> params(diff);
            return ss.empty();
        } catch (const std::ios_base::failure&) {
            return false;
        }
    };
    const uint256 hash{InsecureRand256()};
    const CBLSSignature sig_381{NewKey(BLSCurve::Bls12_381).Sign(hash)};
    const CBLSSignature sig_bls24{NewKey().Sign(hash)};

    // Only ChainLock signatures of BLS12-381 and the place of one that is missing: version 1 as it was
    CSimplifiedMNListDiff v1;
    v1.quorumsCLSigs[sig_381] = {0, 2};
    v1.quorumsCLSigs[CBLSSignature()] = {1};
    BOOST_CHECK_EQUAL(v1.nVersion, CSimplifiedMNListDiff::CURRENT_VERSION);
    const auto v1_bytes{bytes_of(v1)};
    CSimplifiedMNListDiff v1_read;
    BOOST_REQUIRE(read(v1_bytes, v1_read));
    BOOST_CHECK(v1_read.quorumsCLSigs == v1.quorumsCLSigs);
    const size_t before_sigs{v1_bytes.size() - (1 + (SIG_381 + 1 + 2 * 2) + (SIG_381 + 1 + 2))};

    // With one of BLS24-509 among them every entry names its scheme
    CSimplifiedMNListDiff v2{v1};
    v2.quorumsCLSigs[sig_bls24] = {3, 4};
    v2.nVersion = CSimplifiedMNListDiff::CLSIG_SCHEME_VERSION;
    const auto v2_bytes{bytes_of(v2)};
    BOOST_CHECK_EQUAL(v2_bytes.size(), before_sigs + 1 + (1 + 1 + SIG_381 + 1 + 2 * 2) + (1 + 1 + SIG_381 + 1 + 2) +
                                           (1 + 1 + SIG + 1 + 2 * 2));
    // Nothing ahead of the signatures differs but the version, which is first
    BOOST_CHECK(std::equal(v1_bytes.begin() + 2, v1_bytes.begin() + before_sigs, v2_bytes.begin() + 2));
    CSimplifiedMNListDiff v2_read;
    BOOST_REQUIRE(read(v2_bytes, v2_read));
    BOOST_CHECK_EQUAL(v2_read.nVersion, 2);
    BOOST_CHECK(v2_read.quorumsCLSigs == v2.quorumsCLSigs);
    BOOST_CHECK(v2_read.quorumsCLSigs.at(sig_bls24) == (std::set<uint16_t>{3, 4}));
    BOOST_CHECK(v2_read.quorumsCLSigs.at(CBLSSignature()) == (std::set<uint16_t>{1}));
    BOOST_CHECK(bytes_of(v2_read) == v2_bytes);

    // What version 2 does not read: a scheme that is not known and a signature of the size of
    // the other scheme. The entries are in the order of the map, so the first is looked up.
    const auto entries{v2.GetCLSigEntries()};
    BOOST_REQUIRE_EQUAL(entries.size(), 3U);
    for (size_t i{0}; i < entries.size(); i++) {
        auto bad{entries};
        bad[i].first = 2;
        CSimplifiedMNListDiff rejected;
        BOOST_CHECK_THROW(rejected.SetCLSigEntries(bad), std::ios_base::failure);
        bad = entries;
        bad[i].first ^= 1;
        BOOST_CHECK_THROW(rejected.SetCLSigEntries(bad), std::ios_base::failure);
        bad = entries;
        bad[i].second.first.pop_back();
        BOOST_CHECK_THROW(rejected.SetCLSigEntries(bad), std::ios_base::failure);
    }
    std::vector<uint8_t> wrong_version{v2_bytes};
    wrong_version[0] = 1;
    CSimplifiedMNListDiff rejected;
    BOOST_CHECK(!read(wrong_version, rejected));
    wrong_version = v1_bytes;
    wrong_version[0] = 2;
    BOOST_CHECK(!read(wrong_version, rejected));
}

BOOST_AUTO_TEST_CASE(switch_waits_for_every_condition)
{
    // Decision heights: every window of blocks, and not before the delay after activation
    Consensus::Params params;
    params.nBls24SwitchWindow = 24;
    params.nBls24SwitchDelay = 120;
    BOOST_CHECK(params.IsBls24DecisionHeight(480, /*active_since=*/360));
    BOOST_CHECK(params.IsBls24DecisionHeight(504, 360));
    BOOST_CHECK(!params.IsBls24DecisionHeight(456, 360));
    BOOST_CHECK(!params.IsBls24DecisionHeight(479, 360));
    BOOST_CHECK(!params.IsBls24DecisionHeight(481, 360));
    BOOST_CHECK(params.IsBls24DecisionHeight(480, 300));
    BOOST_CHECK(!params.IsBls24DecisionHeight(480, 361));

    // The share of the keys: four fifths, and a list without masternodes has none
    BOOST_CHECK(params.HasBls24KeyShare(/*registered=*/4, /*valid=*/5));
    BOOST_CHECK(!params.HasBls24KeyShare(3, 5));
    BOOST_CHECK(params.HasBls24KeyShare(80, 100));
    BOOST_CHECK(!params.HasBls24KeyShare(79, 100));
    BOOST_CHECK(params.HasBls24KeyShare(13, 16));
    BOOST_CHECK(!params.HasBls24KeyShare(12, 16));
    BOOST_CHECK(!params.HasBls24KeyShare(0, 0));
    params.nBls24MinKeyPercent = 100;
    BOOST_CHECK(!params.HasBls24KeyShare(4, 5));
    BOOST_CHECK(params.HasBls24KeyShare(5, 5));

    // What a block at a decision height asks of its parent, one condition missing at a time
    CSpecialTxProcessor::Bls24SwitchStatus ready;
    ready.valid = 10;
    ready.registered = ready.required = 8;
    ready.valid_evo = 5;
    ready.registered_evo = ready.required_evo = 4;
    ready.quorums = {{Consensus::LLMQType::LLMQ_TEST_BLS24, 2, 2}, {Consensus::LLMQType::LLMQ_TEST_PLATFORM_BLS24, 4, 4}};
    BOOST_CHECK(ready.Ready());
    auto status{ready};
    status.registered = 7;
    BOOST_CHECK(!status.Ready());
    status = ready;
    status.registered_evo = 3;
    BOOST_CHECK(!status.Ready());
    status = ready;
    status.quorums[1].mined = 3;
    BOOST_CHECK(!status.Ready());
    // A key counts for a masternode that takes part: of those with a key, as many as there are valid seats among
    // the seats of the quorums in use. Ten with a key of ten, eight asked for: with a fifth of the seats left out
    // that is eight, with one seat more it is seven.
    status = ready;
    status.registered = 10;
    status.seats = 20;
    status.valid_seats = 16;
    BOOST_CHECK(status.Ready());
    status.valid_seats = 15;
    BOOST_CHECK(!status.Ready());
    // With exactly the share of keys that is asked for, every seat has to be valid
    status.registered = 8;
    status.valid_seats = 19;
    BOOST_CHECK(!status.Ready());
    status.valid_seats = 20;
    BOOST_CHECK(status.Ready());
    // The evo masternodes by the seats of the quorums that Platform passes to
    status.seats_evo = 12;
    status.valid_seats_evo = 11;
    BOOST_CHECK(!status.Ready());
    status.registered_evo = 5;
    BOOST_CHECK(status.Ready());
    using Status = CSpecialTxProcessor::Bls24SwitchStatus;
    BOOST_CHECK_EQUAL(Status::TakingPart(2400, 3520, 3520), 2400U);
    BOOST_CHECK_EQUAL(Status::TakingPart(2400, 3520, 3168), 2160U);
    BOOST_CHECK_EQUAL(Status::TakingPart(2400, 0, 0), 2400U);
    BOOST_CHECK_EQUAL(Status::TakingPart(0, 20, 20), 0U);
    status = ready;
    // Platform is to pass to a quorum on BLS24-509 and v24, which its asset unlocks need, is not active
    status.withdrawals_ready = false;
    BOOST_CHECK(!status.Ready());
}

BOOST_AUTO_TEST_CASE(masternode_state_with_operator_key)
{
    CDeterministicMNState state;
    state.nVersion = ProTxVersion::BasicBLS;
    const CBLSSecretKey state_operator_secret{NewKey(BLSCurve::Bls12_381)};
    state.pubKeyOperator.Set(state_operator_secret.GetPublicKey());
    state.netInfo = NetInfoInterface::MakeNetInfo(state.nVersion);
    state.keyIDOwner = CKeyID{uint160{std::vector<uint8_t>(20, 7)}};
    state.keyIDVoting = state.keyIDOwner;
    BOOST_CHECK(!state.HasBls24OperatorKey());
    constexpr OperatorKeyRules BEFORE_PQAI2{}, PQAI2{.bls24_active = true}, SIGNING{.bls24_active = true, .bls24_signing = true};
    // What signs for the operator: its key on BLS12-381 until the quorums on BLS24-509 sign, then nothing
    for (const auto rules : {BEFORE_PQAI2, PQAI2}) {
        BOOST_CHECK(*Assert(state.OperatorSigningKey(rules)) == state.pubKeyOperator.Get());
    }
    BOOST_CHECK(state.OperatorSigningKey(SIGNING) == nullptr);

    // The key on BLS24-509 is role 4 of the masternode's key entries, and the state has it there alone
    const CBLSPublicKey key{NewKey().GetPublicKey()};
    state.pq.bls24OperatorKey = key.ToByteVector(BLSScheme::Bls24);
    BOOST_CHECK(state.HasBls24OperatorKey());
    // which signs for the operator from pqai2 on. Before pqai2 its key on BLS12-381 does, as for a node of the
    // release that brought role 4 and not the curve
    for (const auto rules : {PQAI2, SIGNING}) {
        BOOST_CHECK(*Assert(state.OperatorSigningKey(rules)) == key);
    }
    BOOST_CHECK(*Assert(state.OperatorSigningKey(BEFORE_PQAI2)) == state.pubKeyOperator.Get());
    // A provider transaction of the operator is signed with its key on BLS12-381 whatever role 4 holds, and with no
    // BLS key once the quorums on BLS24-509 sign
    BOOST_CHECK(OperatorBlsKeyFor(state, /*bls24_signing=*/false) == state.pubKeyOperator.Get());
    BOOST_CHECK(!OperatorBlsKeyFor(state, /*bls24_signing=*/true).IsValid());
    const uint256 provider_hash{uint256::ONE};
    const CBLSSignature provider_sig{state_operator_secret.Sign(provider_hash)};
    BOOST_CHECK(VerifyOperatorBlsSig(state, /*bls24_signing=*/false, provider_hash, provider_sig.ToByteVector(), BLSScheme::Basic));
    BOOST_CHECK(!VerifyOperatorBlsSig(state, /*bls24_signing=*/true, provider_hash, provider_sig.ToByteVector(), BLSScheme::Basic));
    const auto read{Read<CDeterministicMNState>(Bytes(state))};
    BOOST_CHECK(read.pq == state.pq);
    BOOST_CHECK(read.Bls24OperatorKey() == key);
    BOOST_CHECK(read.QuorumOperatorKey(/*bls24=*/true) == key);
    BOOST_CHECK(read.QuorumOperatorKey(/*bls24=*/false) == state.pubKeyOperator.Get());

    // A state that was copied from one whose key was read, and then given another key, has that other key
    CDeterministicMNState changed{state};
    const CBLSPublicKey other{NewKey().GetPublicKey()};
    changed.pq.bls24OperatorKey = other.ToByteVector(BLSScheme::Bls24);
    BOOST_CHECK(changed.Bls24OperatorKey() == other);
    BOOST_CHECK(state.Bls24OperatorKey() == key);
    // and so has a state that a diff gives it to
    const CDeterministicMNStateDiff diff{state, changed};
    BOOST_CHECK_EQUAL(diff.fields, static_cast<uint32_t>(CDeterministicMNStateDiff::Field_pq));
    CDeterministicMNState applied{state};
    Read<CDeterministicMNStateDiff>(Bytes(diff)).ApplyToState(applied);
    BOOST_CHECK(*Assert(applied.OperatorSigningKey(SIGNING)) == other);

    // On a network without the curve the key is registered and nothing more: the operator is operated with its
    // key on BLS12-381, and the masternode is no member of quorums on BLS24-509
    bls24::SetEnabled(false);
    BOOST_CHECK(!state.HasBls24OperatorKey());
    BOOST_CHECK(*Assert(state.OperatorSigningKey(PQAI2)) == state.pubKeyOperator.Get());
    bls24::SetEnabled(true);

    // A new operator key on BLS12-381 is a new operator: the key on BLS24-509 goes with the old one
    changed.ResetOperatorFields();
    BOOST_CHECK(!changed.HasBls24OperatorKey());
}

//! A node with a chain on which the deployment is active
struct Bls24ActiveChainSetup : TestChain100Setup {
    Bls24ActiveChainSetup() :
        TestChain100Setup{ChainType::REGTEST, {"-testactivationheight=pqai2@50"}}
    {
    }
};

BOOST_FIXTURE_TEST_CASE(commitments_asked_of_inbound_peers_at_one_tip, Bls24ActiveChainSetup)
{
    // A final commitment from a peer is verified before it is known to be of use, and one that fails costs its
    // sender a connection, which is free to whoever has addresses. What a node asks the peers that connected to it
    // for is therefore bounded for the node and not for a source: so many commitments that nobody has announced
    // before, between one tip and the next, from however many addresses. The peers the node chose, and those its
    // operator named or exempted, are always asked: an honest commitment comes from them. What a peer announces
    // beyond the tip's number is kept for it and asked for at the next tip (p2p_bls24_commitment_budget.py has
    // the shares of the peers and the peers that send nothing).
    LOCK(NetEventsInterface::g_msgproc_mutex);
    BOOST_REQUIRE(llmq::GetBls24State(*m_node.chainman, WITH_LOCK(::cs_main, return m_node.chainman->ActiveTip())).enabled);
    {
        // What a node compares when it starts: the switch that the tip's coinbase names with its record. This
        // tip is from before DIP3, its coinbase has no payload and names none.
        LOCK(::cs_main);
        const CBlockIndex* const tip{m_node.chainman->ActiveTip()};
        BOOST_REQUIRE(!DeploymentActiveAt(*tip, *m_node.chainman, Consensus::DEPLOYMENT_DIP0003));
        bilingual_str error;
        BOOST_CHECK(m_node.chainman->CheckBls24Decisions(m_node.chainman->ActiveChainstate(), error));
    }

    BanMan* const banman{Assert(m_node.banman.get())};
    auto* const connman{static_cast<ConnmanTestMsg*>(m_node.connman.get())};
    PeerManager* const peerman{m_node.peerman.get()};
    // A new tip is what gives the node the next sixteen, and the fixture's peer manager does not hear of one
    RegisterValidationInterface(peerman);
    //! Every peer at an address of its own
    uint32_t addresses{0};
    const auto fresh_address = [&] {
        struct in_addr in;
        in.s_addr = htonl(0xa0b0c000 + ++addresses);
        return CAddress{CService{CNetAddr{in}, Params().GetDefaultPort()}, NODE_NONE};
    };
    uint8_t commitments{0};
    const auto new_commitment = [&] {
        uint256 hash;
        *hash.begin() = ++commitments;
        return hash;
    };

    NodeId id{0};
    //! Whether a peer of this kind is asked for the commitment after it announced it. `seconds` is how long it is
    //! given: a second source of a commitment is asked when the first has not answered.
    const auto asked = [&](const uint256& hash, ConnectionType type, const CAddress& addr,
                           NetPermissionFlags permissions = NetPermissionFlags::None,
                           int seconds = 30) EXCLUSIVE_LOCKS_REQUIRED(NetEventsInterface::g_msgproc_mutex) {
        CNode* node{new CNode{id++, /*sock=*/nullptr, addr, /*nKeyedNetGroupIn=*/0, /*nLocalHostNonceIn=*/0, CAddress(),
                              /*addrNameIn=*/"", type, /*inbound_onion=*/false,
                              CNodeOptions{.permission_flags = permissions}}};
        connman->AddTestNode(*node);
        connman->Handshake(*node, /*successfully_connected=*/true, ServiceFlags(NODE_NETWORK),
                           ServiceFlags(NODE_NETWORK), PROTOCOL_VERSION, /*relay_txs=*/true);
        (void)connman->ReceiveMsgFrom(*node, NetMsg::Make(NetMsgType::INV,
                                                          std::vector<CInv>{CInv{MSG_QUORUM_FINAL_COMMITMENT, hash}}));
        node->fPauseSend = false;
        connman->ProcessMessagesOnce(*node);
        bool got_request{false};
        for (int second{0}; second < seconds && !got_request; second += 5) {
            SetMockTime(GetTime() + 5);
            peerman->SendMessages(node);
            LOCK(node->cs_vSend);
            got_request = std::ranges::any_of(node->vSendMsg, [](const CSerializedNetMsg& msg) {
                return msg.m_type == NetMsgType::GETDATA;
            });
        }
        BOOST_CHECK(!node->fDisconnect);
        return got_request;
    };
    //! Whether a peer that was not asked when it announced has been asked since
    const auto asked_since = [&](NodeId peer) EXCLUSIVE_LOCKS_REQUIRED(NetEventsInterface::g_msgproc_mutex) {
        CNode* const node{connman->TestNodes().at(peer)};
        peerman->SendMessages(node);
        LOCK(node->cs_vSend);
        return std::ranges::any_of(node->vSendMsg, [](const CSerializedNetMsg& msg) { return msg.m_type == NetMsgType::GETDATA; });
    };
    SetMockTime(GetTime());

    // Sixteen commitments from sixteen addresses are asked for, and the seventeenth from no address
    uint256 first;
    for (int i{0}; i < 16; i++) {
        const uint256 hash{new_commitment()};
        if (i == 0) first = hash;
        BOOST_CHECK(asked(hash, ConnectionType::INBOUND, fresh_address()));
    }
    std::vector<NodeId> passed_over{id, id + 1};
    BOOST_CHECK(!asked(new_commitment(), ConnectionType::INBOUND, fresh_address()));
    BOOST_CHECK(!asked(new_commitment(), ConnectionType::INBOUND, fresh_address()));
    // A peer that the node chose is asked, and one that the operator named or exempted
    const uint256 from_chosen{new_commitment()};
    BOOST_CHECK(asked(from_chosen, ConnectionType::OUTBOUND_FULL_RELAY, fresh_address()));
    BOOST_CHECK(asked(new_commitment(), ConnectionType::MANUAL, fresh_address()));
    BOOST_CHECK(asked(new_commitment(), ConnectionType::INBOUND, fresh_address(), NetPermissionFlags::NoBan));
    // What they are asked for takes nothing of what the others may be asked for, and gives them nothing
    passed_over.push_back(id);
    BOOST_CHECK(!asked(new_commitment(), ConnectionType::INBOUND, fresh_address()));
    // An inbound peer that announces a commitment that was announced before is one more source of it: it is asked
    // when the peer that announced it first has not answered
    BOOST_CHECK(asked(first, ConnectionType::INBOUND, fresh_address(), NetPermissionFlags::None, /*seconds=*/300));
    BOOST_CHECK(asked(from_chosen, ConnectionType::INBOUND, fresh_address(), NetPermissionFlags::None, /*seconds=*/300));

    // The next tip: sixteen more, of which the first are what was passed over at the tip before
    for (const NodeId peer : passed_over)
        BOOST_CHECK(!asked_since(peer));
    CreateAndProcessBlock({}, GetScriptForRawPubKey(coinbaseKey.GetPubKey()));
    SyncWithValidationInterfaceQueue();
    for (const NodeId peer : passed_over)
        BOOST_CHECK(asked_since(peer));
    // An inbound peer at a discouraged address is not asked, and takes nothing of the sixteen
    const CAddress discouraged{fresh_address()};
    banman->Discourage(discouraged);
    BOOST_CHECK(!asked(new_commitment(), ConnectionType::INBOUND, discouraged));
    for (size_t i{passed_over.size()}; i < 16; i++) {
        BOOST_CHECK(asked(new_commitment(), ConnectionType::INBOUND, fresh_address()));
    }
    BOOST_CHECK(!asked(new_commitment(), ConnectionType::INBOUND, fresh_address()));
    // The operator's own choice is asked, whatever is held against its address
    BOOST_CHECK(asked(new_commitment(), ConnectionType::MANUAL, discouraged));

    // A peer whose answers this node took for mining comes before the others at the next tip, for as many as it
    // has such answers; an answer that is of no use and not wrong gives its sender nothing
    {
        auto& held{*m_node.chainman->ActiveEvo().quorum_block_processor};
        // A commitment from a peer goes through every handler of a message; the fixture has not loaded what
        // one of them reads
        if (!m_node.mn_metaman->IsValid()) BOOST_REQUIRE(m_node.mn_metaman->LoadCache(/*load_cache=*/false));
        const auto next_tip = [&] {
            CreateAndProcessBlock({}, GetScriptForRawPubKey(coinbaseKey.GetPubKey()));
            SyncWithValidationInterfaceQueue();
        };
        //! What a peer was asked for since it was last looked at
        const auto requests = [&](NodeId peer) EXCLUSIVE_LOCKS_REQUIRED(NetEventsInterface::g_msgproc_mutex) {
            CNode* const node{connman->TestNodes().at(peer)};
            SetMockTime(GetTime() + 5);
            peerman->SendMessages(node);
            LOCK(node->cs_vSend);
            size_t count{0};
            for (const CSerializedNetMsg& msg : node->vSendMsg) {
                if (msg.m_type != NetMsgType::GETDATA) continue;
                std::vector<CInv> invs;
                DataStream{msg.data} >> invs;
                count += std::ranges::count_if(invs, [](const CInv& inv) { return inv.type == MSG_QUORUM_FINAL_COMMITMENT; });
            }
            node->vSendMsg.clear();
            return count;
        };
        const auto announce = [&](NodeId peer, const std::vector<uint256>& hashes) EXCLUSIVE_LOCKS_REQUIRED(NetEventsInterface::g_msgproc_mutex) {
            CNode* const node{connman->TestNodes().at(peer)};
            std::vector<CInv> invs;
            invs.reserve(hashes.size());
            for (const uint256& hash : hashes)
                invs.emplace_back(MSG_QUORUM_FINAL_COMMITMENT, hash);
            (void)connman->ReceiveMsgFrom(*node, NetMsg::Make(NetMsgType::INV, invs));
            node->fPauseSend = false;
            connman->ProcessMessagesOnce(*node);
        };
        const auto answer = [&](NodeId peer, const llmq::CFinalCommitment& commitment) EXCLUSIVE_LOCKS_REQUIRED(NetEventsInterface::g_msgproc_mutex) {
            CNode* const node{connman->TestNodes().at(peer)};
            (void)connman->ReceiveMsgFrom(*node, NetMsg::Make(NetMsgType::QFCOMMITMENT, commitment));
            node->fPauseSend = false;
            connman->ProcessMessagesOnce(*node);
            BOOST_CHECK(!node->fDisconnect);
        };
        //! A commitment of a quorum of the chain, as the bytes of one are; whether it is of use is this test's
        //! to say, by holding it for mining before the peer's answer comes
        const auto commitment_of = [&](Consensus::LLMQType type, const uint256& quorum_hash) {
            llmq::CFinalCommitment commitment{*Assert(Params().GetLLMQ(type)), quorum_hash};
            commitment.nVersion = llmq::CFinalCommitment::BLS24_NON_INDEXED_QUORUM_VERSION;
            return commitment;
        };
        next_tip();
        const uint256 quorum_hash{WITH_LOCK(::cs_main, return m_node.chainman->ActiveChain()[96]->GetBlockHash())};
        // Two peers, each asked for two commitments. The first's are held for mining when its answers come;
        // the second answers with commitments of a block that nobody knows.
        const NodeId relay{id}, free_sender{id + 1};
        const auto useful_1{commitment_of(Consensus::LLMQType::LLMQ_TEST_BLS24, quorum_hash)};
        const auto useful_2{commitment_of(Consensus::LLMQType::LLMQ_TEST_PLATFORM_BLS24, quorum_hash)};
        const auto useless_1{commitment_of(Consensus::LLMQType::LLMQ_TEST_BLS24, InsecureRand256())};
        const auto useless_2{commitment_of(Consensus::LLMQType::LLMQ_TEST_PLATFORM_BLS24, InsecureRand256())};
        BOOST_CHECK(asked(::SerializeHash(useful_1), ConnectionType::INBOUND, fresh_address()));
        BOOST_CHECK(asked(::SerializeHash(useless_1), ConnectionType::INBOUND, fresh_address()));
        (void)requests(relay);
        (void)requests(free_sender);
        announce(relay, {::SerializeHash(useful_2)});
        announce(free_sender, {::SerializeHash(useless_2)});
        BOOST_CHECK_EQUAL(requests(relay), 1U);
        BOOST_CHECK_EQUAL(requests(free_sender), 1U);
        // A third peer announces the first peer's two as well, and is asked for them when the first has not
        // answered for a while: it answers after the first, with what the node holds by then
        const NodeId second_source{id};
        BOOST_CHECK(asked(::SerializeHash(useful_1), ConnectionType::INBOUND, fresh_address(), NetPermissionFlags::None, /*seconds=*/300));
        announce(second_source, {::SerializeHash(useful_2)});
        (void)requests(second_source);
        for (const auto* commitment : {&useful_1, &useful_2}) {
            BOOST_REQUIRE(held.AddMineableCommitment(*commitment));
            answer(relay, *commitment);
            answer(second_source, *commitment);
        }
        for (const auto* commitment : {&useless_1, &useless_2})
            answer(free_sender, *commitment);

        // At the next tip forty peers at forty addresses announce one each before these two announce five each:
        // the tip's sixteen are used up, and what the two announced is kept
        next_tip();
        for (int i{0}; i < 40; i++)
            (void)asked(new_commitment(), ConnectionType::INBOUND, fresh_address(), NetPermissionFlags::None, /*seconds=*/5);
        std::vector<uint256> of_relay, of_free_sender, of_second_source;
        for (int i{0}; i < 5; i++) {
            of_relay.push_back(new_commitment());
            of_free_sender.push_back(new_commitment());
            of_second_source.push_back(new_commitment());
        }
        for (const NodeId peer : {relay, free_sender, second_source})
            (void)requests(peer);
        announce(relay, of_relay);
        announce(free_sender, of_free_sender);
        announce(second_source, of_second_source);
        for (const NodeId peer : {relay, free_sender, second_source})
            BOOST_CHECK_EQUAL(requests(peer), 0U);
        // The tip after: the peer whose two answers brought the node what it holds is asked for two before
        // anybody, and has its turn with the others for the rest. The peer that answered for free has that
        // turn alone, and so has the peer whose answers came second.
        next_tip();
        const size_t relay_asked{requests(relay)};
        BOOST_CHECK_MESSAGE(relay_asked >= 2 && relay_asked <= 3, relay_asked);
        for (const NodeId peer : {free_sender, second_source}) {
            const size_t peer_asked{requests(peer)};
            BOOST_CHECK_MESSAGE(peer_asked <= 1, peer << " " << peer_asked);
        }
        // What was of no use from the one peer is not asked of another that connected to the node
        BOOST_CHECK(!asked(::SerializeHash(useless_1), ConnectionType::INBOUND, fresh_address(), NetPermissionFlags::None, /*seconds=*/300));
        BOOST_CHECK(asked(::SerializeHash(useless_1), ConnectionType::OUTBOUND_FULL_RELAY, fresh_address()));
        // Nor of one that announced it while the first peer was being asked: it would be asked when the first
        // has answered, and the answer was of no use
        const auto useless_3{commitment_of(Consensus::LLMQType::LLMQ_TEST_BLS24, InsecureRand256())};
        const NodeId asked_first{id}, announced_meanwhile{id + 1};
        BOOST_CHECK(asked(::SerializeHash(useless_3), ConnectionType::OUTBOUND_FULL_RELAY, fresh_address()));
        BOOST_CHECK(!asked(::SerializeHash(useless_3), ConnectionType::INBOUND, fresh_address(), NetPermissionFlags::None, /*seconds=*/5));
        answer(asked_first, useless_3);
        size_t asked_after{0};
        for (int i{0}; i < 60; i++)
            asked_after += requests(announced_meanwhile);
        BOOST_CHECK_EQUAL(asked_after, 0U);
    }
    SetMockTime(0);

    UnregisterValidationInterface(peerman);
    for (CNode* node : connman->TestNodes()) {
        peerman->FinalizeNode(*node);
    }
    connman->ClearTestNodes();
}

BOOST_AUTO_TEST_SUITE_END()
