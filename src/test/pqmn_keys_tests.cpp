// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <addresstype.h>
#include <arith_uint256.h>
#include <bls24/bls24.h>
#include <chain.h>
#include <chainparams.h>
#include <consensus/params.h>
#include <consensus/validation.h>
#include <evo/deterministicmns.h>
#include <evo/dmn_types.h>
#include <evo/dmnstate.h>
#include <evo/netinfo.h>
#include <evo/providertx.h>
#include <evo/specialtx.h>
#include <evo/specialtxman.h>
#include <evo/types.h>
#include <hash.h>
#include <key.h>
#include <key_io.h>
#include <messagesigner.h>
#include <mldsa/mldsa65.h>
#include <pqmn/bls24key.h>
#include <pqmn/deployment.h>
#include <pqmn/keys.h>
#include <pqmn/signing.h>
#include <primitives/block.h>
#include <primitives/transaction.h>
#include <pubkey.h>
#include <script/script.h>
#include <serialize.h>
#include <span.h>
#include <streams.h>
#include <support/allocators/secure.h>
#include <sync.h>
#include <test/util/setup_common.h>
#include <uint256.h>
#include <util/check.h>
#include <util/strencodings.h>
#include <validation.h>

#include <univalue.h>

#include <boost/test/unit_test.hpp>

#include <algorithm>
#include <array>
#include <cstdint>
#include <functional>
#include <initializer_list>
#include <ios>
#include <memory>
#include <numeric>
#include <optional>
#include <string>
#include <tuple>
#include <utility>
#include <variant>
#include <vector>

namespace {
pqmn::CKeyEntry MakeEntry(pqmn::Role role, uint8_t fill)
{
    pqmn::CKeyEntry entry;
    entry.role = static_cast<uint8_t>(role);
    entry.pubKey.assign(mldsa65::PUBLIC_KEY_SIZE, fill);
    entry.pop.assign(mldsa65::SIGNATURE_SIZE, fill);
    return entry;
}

//! An entry of the size of a role 4 (BLS24-509 operator key) entry, which this code reads and writes without knowing the role
pqmn::CKeyEntry MakeRole4Entry()
{
    pqmn::CKeyEntry entry;
    entry.role = 4;
    entry.pubKey.assign(pqmn::BLS24_OPERATOR_KEY_SIZE, 0x44);
    entry.pop.assign(64, 0x44);
    return entry;
}

pqmn::CAuth MakeAuth(uint8_t fill)
{
    pqmn::CAuth auth;
    auth.pubKey.assign(mldsa65::PUBLIC_KEY_SIZE, fill);
    auth.sig.assign(mldsa65::SIGNATURE_SIZE, fill);
    return auth;
}

std::vector<pqmn::CKeyEntry> AllEntries()
{
    return {MakeEntry(pqmn::Role::OWNER, 1), MakeEntry(pqmn::Role::VOTING, 2), MakeEntry(pqmn::Role::OPERATOR, 3),
            MakeRole4Entry()};
}

CProUpPqTx MakeLargestProUpPqTx()
{
    CProUpPqTx ptx;
    ptx.proTxHash = uint256::ONE;
    ptx.nAuth = CProUpPqTx::AUTH_PQ_OWNER;
    ptx.keys = AllEntries();
    ptx.withdrawalOp = static_cast<uint8_t>(pqmn::WithdrawalOp::SET);
    ptx.withdrawalScript = CScript() << OP_2 << std::vector<uint8_t>(32, 0x55);
    ptx.vchCollateralSig.assign(65, 0x66);
    ptx.inputsHash = uint256::TWO;
    ptx.pqAuth = MakeAuth(7);
    return ptx;
}

template <typename T>
T RoundTrip(const T& obj)
{
    DataStream ds{};
    ds << obj;
    T out;
    ds >> out;
    BOOST_CHECK(ds.empty());
    return out;
}

//! A payload whose fixed fields are followed by an optional section
struct WithTrailingAuth {
    uint32_t fixed{0};
    pqmn::CAuth auth;
    SERIALIZE_METHODS(WithTrailingAuth, obj)
    {
        READWRITE(obj.fixed);
        pqmn::SerTrailingSection(s, obj.auth, ser_action);
    }
};

CDeterministicMNState MakeState(uint16_t version = ProTxVersion::BasicBLS)
{
    CDeterministicMNState state;
    state.nVersion = version;
    state.netInfo = NetInfoInterface::MakeNetInfo(version);
    return state;
}

int32_t StoredVersion(const DataStream& serialized_state)
{
    DataStream ds{serialized_state};
    int32_t version;
    ds >> version;
    return version;
}
} // namespace

BOOST_FIXTURE_TEST_SUITE(pqmn_keys_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(key_ids_and_encodings_have_the_specified_values_and_sizes)
{
    // SHA256d(01 || fda007 || 1,952 bytes of 0x11), and SHA256d(05 || fd0001 || 256 bytes of 0x22)
    BOOST_CHECK_EQUAL(pqmn::KeyId(pqmn::ALGORITHM_ID_ML_DSA_65, std::vector<uint8_t>(1952, 0x11)).ToString(),
                      "b0f904e681668f25661998724c280bffc8ea04a4600f05f9cd20d48312ba7350");
    BOOST_CHECK_EQUAL(pqmn::KeyId(pqmn::ALGORITHM_ID_BLS24_509, std::vector<uint8_t>(256, 0x22)).ToString(),
                      "e9c15700b5c176d77a4321c8c19e95fc6c9a8afc95c15599d3b80a49fa0e31ba");
    BOOST_CHECK(MakeEntry(pqmn::Role::OWNER, 0x11).GetKeyId() ==
                pqmn::KeyId(pqmn::ALGORITHM_ID_ML_DSA_65, std::vector<uint8_t>(1952, 0x11)));
    BOOST_CHECK(MakeRole4Entry().GetKeyId() == pqmn::KeyId(pqmn::ALGORITHM_ID_BLS24_509, MakeRole4Entry().pubKey));

    // The sizes the specification gives
    BOOST_CHECK_EQUAL(::GetSerializeSize(MakeEntry(pqmn::Role::OWNER, 1)), 5268U);
    BOOST_CHECK_EQUAL(::GetSerializeSize(MakeRole4Entry()), 325U);
    BOOST_CHECK_EQUAL(::GetSerializeSize(MakeLargestProUpPqTx()), 21567U);
    CProRegTx::PqSection section;
    section.keys = AllEntries();
    section.moveAuth = MakeAuth(7);
    BOOST_CHECK_EQUAL(::GetSerializeSize(section), 21397U);
    BOOST_CHECK_EQUAL(::GetSerializeSize(pqmn::CMnState{}), 111U);
    BOOST_CHECK_EQUAL(::GetSerializeSize(pqmn::CAuth{}), 2U);
}

BOOST_AUTO_TEST_CASE(entry_list_is_well_formed_only_with_known_roles_in_ascending_order)
{
    const auto owner{MakeEntry(pqmn::Role::OWNER, 1)};
    const auto voting{MakeEntry(pqmn::Role::VOTING, 2)};
    const auto oper{MakeEntry(pqmn::Role::OPERATOR, 3)};

    BOOST_CHECK(pqmn::AreKeyEntriesWellFormed({}));
    BOOST_CHECK(pqmn::AreKeyEntriesWellFormed({owner, voting, oper}));
    BOOST_CHECK(pqmn::AreKeyEntriesWellFormed({voting}));
    BOOST_CHECK(pqmn::AreKeyEntriesWellFormed({owner, oper}));
    BOOST_CHECK(!pqmn::AreKeyEntriesWellFormed({voting, owner}));
    BOOST_CHECK(!pqmn::AreKeyEntriesWellFormed({owner, owner}));

    for (const uint8_t role : {0, 5, 255}) {
        auto entry{owner};
        entry.role = role;
        BOOST_CHECK(!entry.IsWellFormed());
        BOOST_CHECK(!pqmn::IsValidRole(role));
    }
    // Role 4 is the operator's BLS24-509 key, with the sizes of its algorithm
    BOOST_CHECK(MakeRole4Entry().IsWellFormed());
    BOOST_CHECK(pqmn::AreKeyEntriesWellFormed({owner, voting, oper, MakeRole4Entry()}));
    BOOST_CHECK(pqmn::AreKeyEntriesWellFormed({MakeRole4Entry()}));
    BOOST_CHECK(!pqmn::AreKeyEntriesWellFormed({MakeRole4Entry(), oper}));
    auto ml_dsa_sized{owner};
    ml_dsa_sized.role = 4;
    BOOST_CHECK(!ml_dsa_sized.IsWellFormed());
    auto bls24_sized{MakeRole4Entry()};
    bls24_sized.role = static_cast<uint8_t>(pqmn::Role::OPERATOR);
    BOOST_CHECK(!bls24_sized.IsWellFormed());

    auto short_key{owner};
    short_key.pubKey.pop_back();
    BOOST_CHECK(!short_key.IsWellFormed());
    auto long_pop{owner};
    long_pop.pop.push_back(0);
    BOOST_CHECK(!long_pop.IsWellFormed());
    auto no_pop{owner};
    no_pop.pop.clear();
    BOOST_CHECK(!no_pop.IsWellFormed());
}

BOOST_AUTO_TEST_CASE(proup_pq_tx_round_trips_and_signs_everything_but_its_signatures)
{
    const CProUpPqTx with_address{MakeLargestProUpPqTx()};
    const CProUpPqTx decoded{RoundTrip(with_address)};
    BOOST_CHECK(decoded.proTxHash == with_address.proTxHash);
    BOOST_CHECK_EQUAL(decoded.nAuth, with_address.nAuth);
    BOOST_CHECK(decoded.keys == with_address.keys);
    BOOST_CHECK_EQUAL(decoded.withdrawalOp, with_address.withdrawalOp);
    BOOST_CHECK(decoded.withdrawalScript == with_address.withdrawalScript);
    BOOST_CHECK(decoded.vchCollateralSig == with_address.vchCollateralSig);
    BOOST_CHECK(decoded.inputsHash == with_address.inputsHash);
    BOOST_CHECK(decoded.vchSig == with_address.vchSig);
    BOOST_CHECK(decoded.pqAuth == with_address.pqAuth);

    // Without an address neither the script nor the consent is written
    CProUpPqTx without_address{with_address};
    without_address.withdrawalOp = static_cast<uint8_t>(pqmn::WithdrawalOp::NONE);
    BOOST_CHECK_EQUAL(::GetSerializeSize(without_address), ::GetSerializeSize(with_address) - (1 + 34) - (1 + 65));
    CProUpPqTx decoded_without{with_address};
    DataStream{} << without_address >> decoded_without;
    BOOST_CHECK(decoded_without.withdrawalScript.empty());
    BOOST_CHECK(decoded_without.vchCollateralSig.empty());

    // The signatures are not part of what is signed; everything else is
    BOOST_CHECK_EQUAL(::SerializeSigHash(with_address).ToString(),
                      "b93e26b92610efd1ef5b8c70befbce1f572325a2b9e177e67ab84e9e9ef2e3c8");
    CProUpPqTx other_sigs{with_address};
    other_sigs.vchSig.assign(65, 1);
    other_sigs.pqAuth = MakeAuth(8);
    BOOST_CHECK(::SerializeSigHash(other_sigs) == ::SerializeSigHash(with_address));
    CProUpPqTx other_key{with_address};
    other_key.keys[0].pubKey[0] ^= 1;
    BOOST_CHECK(::SerializeSigHash(other_key) != ::SerializeSigHash(with_address));
    CProUpPqTx other_consent{with_address};
    other_consent.vchCollateralSig[0] ^= 1;
    BOOST_CHECK(::SerializeSigHash(other_consent) != ::SerializeSigHash(with_address));

    // No more than four entries, written or read
    CProUpPqTx five_keys{with_address};
    five_keys.keys.push_back(MakeRole4Entry());
    BOOST_CHECK_THROW(DataStream{} << five_keys, std::ios_base::failure);
    DataStream five_encoded{};
    five_encoded << CProUpPqTx::CURRENT_VERSION << uint256::ONE << uint8_t{CProUpPqTx::AUTH_PQ_OWNER} << uint8_t{5};
    for (int i{0}; i < 5; ++i) {
        five_encoded << pqmn::CKeyEntry{};
    }
    five_encoded << uint8_t{0} << uint256::TWO << std::vector<uint8_t>{} << pqmn::CAuth{};
    CProUpPqTx five_decoded;
    BOOST_CHECK_THROW(five_encoded >> five_decoded, std::ios_base::failure);

    // Nothing of another version is read, so its bytes are left over
    CProUpPqTx other_version{with_address};
    other_version.nVersion = CProUpPqTx::CURRENT_VERSION + 1;
    BOOST_CHECK_EQUAL(::GetSerializeSize(other_version), 2U);
    std::vector<unsigned char> other_version_payload{2, 0, 0xff};
    BOOST_CHECK(!GetTxPayload<CProUpPqTx>(other_version_payload));
    other_version_payload.pop_back();
    BOOST_CHECK(GetTxPayload<CProUpPqTx>(other_version_payload));
}

BOOST_AUTO_TEST_CASE(proup_pq_tx_is_trivially_valid_with_one_encoding_per_authorisation)
{
    CProUpPqTx valid;
    valid.proTxHash = uint256::ONE;
    valid.nAuth = CProUpPqTx::AUTH_PQ_OWNER;
    valid.keys = {MakeEntry(pqmn::Role::OWNER, 1), MakeEntry(pqmn::Role::VOTING, 2)};
    valid.pqAuth = MakeAuth(7);
    CProUpPqTx by_operator{valid};
    by_operator.nAuth = CProUpPqTx::AUTH_OPERATOR;
    by_operator.keys = {MakeEntry(pqmn::Role::OPERATOR, 3)};
    by_operator.pqAuth = {};
    by_operator.vchSig.assign(CBLSSignature::SerSize, 1);
    for (const CProUpPqTx& ptx : {valid, by_operator}) {
        TxValidationState state;
        BOOST_CHECK(ptx.IsTriviallyValid(state));
    }

    using Change = std::function<void(CProUpPqTx&)>;
    for (const auto& [change, reason] : std::initializer_list<std::pair<Change, std::string>>{
             {[](CProUpPqTx& p) { p.nVersion = CProUpPqTx::CURRENT_VERSION + 1; }, "bad-protx-version"},
             {[](CProUpPqTx& p) { p.withdrawalOp = 2; }, "bad-protx-pq-withdrawal"},
             {[](CProUpPqTx& p) { p.keys.clear(); }, "bad-protx-pq-empty"},
             {[](CProUpPqTx& p) { std::swap(p.keys[0], p.keys[1]); }, "bad-protx-pq-key"},
             {[](CProUpPqTx& p) { p.keys[1] = p.keys[0]; }, "bad-protx-pq-key"},
             {[](CProUpPqTx& p) { p.keys[1].pop.pop_back(); }, "bad-protx-pq-key"},
             {[](CProUpPqTx& p) { p.vchSig.assign(CPubKey::COMPACT_SIGNATURE_SIZE, 1); }, "bad-protx-pq-auth"},
             {[](CProUpPqTx& p) { p.pqAuth.sig.pop_back(); }, "bad-protx-pq-auth"},
             {[](CProUpPqTx& p) {
                  p.nAuth = CProUpPqTx::AUTH_ECDSA_OWNER;
                  p.vchSig.assign(CPubKey::COMPACT_SIGNATURE_SIZE, 1);
              },
              "bad-protx-pq-auth"},
             {[](CProUpPqTx& p) {
                  p.nAuth = CProUpPqTx::AUTH_OPERATOR;
                  p.pqAuth = {};
                  p.vchSig.assign(CBLSSignature::SerSize, 1);
              },
              "bad-protx-pq-auth"},
             {[](CProUpPqTx& p) { p.nAuth = 9; }, "bad-protx-pq-auth"},
         }) {
        CProUpPqTx ptx{valid};
        change(ptx);
        TxValidationState state;
        BOOST_CHECK(!ptx.IsTriviallyValid(state));
        BOOST_CHECK_EQUAL(state.GetRejectReason(), reason);
    }
}

BOOST_AUTO_TEST_CASE(trailing_section_is_absent_when_null_and_refused_when_empty)
{
    WithTrailingAuth without;
    without.fixed = 7;
    DataStream without_encoded{};
    without_encoded << without;
    BOOST_CHECK_EQUAL(without_encoded.size(), 4U);
    BOOST_CHECK(RoundTrip(without).auth.IsNull());

    WithTrailingAuth with{without};
    with.auth = MakeAuth(9);
    BOOST_CHECK_EQUAL(::GetSerializeSize(with), 4 + ::GetSerializeSize(with.auth));
    BOOST_CHECK(RoundTrip(with).auth == with.auth);

    // A section that is there and says nothing is a second encoding of the payload without it
    DataStream empty_section{};
    empty_section << uint32_t{7} << pqmn::CAuth{};
    WithTrailingAuth decoded;
    BOOST_CHECK_THROW(empty_section >> decoded, std::ios_base::failure);

    CProRegTx::PqSection section;
    BOOST_CHECK(section.IsNull());
    section.keys = {MakeEntry(pqmn::Role::OPERATOR, 3)};
    BOOST_CHECK(!section.IsNull());
    const auto decoded_section{RoundTrip(section)};
    BOOST_CHECK(decoded_section.keys == section.keys);
    BOOST_CHECK(decoded_section.moveAuth.IsNull());

    // The keys are signed for; the signature that takes over a collateral is not
    CProRegTx::PqSection other_move_auth{section};
    other_move_auth.moveAuth = MakeAuth(9);
    BOOST_CHECK(::SerializeSigHash(other_move_auth) == ::SerializeSigHash(section));
    CProRegTx::PqSection other_key{section};
    other_key.keys[0].pubKey[0] ^= 1;
    BOOST_CHECK(::SerializeSigHash(other_key) != ::SerializeSigHash(section));

    section.keys.clear();
    section.moveAuth = MakeAuth(9);
    BOOST_CHECK(!section.IsNull());
}

BOOST_AUTO_TEST_CASE(masternode_state_is_stored_as_before_without_a_pq_record)
{
    for (const uint16_t version : {ProTxVersion::BasicBLS, ProTxVersion::ExtAddr}) {
        const CDeterministicMNState plain{MakeState(version)};
        DataStream plain_encoded{};
        plain_encoded << plain;
        BOOST_CHECK_EQUAL(StoredVersion(plain_encoded), plain.nVersion);

        CDeterministicMNState with_keys{plain};
        with_keys.pq.ownerKeyId = uint256::ONE;
        with_keys.pq.operatorKeyId = uint256::TWO;
        with_keys.pq.operatorKeyHeight = 123;
        with_keys.pq.classicalAuthHeight = 120;
        DataStream with_keys_encoded{};
        with_keys_encoded << with_keys;
        BOOST_CHECK_EQUAL(StoredVersion(with_keys_encoded), plain.nVersion | CDeterministicMNState::PQ_STATE_FLAG);
        BOOST_CHECK_EQUAL(with_keys_encoded.size(), plain_encoded.size() + 111);
        CDeterministicMNState decoded;
        with_keys_encoded >> decoded;
        BOOST_CHECK(with_keys_encoded.empty());
        BOOST_CHECK_EQUAL(decoded.nVersion, plain.nVersion);
        BOOST_CHECK(decoded.pq == with_keys.pq);
        BOOST_CHECK(RoundTrip(plain).pq.IsNull());

        // The flag without a record that says something
        DataStream flag_only{};
        flag_only << (plain.nVersion | CDeterministicMNState::PQ_STATE_FLAG);
        flag_only.write(MakeByteSpan(plain_encoded).subspan(4));
        flag_only << pqmn::CMnState{};
        BOOST_CHECK_THROW(flag_only >> decoded, std::ios_base::failure);
    }

    const auto decodes = [](const pqmn::CMnState& pq) {
        DataStream ds{};
        ds << pq;
        pqmn::CMnState out;
        try {
            ds >> out;
        } catch (const std::ios_base::failure&) {
            return false;
        }
        return out == pq;
    };
    pqmn::CMnState pq;
    pq.withdrawalScript = CScript() << OP_TRUE;
    BOOST_CHECK(!decodes(pq));
    pq.lockSetHeight = 100;
    BOOST_CHECK(decodes(pq));
    pq.withdrawalScript.clear();
    BOOST_CHECK(!decodes(pq));
    pq.lockSetHeight = -2;
    BOOST_CHECK(!decodes(pq));
    pq.lockSetHeight = -1;
    pq.bls24OperatorKey.assign(pqmn::BLS24_OPERATOR_KEY_SIZE, 0x44);
    BOOST_CHECK(decodes(pq));
    BOOST_CHECK_EQUAL(::GetSerializeSize(pq), 111U + 2 + pqmn::BLS24_OPERATOR_KEY_SIZE);
    pq.bls24OperatorKey.pop_back();
    BOOST_CHECK(!decodes(pq));
}

BOOST_AUTO_TEST_CASE(masternode_state_diff_and_json_carry_the_pq_record)
{
    const CDeterministicMNState before{MakeState()};
    CDeterministicMNState after{before};
    after.pq.votingKeyId = uint256::ONE;
    after.pq.withdrawalScript = CScript() << OP_HASH160 << std::vector<uint8_t>(20, 0x77) << OP_EQUAL;
    after.pq.lockSetHeight = 55;

    BOOST_CHECK_EQUAL(CDeterministicMNStateDiff(before, before).fields & CDeterministicMNStateDiff::Field_pq, 0U);
    const CDeterministicMNStateDiff diff{before, after};
    BOOST_CHECK_EQUAL(diff.fields, uint32_t{CDeterministicMNStateDiff::Field_pq});
    const CDeterministicMNStateDiff decoded{RoundTrip(diff)};
    BOOST_CHECK_EQUAL(decoded.fields, diff.fields);
    CDeterministicMNState applied{before};
    decoded.ApplyToState(applied);
    BOOST_CHECK(applied.pq == after.pq);

    // With the fields whose encoding depends on the version
    CDeterministicMNState raised{MakeState(ProTxVersion::ExtAddr)};
    raised.pq = after.pq;
    const CDeterministicMNStateDiff raising_diff{before, raised};
    BOOST_CHECK_EQUAL(raising_diff.fields,
                      uint32_t{CDeterministicMNStateDiff::Field_nVersion | CDeterministicMNStateDiff::Field_netInfo |
                               CDeterministicMNStateDiff::Field_pq});
    CDeterministicMNState raised_applied{before};
    RoundTrip(raising_diff).ApplyToState(raised_applied);
    BOOST_CHECK_EQUAL(raised_applied.nVersion, raised.nVersion);
    BOOST_CHECK(raised_applied.pq == after.pq);

    BOOST_CHECK(!before.ToJson(MnType::Regular).exists("pq"));
    const UniValue pq{after.ToJson(MnType::Regular)["pq"]};
    BOOST_CHECK_EQUAL(pq["votingKeyId"].get_str(), uint256::ONE.ToString());
    BOOST_CHECK(!pq.exists("ownerKeyId"));
    BOOST_CHECK(!pq.exists("operatorKeyId"));
    BOOST_CHECK_EQUAL(pq["classicalAuthHeight"].getInt<int>(), -1);
    BOOST_CHECK(pq["withdrawalAddressSet"].get_bool());
    BOOST_CHECK_EQUAL(pq["withdrawalScript"].get_str(), "a914" + std::string(40, '7') + "87");
    BOOST_CHECK(pq.exists("withdrawalAddress"));
    BOOST_CHECK_EQUAL(pq["withdrawalAddressSetHeight"].getInt<int>(), 55);
    BOOST_CHECK_EQUAL(diff.ToJson(MnType::Regular)["pq"].write(), pq.write());

    // A diff that takes the last of it away says so
    const CDeterministicMNStateDiff clearing_diff{after, before};
    BOOST_CHECK_EQUAL(clearing_diff.fields, uint32_t{CDeterministicMNStateDiff::Field_pq});
    BOOST_CHECK_EQUAL(clearing_diff.ToJson(MnType::Regular)["pq"].write(),
                      R"({"classicalAuthHeight":-1,"withdrawalAddressSet":false})");
    CDeterministicMNState cleared{after};
    clearing_diff.ApplyToState(cleared);
    BOOST_CHECK(cleared.pq.IsNull());
}

BOOST_AUTO_TEST_CASE(signed_messages_have_the_specified_values)
{
    const auto bytes_from = [](uint8_t first) {
        std::vector<uint8_t> bytes(32);
        std::iota(bytes.begin(), bytes.end(), first);
        return uint256{bytes};
    };
    const uint256 chain_id{bytes_from(0x80)};
    const uint256 anchor{bytes_from(0x40)};

    // SHA256d(purpose || chain id || role || body), computed independently of this code
    BOOST_CHECK_EQUAL(pqmn::PopMessage(chain_id, pqmn::Role::OPERATOR, pqmn::Anchor::PROTX, anchor, bytes_from(0xc0)).ToString(),
                      "599144bd4532eea08afca5be445ac873a3032f5407919e7aa24aafbd1eecc99b");
    BOOST_CHECK_EQUAL(
        pqmn::ProTxMessage(chain_id, pqmn::Role::OWNER, TRANSACTION_PROVIDER_UPDATE_PQ, anchor, bytes_from(0x20)).ToString(),
        "1a0f5ff1e66520b0423dbdb83e507cb7552472ff6691566eb340fdbd8fc67348");
    BOOST_CHECK_EQUAL(pqmn::RegistrationAnchor(uint160{std::vector<uint8_t>(20, 0x11)}, std::vector<uint8_t>(48, 0x22),
                                               uint160{std::vector<uint8_t>(20, 0x33)})
                          .ToString(),
                      "6ac29f4dcd66afe26e93831eb4ebf3d3503226f9a6aad800bdce43b0d67c5c47");
    // The specification's vector for a proof of possession (a role 4 key, anchor type 1)
    BOOST_CHECK_EQUAL(pqmn::PopMessage(chain_id, static_cast<pqmn::Role>(4), pqmn::Anchor::PROTX, anchor,
                                       uint256S("b4d9c8022feaf848fde45b153f3a6cc71248ea557a129c9c63d8394bd9749090"))
                          .ToString(),
                      "c6b510f2e6d24e9cfb2703446203697db1fb857455398d2d83e25bc8f4d2e1c0");

    const Consensus::Params& main_params{Params().GetConsensus()};
    BOOST_CHECK(pqmn::ChainId(main_params) == main_params.hashGenesisBlock);
    Consensus::Params devnet_params{main_params};
    devnet_params.hashDevnetGenesisBlock = uint256::ONE;
    BOOST_CHECK(pqmn::ChainId(devnet_params) == uint256::ONE);
}

BOOST_AUTO_TEST_CASE(proof_of_possession_and_authorisation_verify_only_for_what_was_signed)
{
    const std::vector<uint8_t> seed(mldsa65::SEED_SIZE, 0x42);
    const uint256 chain_id{uint256::ONE};
    const uint256 anchor{uint256::TWO};

    BOOST_CHECK(!pqmn::CSecretKey::FromSeed(pqmn::Role::OWNER, Span{seed}.first(31)));
    BOOST_CHECK(!pqmn::CSecretKey::FromSeed(static_cast<pqmn::Role>(5), seed));
    const auto owner{pqmn::CSecretKey::FromSeed(pqmn::Role::OWNER, seed)};
    const auto oper{pqmn::CSecretKey::FromSeed(pqmn::Role::OPERATOR, seed)};
    BOOST_REQUIRE(owner && oper);
    BOOST_CHECK(owner->GetKeyId() == pqmn::KeyId(pqmn::ALGORITHM_ID_ML_DSA_65, owner->PubKey()));
    // A key identifier names no role
    BOOST_CHECK(owner->GetKeyId() == oper->GetKeyId());

    const auto entry{owner->MakeEntry(chain_id, pqmn::Anchor::PROTX, anchor)};
    BOOST_REQUIRE(entry);
    BOOST_CHECK(entry->IsWellFormed());
    BOOST_CHECK(entry->GetRole() == pqmn::Role::OWNER);
    BOOST_CHECK(entry->GetKeyId() == owner->GetKeyId());
    BOOST_CHECK(pqmn::VerifyPop(*entry, chain_id, pqmn::Anchor::PROTX, anchor));
    BOOST_CHECK(!pqmn::VerifyPop(*entry, uint256::TWO, pqmn::Anchor::PROTX, anchor));
    BOOST_CHECK(!pqmn::VerifyPop(*entry, chain_id, pqmn::Anchor::REGISTRATION, anchor));
    BOOST_CHECK(!pqmn::VerifyPop(*entry, chain_id, pqmn::Anchor::PROTX, uint256::ONE));
    // The role is signed twice over: in the message and in the context of the signature
    auto as_operator{*entry};
    as_operator.role = static_cast<uint8_t>(pqmn::Role::OPERATOR);
    BOOST_CHECK(!pqmn::VerifyPop(as_operator, chain_id, pqmn::Anchor::PROTX, anchor));
    auto other_key{*entry};
    other_key.pubKey = oper->MakeEntry(chain_id, pqmn::Anchor::PROTX, anchor)->pubKey;
    other_key.pubKey[0] ^= 1;
    BOOST_CHECK(!pqmn::VerifyPop(other_key, chain_id, pqmn::Anchor::PROTX, anchor));
    auto malformed{*entry};
    malformed.pop.pop_back();
    BOOST_CHECK(!pqmn::VerifyPop(malformed, chain_id, pqmn::Anchor::PROTX, anchor));

    const uint256 message{
        pqmn::ProTxMessage(chain_id, pqmn::Role::OWNER, TRANSACTION_PROVIDER_UPDATE_PQ, anchor, uint256::ONE)};
    const auto auth{owner->MakeAuth(message)};
    BOOST_REQUIRE(auth);
    BOOST_CHECK(pqmn::VerifyAuth(*auth, pqmn::Role::OWNER, owner->GetKeyId(), message));
    BOOST_CHECK(!pqmn::VerifyAuth(*auth, pqmn::Role::OWNER, owner->GetKeyId(), uint256::ONE));
    BOOST_CHECK(!pqmn::VerifyAuth(*auth, pqmn::Role::OPERATOR, owner->GetKeyId(), message));
    BOOST_CHECK(!pqmn::VerifyAuth(*auth, pqmn::Role::OWNER, uint256::ONE, message));
    BOOST_CHECK(!pqmn::VerifyAuth(*auth, pqmn::Role::OWNER, uint256{}, message));
    BOOST_CHECK(!pqmn::VerifyAuth(pqmn::CAuth{}, pqmn::Role::OWNER, owner->GetKeyId(), message));
    BOOST_CHECK(!pqmn::Verify(static_cast<pqmn::Role>(4), auth->pubKey, message, auth->sig));
}

BOOST_FIXTURE_TEST_CASE(withdrawal_consent_has_the_specified_text_and_one_encoding, RegTestingSetup)
{
    const CTxDestination withdrawal{DecodeDestination("yhozmHU7FQB5jjRzpHw2erMSpDUmQgQNo6")};
    const CTxDestination collateral{DecodeDestination("yXQsTFfMUkAa7j9TeKQXn8woS8umNDzGPn")};
    BOOST_REQUIRE(IsValidDestination(withdrawal) && std::holds_alternative<PKHash>(collateral));
    // The masternode and the transaction of its collateral as RPCs print them
    const std::string text{WithdrawalConsentMessage(
        ChainType::REGTEST, uint256S("0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20"),
        COutPoint{Txid::FromUint256(uint256S("2122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f40")), 1},
        GetScriptForDestination(withdrawal))};
    BOOST_CHECK_EQUAL(text, "yhozmHU7FQB5jjRzpHw2erMSpDUmQgQNo6 is the withdrawal address of Dash masternode "
                            "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20 (collateral "
                            "2122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f40:1, chain regtest)");
    // Mainnet has its own address prefixes, the test chains share testnet's; each chain names itself
    const uint160 hash{ParseHex("ebc0ee0b2ab9e8277a600c251475e22a3241a1c1")};
    using Row = std::tuple<ChainType, CTxDestination, std::string, std::string>;
    for (const auto& [chain, dest, address, name] : std::initializer_list<Row>{
             {ChainType::MAIN, PKHash{hash}, "XxBPkLPforX1PzWTFScdcpw6XvzPtpLdUC", "main"},
             {ChainType::MAIN, ScriptHash{hash}, "7ouCfpWPD2iSKz9FnGdWXJbtmfXoH45nw8", "main"},
             {ChainType::TESTNET, ScriptHash{hash}, "91v1d9QFLa74nHZWrXdTygRFfBJdNKu2y2", "test"},
             {ChainType::DEVNET, PKHash{hash}, "yhozmHU7FQB5jjRzpHw2erMSpDUmQgQNo6", "devnet"},
         }) {
        BOOST_CHECK_EQUAL(WithdrawalConsentMessage(chain, uint256::ONE, COutPoint{Txid::FromUint256(uint256::TWO), 0},
                                                   GetScriptForDestination(dest)),
                          strprintf("%s is the withdrawal address of Dash masternode %s (collateral %s:0, chain %s)",
                                    address, uint256::ONE.ToString(), uint256::TWO.ToString(), name));
    }

    const std::vector<uint8_t> sig{
        ParseHex("209e0e5ecf9f3d0c950ff0ca382e0dafac2c46fa2d950b4da615436671e9762faa260208b0b093c1d40916a416bd36a126"
                 "a4ef0e31532a304acc6ba63467d50529")};
    CKey key;
    const std::vector<uint8_t> secret(32, 1);
    key.Set(secret.begin(), secret.end(), /*fCompressedIn=*/true);
    std::vector<uint8_t> signed_here;
    BOOST_REQUIRE(CMessageSigner::SignMessage(text, signed_here, key));
    BOOST_CHECK_EQUAL(HexStr(signed_here), HexStr(sig));
    const CKeyID collateral_key{ToKeyID(std::get<PKHash>(collateral))};
    std::string error;
    BOOST_CHECK(pqmn::IsCanonicalConsentSignature(sig));
    BOOST_CHECK(CMessageSigner::VerifyMessage(collateral_key, sig, text, error));

    // The same signature with S in the upper half recovers the same key and is not the valid encoding
    const arith_uint256 order{UintToArith256(uint256S("fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141"))};
    uint256 s;
    std::reverse_copy(sig.end() - 32, sig.end(), s.begin());
    const uint256 high_s{ArithToUint256(order - UintToArith256(s))};
    std::vector<uint8_t> other{sig};
    std::reverse_copy(high_s.begin(), high_s.end(), other.end() - 32);
    other[0] = 27 + ((other[0] - 27) ^ 1);
    BOOST_CHECK(CMessageSigner::VerifyMessage(collateral_key, other, text, error));
    BOOST_CHECK(!pqmn::IsCanonicalConsentSignature(other));
    BOOST_CHECK(pqmn::CanonicalizeConsentSignature(other));
    BOOST_CHECK(other == sig);

    std::vector<uint8_t> wrong_header{sig};
    wrong_header[0] = 35;
    BOOST_CHECK(!pqmn::IsCanonicalConsentSignature(wrong_header));
    BOOST_CHECK(!pqmn::IsCanonicalConsentSignature(Span{sig}.first(64)));
    std::vector<uint8_t> shorter{sig.begin(), sig.end() - 1};
    BOOST_CHECK(!pqmn::CanonicalizeConsentSignature(shorter));
}

template <typename Payload>
CTransactionRef MakeProviderTx(const Payload& payload)
{
    CMutableTransaction tx;
    tx.nVersion = 3;
    tx.nType = Payload::SPECIALTX_TYPE;
    SetTxPayload(tx, payload);
    return MakeTransactionRef(tx);
}

pqmn::CKeyEntry MakeEntryOfRole(uint8_t role)
{
    pqmn::CKeyEntry entry{MakeRole4Entry()};
    entry.role = role;
    return entry;
}

BOOST_AUTO_TEST_CASE(key_checks_cost_a_block_by_role_from_the_payload_alone)
{
    constexpr int64_t ML_DSA{pqmn::KEY_CHECK_COST_ML_DSA_65};
    constexpr int64_t ROLE_4{pqmn::KEY_CHECK_COST_BLS24_POP};
    BOOST_CHECK_EQUAL(ML_DSA, 1'941);
    BOOST_CHECK_EQUAL(ROLE_4, 206'551);
    BOOST_CHECK_EQUAL(pqmn::MAX_BLOCK_KEY_CHECK_COST, 20'655'100);

    for (const auto& [role, cost] : std::vector<std::pair<uint8_t, int64_t>>{
             {1, ML_DSA}, {2, ML_DSA}, {3, ML_DSA}, {4, ROLE_4}, {0, ROLE_4}, {5, ROLE_4}, {255, ROLE_4}}) {
        BOOST_CHECK_EQUAL(pqmn::KeyEntryCheckCost(role), cost);
    }

    pqmn::CAuth sig_only;
    sig_only.sig.assign(1, 0);
    pqmn::CAuth short_key;
    short_key.pubKey.assign(7, 0);
    short_key.sig.assign(7, 0);
    for (const auto& [auth, cost] : std::vector<std::pair<pqmn::CAuth, int64_t>>{
             {pqmn::CAuth{}, 0}, {MakeAuth(1), ML_DSA}, {sig_only, ML_DSA}, {short_key, ML_DSA}}) {
        BOOST_CHECK_EQUAL(pqmn::AuthCheckCost(auth), cost);
    }

    CProUpPqTx update{MakeLargestProUpPqTx()};
    BOOST_CHECK_EQUAL(PqKeyCheckCost(*MakeProviderTx(update)), 4 * ML_DSA + ROLE_4);
    update.keys = {MakeEntryOfRole(9), MakeEntryOfRole(4), MakeEntryOfRole(4)};
    update.pqAuth = {};
    BOOST_CHECK_EQUAL(PqKeyCheckCost(*MakeProviderTx(update)), 3 * ROLE_4);

    CProRegTx registration;
    registration.nVersion = ProTxVersion::BasicBLS;
    registration.netInfo = NetInfoInterface::MakeNetInfo(registration.nVersion);
    BOOST_CHECK_EQUAL(PqKeyCheckCost(*MakeProviderTx(registration)), 0);
    registration.pqKeys = {MakeEntry(pqmn::Role::OWNER, 1), MakeEntryOfRole(4)};
    registration.pqMoveAuth = MakeAuth(2);
    BOOST_CHECK_EQUAL(PqKeyCheckCost(*MakeProviderTx(registration)), 2 * ML_DSA + ROLE_4);

    CProUpServTx service;
    service.nVersion = ProTxVersion::BasicBLS;
    service.netInfo = NetInfoInterface::MakeNetInfo(service.nVersion);
    BOOST_CHECK_EQUAL(PqKeyCheckCost(*MakeProviderTx(service)), 0);
    service.pqAuth = MakeAuth(3);
    BOOST_CHECK_EQUAL(PqKeyCheckCost(*MakeProviderTx(service)), ML_DSA);

    CProUpRegTx registrar;
    registrar.nVersion = ProTxVersion::BasicBLS;
    registrar.pqAuth = MakeAuth(4);
    BOOST_CHECK_EQUAL(PqKeyCheckCost(*MakeProviderTx(registrar)), ML_DSA);

    CProUpRevTx revocation;
    revocation.nVersion = ProTxVersion::BasicBLS;
    revocation.pqAuth = MakeAuth(5);
    BOOST_CHECK_EQUAL(PqKeyCheckCost(*MakeProviderTx(revocation)), ML_DSA);

    // A payload that does not parse asks for no check: its transaction is invalid for that
    CMutableTransaction unparsable{*MakeProviderTx(MakeLargestProUpPqTx())};
    unparsable.vExtraPayload.pop_back();
    BOOST_CHECK_EQUAL(PqKeyCheckCost(CTransaction{unparsable}), 0);
    BOOST_CHECK_EQUAL(PqKeyCheckCost(CTransaction{CMutableTransaction{}}), 0);
}

BOOST_AUTO_TEST_CASE(bls24_operator_key_has_the_specified_vectors)
{
    // The library's frozen set (src/bls24/vectors/signatures.json): prove_possession/00 and /01, the secret 2
    SecureVector two(bls24::SCALAR_SIZE, 0);
    two.back() = 2;
    pqmn::CKeyEntry entry;
    entry.role = static_cast<uint8_t>(pqmn::Role::BLS24_OPERATOR);
    entry.pubKey.resize(pqmn::BLS24_OPERATOR_KEY_SIZE);
    bls24::PublicKeyOf(two.data()).Encode(entry.pubKey.data());
    const uint256 chain_id{ParseHex("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f")};
    const uint256 anchor{ParseHex("404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f")};
    const uint256 key_id{entry.GetKeyId()};
    BOOST_CHECK_EQUAL(HexStr(key_id), "19678b8ffd79d699da2cdbd3897033dc1fbd926ee49f906218c066600723202e");
    const uint256 m_pop{pqmn::PopMessage(chain_id, pqmn::Role::BLS24_OPERATOR, pqmn::Anchor::PROTX, anchor, key_id)};
    BOOST_CHECK_EQUAL(HexStr(m_pop), "73b3ca16f1732e133cdbddb5519d047b3812cc8d09b55203dedc047bbf38ec33");
    entry.pop = pqmn::Bls24ProvePossession(two, m_pop);
    BOOST_CHECK_EQUAL(HexStr(entry.pop), "84895a09bc659d1d6f014c6f0b084566d079de93c0ec6498f844b6e55ff2e4d05a7df6f3d22cc5c9"
                                         "bb22b644c33b59b4cea57fc09d81230761c5de7acc332cfe");
    BOOST_CHECK_EQUAL(::GetSerializeSize(entry), 325U);
    DataStream serialized{};
    serialized << entry;
    BOOST_CHECK_EQUAL(HexStr(MakeUCharSpan(serialized).first(4)), "04fd0001");
    BOOST_CHECK_EQUAL(HexStr(MakeUCharSpan(serialized).subspan(260, 2)), "40" + HexStr(Span{entry.pop}.first(1)));
    BOOST_CHECK(entry.IsWellFormed());
    BOOST_CHECK(pqmn::VerifyPop(entry, chain_id, pqmn::Anchor::PROTX, anchor));

    const uint256 registration{pqmn::RegistrationAnchor(
        uint160{ParseHex("101112131415161718191a1b1c1d1e1f20212223")},
        ParseHex("a0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebfc0c1c2c3c4c5c6c7c8c9cacbcccdcecf"),
        uint160{ParseHex("303132333435363738393a3b3c3d3e3f40414243")})};
    BOOST_CHECK_EQUAL(HexStr(registration), "7f99a7bda671d6622c26689b7676cbfa1318426574f7b2191135d9f753a05d23");
    const uint256 m_pop_registration{
        pqmn::PopMessage(chain_id, pqmn::Role::BLS24_OPERATOR, pqmn::Anchor::REGISTRATION, registration, key_id)};
    BOOST_CHECK_EQUAL(HexStr(m_pop_registration), "448b44b0156439c235c0265c95e6799d2922472b1927a264621f22dec318219f");
    auto for_registration{entry};
    for_registration.pop = pqmn::Bls24ProvePossession(two, m_pop_registration);
    BOOST_CHECK_EQUAL(HexStr(for_registration.pop), "949b1e860d0689e8e7e8326b516f879f5f1774f5e5deaf5f6c586ede94000f3d5d"
                                                    "90f1dbedcc3e5b25aa0448081bc4536e2cc81cbe3d453ec94dd945609472e7");
    BOOST_CHECK(pqmn::VerifyPop(for_registration, chain_id, pqmn::Anchor::REGISTRATION, registration));

    // Refused: another chain, another anchor or anchor type, another key, the signature tag, the other ordinate,
    // the point at infinity as the key or the proof
    BOOST_CHECK(!pqmn::VerifyPop(entry, uint256::ONE, pqmn::Anchor::PROTX, anchor));
    BOOST_CHECK(!pqmn::VerifyPop(entry, chain_id, pqmn::Anchor::PROTX, uint256::ONE));
    BOOST_CHECK(!pqmn::VerifyPop(entry, chain_id, pqmn::Anchor::REGISTRATION, anchor));
    SecureVector three(bls24::SCALAR_SIZE, 0);
    three.back() = 3;
    auto other_key{entry};
    bls24::PublicKeyOf(three.data()).Encode(other_key.pubKey.data());
    BOOST_CHECK(!pqmn::VerifyPop(other_key, chain_id, pqmn::Anchor::PROTX, anchor));
    auto signature{entry};
    bls24::Sign(two.data(), m_pop).Encode(signature.pop.data());
    BOOST_CHECK(!pqmn::VerifyPop(signature, chain_id, pqmn::Anchor::PROTX, anchor));
    auto other_ordinate{entry};
    other_ordinate.pop[0] ^= 0x20;
    BOOST_CHECK(!pqmn::VerifyPop(other_ordinate, chain_id, pqmn::Anchor::PROTX, anchor));
    auto infinite_key{entry};
    std::ranges::fill(infinite_key.pubKey, 0);
    infinite_key.pubKey[0] = 0xc0;
    BOOST_CHECK(!pqmn::VerifyPop(infinite_key, chain_id, pqmn::Anchor::PROTX, anchor));
    auto infinite_proof{entry};
    std::ranges::fill(infinite_proof.pop, 0);
    infinite_proof.pop[0] = 0xc0;
    BOOST_CHECK(!pqmn::VerifyPop(infinite_proof, chain_id, pqmn::Anchor::PROTX, anchor));

    // verify_possession/00 and /07: a key's proof, and a proof of the form before the freeze over the same m_pop
    std::vector<uint8_t> key3(pqmn::BLS24_OPERATOR_KEY_SIZE);
    const auto secret3{ParseHex("00d4ddd14bee191aecceab6ad208a8fcb31bea4b0b71925a15c7de5d448fc9d22f35c51843171825ca4fa88b88"
                                "f04328f7a9e613")};
    bls24::PublicKeyOf(secret3.data()).Encode(key3.data());
    const uint256 m_pop3{ParseHex("da0efa1822df54422ecf5ae29a1c78a7e7416f7d1882d0416c4f39d824b4740d")};
    BOOST_CHECK(pqmn::Bls24VerifyPossession(key3, ParseHex("82800cb1150fbf0cf2721485c27c44c3d765ea1dd78276d064b52a4c017d3653"
                                                           "957eeb82ee424324b65f4dda13390ed68c0daab7158b31859d7751244c8506dd"),
                                            m_pop3));
    BOOST_CHECK(!pqmn::Bls24VerifyPossession(key3, ParseHex("850339f5c27e75a59d22c5bdfccd2cab3055fcdc00e1905f265987a58b03e842"
                                                            "ec5da1cfa8d4654364e0fb43c5f2915efb82ccf7eed1d036d726859cc54ee92d"),
                                             m_pop3));
}

BOOST_AUTO_TEST_CASE(bls24_operator_secret_key_proves_possession_and_signs_nothing_else)
{
    std::array<uint8_t, 32> seed;
    std::iota(seed.begin(), seed.end(), 0);
    const auto key{pqmn::CSecretKey::FromSeed(pqmn::Role::BLS24_OPERATOR, seed)};
    BOOST_REQUIRE(key.has_value());
    // The library's KeyGen of this seed (src/bls24/vectors/keys.json)
    const auto secret{ParseHex("00a5cf807bde80bb1cb9be7477e9693f9a9a729d541451f72abf15e18efc251cacb317b7e417ce4a4c098029374"
                               "9e2f70252fff3")};
    std::vector<uint8_t> pubkey(pqmn::BLS24_OPERATOR_KEY_SIZE);
    bls24::PublicKeyOf(secret.data()).Encode(pubkey.data());
    BOOST_CHECK(key->PubKey() == pubkey);
    BOOST_CHECK(key->GetKeyId() == pqmn::KeyId(pqmn::ALGORITHM_ID_BLS24_509, pubkey));
    BOOST_CHECK(std::ranges::equal(key->Seed(), seed));

    const uint256 chain_id{uint256::ONE};
    const auto entry{key->MakeEntry(chain_id, pqmn::Anchor::PROTX, uint256::TWO)};
    BOOST_REQUIRE(entry.has_value());
    BOOST_CHECK(entry->IsWellFormed());
    BOOST_CHECK(entry->GetRole() == pqmn::Role::BLS24_OPERATOR);
    BOOST_CHECK(pqmn::VerifyPop(*entry, chain_id, pqmn::Anchor::PROTX, uint256::TWO));
    BOOST_CHECK(!pqmn::VerifyPop(*entry, chain_id, pqmn::Anchor::PROTX, uint256::ONE));

    const uint256 message{pqmn::ProTxMessage(chain_id, pqmn::Role::BLS24_OPERATOR, 19, uint256::ONE, uint256::TWO)};
    BOOST_CHECK(!key->Sign(message).has_value());
    BOOST_CHECK(!key->MakeAuth(message).has_value());
    BOOST_CHECK(!pqmn::Verify(pqmn::Role::BLS24_OPERATOR, key->PubKey(), message, entry->pop));

    BOOST_CHECK(!pqmn::CSecretKey::FromSeed(pqmn::Role::BLS24_OPERATOR, Span{seed}.first(31)).has_value());
    BOOST_CHECK(pqmn::RoleFromName("operatorBls24") == pqmn::Role::BLS24_OPERATOR);
    BOOST_CHECK_EQUAL(pqmn::RoleName(pqmn::Role::BLS24_OPERATOR), "operatorBls24");
    BOOST_CHECK(pqmn::CSecretKey::Generate(pqmn::Role::BLS24_OPERATOR).GetKeyId() != key->GetKeyId());
}

BOOST_AUTO_TEST_CASE(masternode_state_holds_the_bls24_operator_key_itself)
{
    pqmn::CMnState pq;
    const auto oper{MakeEntry(pqmn::Role::OPERATOR, 3)};
    const auto bls24{MakeRole4Entry()};
    BOOST_CHECK(pq.SetKey(oper, 7));
    BOOST_CHECK(pq.SetKey(bls24, 8));
    BOOST_CHECK(pq.operatorKeyId == oper.GetKeyId());
    BOOST_CHECK_EQUAL(pq.operatorKeyHeight, 7);
    BOOST_CHECK(pq.bls24OperatorKey == bls24.pubKey);
    BOOST_CHECK(pq.Bls24OperatorKeyId() == bls24.GetKeyId());
    BOOST_CHECK(pq.HasPqOperatorKey());
    // a key id is no key of role 4: the state holds that key itself, and no rule names it by its id
    BOOST_CHECK(!pq.SetKeyId(pqmn::Role::BLS24_OPERATOR, uint256::ONE, 9));
    BOOST_CHECK(pq.KeyIdOf(pqmn::Role::BLS24_OPERATOR).IsNull());
    // it is not part of the full set
    BOOST_CHECK(pq.HasFullSet(/*shared=*/true));
    pq.ClearOperatorKey();
    BOOST_CHECK(pq.bls24OperatorKey.empty());
    BOOST_CHECK(pq.Bls24OperatorKeyId().IsNull());
    BOOST_CHECK(!pq.HasPqOperatorKey());
    BOOST_CHECK(pq.SetKey(bls24, 10));
    BOOST_CHECK(!pq.HasFullSet(/*shared=*/true));
    BOOST_CHECK(RoundTrip(pq) == pq);
    BOOST_CHECK_EQUAL(pq.ToJson()["pubKeyOperatorBls24"].get_str(), HexStr(bls24.pubKey));
}

struct PqaiFromGenesisSetup : public RegTestingSetup {
    PqaiFromGenesisSetup() :
        RegTestingSetup{{"-vbparams=pqai:-1:999999999999", "-dip3params=1:1", "-testactivationheight=v20@1",
                         "-testactivationheight=v24@1"}}
    {
    }
};

BOOST_FIXTURE_TEST_CASE(block_over_the_key_check_budget_is_refused_whether_or_not_keys_are_checked, PqaiFromGenesisSetup)
{
    Chainstate& chainstate{Assert(m_node.chainman)->ActiveChainstate()};
    LOCK(::cs_main);
    CBlockIndex* const tip{chainstate.m_chain.Tip()};
    CBlockIndex next;
    next.pprev = tip;
    next.nHeight = tip->nHeight + 1;

    // 25 transactions with four entries that each cost a proof of role 4, and one entry more
    CProUpPqTx update;
    update.proTxHash = uint256::ONE;
    update.nAuth = CProUpPqTx::AUTH_PQ_OWNER;
    update.keys.assign(4, MakeEntryOfRole(4));
    CBlock at_budget;
    at_budget.vtx.push_back(MakeTransactionRef(CMutableTransaction{}));
    for (int i{0}; i < 25; ++i) {
        update.inputsHash = ArithToUint256(arith_uint256(i));
        at_budget.vtx.push_back(MakeProviderTx(update));
    }
    CBlock over_budget{at_budget};
    update.keys.assign(1, MakeEntryOfRole(9));
    over_budget.vtx.push_back(MakeProviderTx(update));
    CBlock one_of_them;
    one_of_them.vtx = {at_budget.vtx[0], at_budget.vtx[1]};

    const auto reason = [&](const CBlock& block, SpecialTxRules rules, bool check_sigs) EXCLUSIVE_LOCKS_REQUIRED(::cs_main) {
        BlockValidationState state;
        MNListUpdates updates;
        BOOST_CHECK(!chainstate.m_special_tx.ProcessSpecialTxsInBlock(chainstate, chainstate.m_chain, block, &next, rules,
                                                                      chainstate.CoinsTip(), /*blockSubsidy=*/0,
                                                                      /*fJustCheck=*/true, check_sigs, state, updates));
        return state.GetRejectReason();
    };
    const SpecialTxRules rules{GetSpecialTxRules(tip, *m_node.chainman)};
    BOOST_REQUIRE(rules.pqmn);
    SpecialTxRules replayed{rules};
    replayed.coins_replayed = true;
    for (const auto& [block_rules, check_sigs] : std::vector<std::pair<SpecialTxRules, bool>>{
             {rules, true}, {rules, false}, {replayed, false}}) {
        BOOST_CHECK_EQUAL(reason(over_budget, block_rules, check_sigs), "bad-blk-pq-key-checks");
        // At the budget the block is judged by its transactions
        const std::string alone{reason(one_of_them, block_rules, check_sigs)};
        BOOST_CHECK_NE(alone, "bad-blk-pq-key-checks");
        BOOST_CHECK_EQUAL(reason(at_budget, block_rules, check_sigs), alone);
    }

    SpecialTxRules dormant{rules};
    dormant.pqmn = false;
    BOOST_CHECK_NE(reason(over_budget, dormant, /*check_sigs=*/true), "bad-blk-pq-key-checks");
}

BOOST_FIXTURE_TEST_CASE(deployment_active_from_the_genesis_block_has_its_heights_from_zero, PqaiFromGenesisSetup)
{
    const ChainstateManager& chainman{*Assert(m_node.chainman)};
    const CBlockIndex* genesis{WITH_LOCK(::cs_main, return chainman.ActiveChain().Tip())};
    BOOST_REQUIRE(genesis != nullptr && genesis->nHeight == 0);
    // The block after none is the genesis block itself
    for (const CBlockIndex* pindex_prev : {static_cast<const CBlockIndex*>(nullptr), genesis}) {
        BOOST_CHECK(IsPqmnActiveAfter(pindex_prev, chainman));
        BOOST_CHECK_EQUAL(chainman.PqmnActivationHeight(pindex_prev), 0);
        const auto schedule{PqmnScheduleAfter(pindex_prev, chainman)};
        BOOST_REQUIRE(schedule.has_value());
        BOOST_CHECK_EQUAL(schedule->activation, 0);
        BOOST_CHECK(GetSpecialTxRules(pindex_prev, chainman).pqmn);
    }
}

BOOST_AUTO_TEST_SUITE_END()
