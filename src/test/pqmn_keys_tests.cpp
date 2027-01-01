// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <evo/dmn_types.h>
#include <evo/dmnstate.h>
#include <evo/netinfo.h>
#include <evo/providertx.h>
#include <evo/specialtx.h>
#include <evo/types.h>
#include <hash.h>
#include <mldsa/mldsa65.h>
#include <pqmn/keys.h>
#include <primitives/transaction.h>
#include <script/script.h>
#include <serialize.h>
#include <span.h>
#include <streams.h>
#include <test/util/setup_common.h>
#include <uint256.h>
#include <util/strencodings.h>

#include <univalue.h>

#include <boost/test/unit_test.hpp>

#include <cstdint>
#include <initializer_list>
#include <ios>
#include <memory>
#include <optional>
#include <string>
#include <vector>

namespace {
pqmn::MnKeyEntry MakeEntry(pqmn::MnKeyRole role, uint8_t fill)
{
    pqmn::MnKeyEntry entry;
    entry.role = static_cast<uint8_t>(role);
    entry.pubKey.assign(mldsa65::PUBLIC_KEY_SIZE, fill);
    entry.pop.assign(mldsa65::SIGNATURE_SIZE, fill);
    return entry;
}

//! An entry of the size of a role 4 (BLS24-509 operator key) entry, which this code reads and writes without knowing the role
pqmn::MnKeyEntry MakeRole4Entry()
{
    pqmn::MnKeyEntry entry;
    entry.role = 4;
    entry.pubKey.assign(pqmn::BLS24_OPERATOR_KEY_SIZE, 0x44);
    entry.pop.assign(64, 0x44);
    return entry;
}

pqmn::MnKeySignature MakeSignature(uint8_t fill)
{
    pqmn::MnKeySignature signature;
    signature.pubKey.assign(mldsa65::PUBLIC_KEY_SIZE, fill);
    signature.sig.assign(mldsa65::SIGNATURE_SIZE, fill);
    return signature;
}

std::vector<pqmn::MnKeyEntry> AllEntries()
{
    return {MakeEntry(pqmn::MnKeyRole::OWNER, 1), MakeEntry(pqmn::MnKeyRole::VOTING, 2), MakeEntry(pqmn::MnKeyRole::OPERATOR, 3),
            MakeRole4Entry()};
}

//! A payload of version `version` with every field of version 4 set, and the largest there is of each
template <typename ProTx>
ProTx MakePayload(uint16_t version)
{
    ProTx ptx;
    ptx.nVersion = version;
    ptx.inputsHash = uint256::TWO;
    if constexpr (requires { ptx.netInfo; }) ptx.netInfo = NetInfoInterface::MakeNetInfo(version);
    if constexpr (requires { ptx.proTxHash; }) ptx.proTxHash = uint256::ONE;
    if constexpr (requires { ptx.pqKeys; }) ptx.pqKeys = AllEntries();
    if constexpr (requires { ptx.withdrawalScript; }) {
        ptx.withdrawalScript = CScript() << OP_2 << std::vector<uint8_t>(32, 0x55);
        ptx.vchCollateralSig.assign(65, 0x66);
    }
    if constexpr (requires { ptx.pqSig; }) ptx.pqSig = MakeSignature(7);
    if constexpr (requires { ptx.pqMoveSig; }) ptx.pqMoveSig = MakeSignature(7);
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
    // SHA256d(01 || fda007 || 1,952 bytes of 0x11), and of an algorithm and size this code has no role for
    BOOST_CHECK_EQUAL(pqmn::ComputeMnKeyId(pqmn::MN_KEY_ALGORITHM_ML_DSA_65, std::vector<uint8_t>(1952, 0x11)).ToString(),
                      "b0f904e681668f25661998724c280bffc8ea04a4600f05f9cd20d48312ba7350");
    BOOST_CHECK_EQUAL(pqmn::ComputeMnKeyId(5, std::vector<uint8_t>(256, 0x22)).ToString(),
                      "e9c15700b5c176d77a4321c8c19e95fc6c9a8afc95c15599d3b80a49fa0e31ba");
    BOOST_CHECK(MakeEntry(pqmn::MnKeyRole::OWNER, 0x11).GetKeyId() ==
                pqmn::ComputeMnKeyId(pqmn::MN_KEY_ALGORITHM_ML_DSA_65, std::vector<uint8_t>(1952, 0x11)));

    // The sizes the specification gives
    BOOST_CHECK_EQUAL(::GetSerializeSize(MakeEntry(pqmn::MnKeyRole::OWNER, 1)), 5268U);
    BOOST_CHECK_EQUAL(::GetSerializeSize(MakeRole4Entry()), 325U);
    BOOST_CHECK_EQUAL(::GetSerializeSize(pqmn::MnPqState{}), 107U);
    BOOST_CHECK_EQUAL(::GetSerializeSize(pqmn::MnKeySignature{}), 2U);
}

BOOST_AUTO_TEST_CASE(entry_list_is_well_formed_only_with_known_roles_in_ascending_order)
{
    const auto owner{MakeEntry(pqmn::MnKeyRole::OWNER, 1)};
    const auto voting{MakeEntry(pqmn::MnKeyRole::VOTING, 2)};
    const auto oper{MakeEntry(pqmn::MnKeyRole::OPERATOR, 3)};

    BOOST_CHECK(pqmn::AreMnKeyEntriesWellFormed({}));
    BOOST_CHECK(pqmn::AreMnKeyEntriesWellFormed({owner, voting, oper}));
    BOOST_CHECK(pqmn::AreMnKeyEntriesWellFormed({voting}));
    BOOST_CHECK(pqmn::AreMnKeyEntriesWellFormed({owner, oper}));
    BOOST_CHECK(!pqmn::AreMnKeyEntriesWellFormed({voting, owner}));
    BOOST_CHECK(!pqmn::AreMnKeyEntriesWellFormed({owner, owner}));

    for (const uint8_t role : {0, 4, 5, 255}) {
        auto entry{owner};
        entry.role = role;
        BOOST_CHECK(!entry.IsWellFormed());
        BOOST_CHECK(!pqmn::IsValidMnKeyRole(role));
    }
    BOOST_CHECK(!MakeRole4Entry().IsWellFormed());
    BOOST_CHECK(!pqmn::AreMnKeyEntriesWellFormed({owner, voting, oper, MakeRole4Entry()}));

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

//! `size`: the bytes that the fields of version 4 take when all of them are set, `null_size`: when none is
template <typename ProTx>
static void CheckVersion4Fields(size_t size, size_t null_size)
{
    const ProTx extended{MakePayload<ProTx>(ProTxVersion::ExtAddr)};
    const ProTx post_quantum{MakePayload<ProTx>(ProTxVersion::PostQuantum)};
    ProTx without{post_quantum};
    if constexpr (requires { without.pqKeys; }) without.pqKeys.clear();
    if constexpr (requires { without.withdrawalScript; }) {
        without.withdrawalScript.clear();
        without.vchCollateralSig.clear();
    }
    if constexpr (requires { without.pqSig; }) without.pqSig = {};
    if constexpr (requires { without.pqMoveSig; }) without.pqMoveSig = {};

    // Versions before 4 have nothing of it, whatever the object holds
    BOOST_CHECK_EQUAL(::GetSerializeSize(post_quantum) - ::GetSerializeSize(extended), size);
    BOOST_CHECK_EQUAL(::GetSerializeSize(without) - ::GetSerializeSize(extended), null_size);
    ProTx extended_without{without};
    extended_without.nVersion = ProTxVersion::ExtAddr;
    BOOST_CHECK(::SerializeHash(extended) == ::SerializeHash(extended_without));
    BOOST_CHECK(::SerializeSigHash(extended) == ::SerializeSigHash(extended_without));

    const ProTx decoded{RoundTrip(post_quantum)};
    BOOST_CHECK(::SerializeHash(decoded) == ::SerializeHash(post_quantum));
    // What is not a signature is signed
    ProTx changed{post_quantum};
    if constexpr (requires { changed.pqSig; }) changed.pqSig = MakeSignature(8);
    if constexpr (requires { changed.pqMoveSig; }) changed.pqMoveSig = MakeSignature(8);
    BOOST_CHECK(::SerializeHash(changed) != ::SerializeHash(post_quantum));
    BOOST_CHECK(::SerializeSigHash(changed) == ::SerializeSigHash(post_quantum));
    if constexpr (requires { changed.pqKeys; }) {
        BOOST_CHECK(decoded.pqKeys == post_quantum.pqKeys);
        changed.pqKeys[0].pubKey[0] ^= 1;
        BOOST_CHECK(::SerializeSigHash(changed) != ::SerializeSigHash(post_quantum));

        changed.pqKeys.push_back(MakeRole4Entry());
        DataStream five_keys{};
        five_keys << changed;
        ProTx out;
        BOOST_CHECK_THROW(five_keys >> out, std::ios_base::failure);
    }
    if constexpr (requires { changed.withdrawalScript; }) {
        BOOST_CHECK(decoded.withdrawalScript == post_quantum.withdrawalScript);
        BOOST_CHECK(decoded.vchCollateralSig == post_quantum.vchCollateralSig);
        changed = post_quantum;
        changed.withdrawalScript[2] ^= 1;
        BOOST_CHECK(::SerializeSigHash(changed) != ::SerializeSigHash(post_quantum));
        changed = post_quantum;
        changed.vchCollateralSig[0] ^= 1;
        BOOST_CHECK(::SerializeSigHash(changed) != ::SerializeSigHash(post_quantum));
    }

    // Nothing of a version after 4 is read, so that its bytes are left over
    ProTx next_version{post_quantum};
    next_version.nVersion = ProTxVersion::PostQuantum + 1;
    BOOST_CHECK_EQUAL(::GetSerializeSize(next_version), 2U);
    BOOST_CHECK(GetTxPayload<ProTx>(std::vector<unsigned char>{5, 0}));
    BOOST_CHECK(!GetTxPayload<ProTx>(std::vector<unsigned char>{5, 0, 0xff}));
}

BOOST_AUTO_TEST_CASE(version_4_payloads_have_the_specified_fields_and_other_versions_none_of_them)
{
    constexpr size_t KEYS{1 + 3 * 5268 + 325};
    constexpr size_t SIGNATURE{3 + 1952 + 3 + 3309};
    CheckVersion4Fields<CProRegTx>(KEYS + SIGNATURE, 1 + 2);
    CheckVersion4Fields<CProUpServTx>(KEYS + SIGNATURE, 1 + 2);
    CheckVersion4Fields<CProUpRegTx>(KEYS + (1 + 34) + (1 + 65) + SIGNATURE, 1 + 1 + 1 + 2);
    CheckVersion4Fields<CProUpRevTx>(SIGNATURE, 2);

    // The payloads of the specification's test vectors
    const auto registrar{MakePayload<CProUpRegTx>(ProTxVersion::PostQuantum)};
    BOOST_CHECK_EQUAL(::SerializeHash(registrar).ToString(), "6e9bab5c3e894435cd8cd09a8b1b097798bae571be15e7e5fc86c82365c5c68e");
    BOOST_CHECK_EQUAL(::SerializeSigHash(registrar).ToString(), "d9ca93f7f40e8499ae67520f6ac3597c8fffeadb3f4f0c602b7b615214e18ba6");
    const auto revocation{MakePayload<CProUpRevTx>(ProTxVersion::PostQuantum)};
    BOOST_CHECK_EQUAL(::SerializeHash(revocation).ToString(), "399cf7f4055acd38a00d4e6d3e0fb2e4ff0e6b5292f4a8a16420b4634ce85dd1");
    BOOST_CHECK_EQUAL(::SerializeSigHash(revocation).ToString(), "16f763f01171cda74a889849c8bc0f60969cae680401831827be2c5ead7fbdfa");
}

BOOST_AUTO_TEST_CASE(share_owners_consent_to_the_post_quantum_keys_of_a_registration)
{
    CMutableTransaction tx;
    CProRegTx ptx{MakePayload<CProRegTx>(ProTxVersion::PostQuantum)};
    const uint256 consent{ptx.MakeSharedRegConsentHash(CTransaction{tx})};
    ptx.pqKeys[0].pubKey[0] ^= 1;
    BOOST_CHECK(ptx.MakeSharedRegConsentHash(CTransaction{tx}) != consent);
    ptx.nVersion = ProTxVersion::ExtAddr;
    const uint256 extended_consent{ptx.MakeSharedRegConsentHash(CTransaction{tx})};
    ptx.pqKeys.clear();
    BOOST_CHECK(ptx.MakeSharedRegConsentHash(CTransaction{tx}) == extended_consent);
}

BOOST_AUTO_TEST_CASE(post_quantum_payload_fields_are_shown)
{
    const UniValue registrar{MakePayload<CProUpRegTx>(ProTxVersion::PostQuantum).ToJson()};
    BOOST_CHECK_EQUAL(registrar["pqKeys"].size(), 4U);
    BOOST_CHECK_EQUAL(registrar["pqKeys"][0]["role"].get_str(), "owner");
    BOOST_CHECK_EQUAL(registrar["pqKeys"][0]["keyId"].get_str(), AllEntries()[0].GetKeyId().ToString());
    BOOST_CHECK_EQUAL(registrar["pqKeys"][3].write(), R"({"role":"unknown"})");
    BOOST_CHECK_EQUAL(registrar["withdrawalScript"].get_str(), "5220" + HexStr(std::vector<uint8_t>(32, 0x55)));
    BOOST_CHECK(registrar.exists("withdrawalAddress"));
    BOOST_CHECK(registrar.exists("pqSigKeyId"));
    BOOST_CHECK(MakePayload<CProUpServTx>(ProTxVersion::PostQuantum).ToJson().exists("pqKeys"));
    BOOST_CHECK(MakePayload<CProUpRevTx>(ProTxVersion::PostQuantum).ToJson().exists("pqSigKeyId"));
    BOOST_CHECK(MakePayload<CProRegTx>(ProTxVersion::PostQuantum).ToJson().exists("pqMoveSigKeyId"));

    CProUpRegTx plain;
    plain.nVersion = ProTxVersion::PostQuantum;
    for (const char* key : {"pqKeys", "withdrawalScript", "pqSigKeyId"}) {
        BOOST_CHECK(!plain.ToJson().exists(key));
    }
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
        DataStream with_keys_encoded{};
        with_keys_encoded << with_keys;
        BOOST_CHECK_EQUAL(StoredVersion(with_keys_encoded), plain.nVersion | CDeterministicMNState::PQ_STATE_FLAG);
        BOOST_CHECK_EQUAL(with_keys_encoded.size(), plain_encoded.size() + 107);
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
        flag_only << pqmn::MnPqState{};
        BOOST_CHECK_THROW(flag_only >> decoded, std::ios_base::failure);
    }

    const auto decodes = [](const pqmn::MnPqState& pq) {
        DataStream ds{};
        ds << pq;
        pqmn::MnPqState out;
        try {
            ds >> out;
        } catch (const std::ios_base::failure&) {
            return false;
        }
        return out == pq;
    };
    pqmn::MnPqState pq;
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
    BOOST_CHECK_EQUAL(::GetSerializeSize(pq), 107U + 2 + pqmn::BLS24_OPERATOR_KEY_SIZE);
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
    BOOST_CHECK_EQUAL(pq["withdrawalScript"].get_str(), "a914" + std::string(40, '7') + "87");
    BOOST_CHECK(pq.exists("withdrawalAddress"));
    BOOST_CHECK_EQUAL(pq["withdrawalAddressSetHeight"].getInt<int>(), 55);
    BOOST_CHECK_EQUAL(diff.ToJson(MnType::Regular)["pq"].write(), pq.write());

    // A diff that takes the last of it away says so
    const CDeterministicMNStateDiff clearing_diff{after, before};
    BOOST_CHECK_EQUAL(clearing_diff.fields, uint32_t{CDeterministicMNStateDiff::Field_pq});
    BOOST_CHECK_EQUAL(clearing_diff.ToJson(MnType::Regular)["pq"].write(), "{}");
    CDeterministicMNState cleared{after};
    clearing_diff.ApplyToState(cleared);
    BOOST_CHECK(cleared.pq.IsNull());
}

BOOST_AUTO_TEST_SUITE_END()
