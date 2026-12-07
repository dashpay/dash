// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <pqmn/keys.h>

#include <addresstype.h>
#include <arith_uint256.h>
#include <chainparams.h>
#include <common/args.h>
#include <consensus/params.h>
#include <consensus/validation.h>
#include <evo/deterministicmns.h>
#include <evo/dmnstate.h>
#include <evo/netinfo.h>
#include <evo/providertx.h>
#include <evo/specialtx.h>
#include <evo/specialtxman.h>
#include <governance/vote.h>
#include <hash.h>
#include <key.h>
#include <key_io.h>
#include <messagesigner.h>
#include <primitives/transaction.h>
#include <script/script.h>
#include <script/solver.h>
#include <streams.h>
#include <test/util/setup_common.h>
#include <uint256.h>
#include <util/chaintype.h>
#include <util/strencodings.h>

#include <boost/test/unit_test.hpp>

#include <array>
#include <limits>
#include <set>
#include <string>
#include <vector>

namespace {
constexpr std::array ROLES{pqmn::Role::OWNER, pqmn::Role::VOTING, pqmn::Role::OPERATOR};
//! The signature of the consent vector of the specification (a_consent_signature_has_one_encoding)
const std::string CONSENT_VECTOR_SIGNATURE{
    "206212d7b9a00c879e6dd047a4159c5a8df258c2499cb29f7969cb0c437163296d0dcc40fa422a37a3fd0f6e5a1064e8ca1cefc3de44e115a8949078f461e6b6b2"};

pqmn::CSecretKey KeyFromByte(pqmn::Role role, uint8_t byte)
{
    return *pqmn::CSecretKey::FromSeed(role, std::vector<uint8_t>(32, byte));
}

//! The tagged hash every signed message is, written out here a second time
uint256 Tagged(const std::string& purpose, const uint256& chain_id, uint8_t role, Span<const uint8_t> body)
{
    HashWriter hw{};
    hw << purpose << chain_id << role;
    hw.write(MakeByteSpan(body));
    return hw.GetHash();
}

template <typename... Args>
std::vector<uint8_t> Bytes(const Args&... args)
{
    DataStream ds{};
    (ds << ... << args);
    return {UCharCast(ds.data()), UCharCast(ds.data()) + ds.size()};
}

template <typename T>
bool Decodes(Span<const uint8_t> bytes, T& out)
{
    try {
        DataStream ds{bytes};
        ds >> out;
        return ds.empty();
    } catch (const std::ios_base::failure&) {
        return false;
    }
}

std::string TrivialReason(const CProUpPqTx& ptx)
{
    TxValidationState state;
    return ptx.IsTriviallyValid(state) ? "" : state.GetRejectReason();
}

CScript P2PKH(uint8_t byte) { return GetScriptForDestination(PKHash{uint160{std::vector<uint8_t>(20, byte)}}); }

constexpr int LOCK_SET_HEIGHT{100};

CDeterministicMNCPtr MakeMasternode(uint64_t id, MnType type, const CScript& lock)
{
    auto dmn{std::make_shared<CDeterministicMN>(id, type)};
    dmn->proTxHash = uint256{static_cast<uint8_t>(id)};
    dmn->collateralOutpoint = COutPoint{uint256{static_cast<uint8_t>(0x80 + id)}, 0};
    auto state{std::make_shared<CDeterministicMNState>()};
    state->netInfo = NetInfoInterface::MakeNetInfo(state->nVersion);
    state->keyIDOwner = CKeyID{uint160{std::vector<uint8_t>(20, static_cast<uint8_t>(id))}};
    state->pq.ownerKeyId = uint256{1};
    state->pq.scriptLock = lock;
    state->pq.lockSetHeight = lock.empty() ? -1 : LOCK_SET_HEIGHT;
    dmn->pdmnState = state;
    return dmn;
}

CTransaction Spend(const std::vector<CDeterministicMNCPtr>& masternodes, const std::vector<std::pair<CScript, CAmount>>& outputs)
{
    CMutableTransaction mtx;
    for (const auto& dmn : masternodes) mtx.vin.emplace_back(dmn->collateralOutpoint);
    mtx.vin.emplace_back(COutPoint{uint256{0xee}, 3});
    for (const auto& [script, amount] : outputs) mtx.vout.emplace_back(amount, script);
    return CTransaction{mtx};
}
} // namespace

BOOST_FIXTURE_TEST_SUITE(pqmn_keys_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(key_identifiers_and_messages_are_the_specified_hashes)
{
    const uint256 chain_id{uint256S("0a")};
    const uint256 pro_tx_hash{uint256S("0b")};
    const uint256 inner{uint256S("0c")};
    const std::array<uint8_t, 3> algorithm_ids{1, 3, 1};
    for (size_t i{0}; i < ROLES.size(); ++i) {
        const pqmn::Role role{ROLES[i]};
        const auto role_byte{static_cast<uint8_t>(role)};
        const pqmn::CSecretKey key{KeyFromByte(role, 7)};
        BOOST_CHECK_EQUAL(key.PubKey().size(), *pqmn::RolePubKeySize(role));
        BOOST_CHECK(key.GetKeyId() == (HashWriter{} << algorithm_ids[i] << key.PubKey()).GetHash());
        BOOST_CHECK(pqmn::KeyId(role, key.PubKey()) == key.GetKeyId());

        BOOST_CHECK(pqmn::PopMessage(chain_id, role, pqmn::Anchor::PROTX, pro_tx_hash, key.GetKeyId()) ==
                    Tagged("DashPQMN/pop/v1", chain_id, role_byte, Bytes(uint8_t{1}, pro_tx_hash, key.GetKeyId())));
        BOOST_CHECK(pqmn::ProTxMessage(chain_id, role, 19, pro_tx_hash, inner) ==
                    Tagged("DashPQMN/protx/v1", chain_id, role_byte, Bytes(uint16_t{19}, pro_tx_hash, inner)));
        BOOST_CHECK(pqmn::VoteMessage(chain_id, role, pro_tx_hash, inner) ==
                    Tagged("DashPQMN/vote/v1", chain_id, role_byte, Bytes(pro_tx_hash, inner)));
    }
    BOOST_CHECK(pqmn::GovernanceObjectMessage(chain_id, pro_tx_hash, inner) ==
                Tagged("DashPQMN/gobject/v1", chain_id, 3, Bytes(pro_tx_hash, inner)));
    BOOST_CHECK(pqmn::MnAuthMessage(chain_id, pro_tx_hash, inner) ==
                Tagged("DashPQMN/mnauth/v1", chain_id, 3, Bytes(pro_tx_hash, inner)));

    const uint160 owner{std::vector<uint8_t>(20, 1)};
    const uint160 voting{std::vector<uint8_t>(20, 2)};
    const std::vector<uint8_t> bls_key(48, 3);
    HashWriter anchor{};
    anchor << owner;
    anchor.write(MakeByteSpan(bls_key));
    anchor << voting;
    BOOST_CHECK(pqmn::RegistrationAnchor(owner, bls_key, voting) == anchor.GetHash());
}

BOOST_AUTO_TEST_CASE(a_signature_verifies_for_its_role_its_message_and_its_key_only)
{
    const uint256 message{uint256S("11")};
    for (const pqmn::Role role : ROLES) {
        const pqmn::CSecretKey key{KeyFromByte(role, 1)};
        std::vector<uint8_t> sig;
        BOOST_REQUIRE(key.Sign(message, sig));
        BOOST_CHECK_EQUAL(sig.size(), *pqmn::RoleSigSize(role));
        BOOST_CHECK(pqmn::Verify(role, key.PubKey(), message, sig));
        BOOST_CHECK(!pqmn::Verify(role, key.PubKey(), uint256S("12"), sig));
        BOOST_CHECK(!pqmn::Verify(role, KeyFromByte(role, 2).PubKey(), message, sig));
        for (const pqmn::Role other : ROLES) {
            if (other != role) BOOST_CHECK(!pqmn::Verify(other, key.PubKey(), message, sig));
        }
        auto flipped{sig};
        flipped.back() ^= 1;
        BOOST_CHECK(!pqmn::Verify(role, key.PubKey(), message, flipped));
        BOOST_CHECK(!pqmn::Verify(role, key.PubKey(), message, Span{sig}.first(sig.size() - 1)));
        BOOST_CHECK(!pqmn::Verify(role, Span{key.PubKey()}.first(key.PubKey().size() - 1), message, sig));
        BOOST_CHECK(!pqmn::Verify(role, {}, message, {}));
    }
    // The same seed is another key in another role
    BOOST_CHECK(KeyFromByte(pqmn::Role::OWNER, 1).GetKeyId() != KeyFromByte(pqmn::Role::VOTING, 1).GetKeyId());
    BOOST_CHECK(!pqmn::CSecretKey::FromSeed(pqmn::Role::OWNER, std::vector<uint8_t>(31, 1)));
    BOOST_CHECK(!pqmn::CSecretKey::FromSeed(pqmn::Role::OWNER, std::vector<uint8_t>(33, 1)));
}

BOOST_AUTO_TEST_CASE(a_role_this_code_does_not_know_has_no_algorithm_no_key_and_no_place_in_the_state)
{
    const uint256 chain_id{uint256S("0a")};
    const uint256 message{uint256S("11")};
    const pqmn::CSecretKey operator_key{KeyFromByte(pqmn::Role::OPERATOR, 3)};
    std::vector<uint8_t> sig;
    BOOST_REQUIRE(operator_key.Sign(message, sig));
    const pqmn::CAuth auth{pqmn::MakeAuth(operator_key, message)};
    pqmn::CKeyEntry operator_entry{pqmn::MakeKeyEntry(operator_key, chain_id, pqmn::Anchor::PROTX, message)};
    BOOST_REQUIRE(operator_entry.VerifyPop(chain_id, pqmn::Anchor::PROTX, message));
    std::vector<uint8_t> bare_pubkey;
    SecureVector bare_seckey;
    BOOST_REQUIRE(pqmn::MlDsaKeyGen(pqmn::MlDsa::LEVEL_65, std::vector<uint8_t>(32, 3), bare_pubkey, bare_seckey));
    std::vector<uint8_t> bare_sig;
    BOOST_REQUIRE(pqmn::MlDsaSign(pqmn::MlDsa::LEVEL_65, bare_seckey, message, {}, std::vector<uint8_t>(32, 0), bare_sig));
    for (const uint8_t value : {uint8_t{0}, uint8_t{5}, uint8_t{6}, uint8_t{255}}) {
        const auto role{static_cast<pqmn::Role>(value)};
        BOOST_CHECK(!pqmn::IsValidRole(value));
        BOOST_CHECK(!pqmn::RoleAlgorithm(role));
        BOOST_CHECK(!pqmn::RolePubKeySize(role));
        BOOST_CHECK(!pqmn::RoleSigSize(role));
        BOOST_CHECK(!pqmn::KeyId(role, operator_key.PubKey()));
        BOOST_CHECK(!pqmn::CSecretKey::FromSeed(role, std::vector<uint8_t>(32, 3)));
        // An ML-DSA-65 key with a valid signature under an empty context is nothing under the
        // role: the helpers once took such a role for ML-DSA-65 with an empty context
        BOOST_CHECK(pqmn::MlDsaVerify(pqmn::MlDsa::LEVEL_65, bare_pubkey, message, {}, bare_sig));
        BOOST_CHECK(!pqmn::Verify(role, bare_pubkey, message, bare_sig));
        pqmn::CAuth bare_auth;
        bare_auth.pubKey = bare_pubkey;
        bare_auth.sig = bare_sig;
        BOOST_CHECK(!bare_auth.Verify(role, pqmn::KeyId(pqmn::MlDsa::LEVEL_65, bare_pubkey), message));
        BOOST_CHECK(!pqmn::Verify(role, operator_key.PubKey(), message, sig));
        BOOST_CHECK(!auth.Verify(role, operator_key.GetKeyId(), message));
        pqmn::CKeyEntry entry{operator_entry};
        entry.role = value;
        BOOST_CHECK(!entry.IsWellFormed());
        BOOST_CHECK(!entry.VerifyPop(chain_id, pqmn::Anchor::PROTX, message));
        BOOST_CHECK(!pqmn::AreKeyEntriesWellFormed({entry}));
        BOOST_CHECK(entry.GetKeyId().IsNull());
        // a state has no key of it, and setting one changes nothing
        pqmn::CMnState state;
        BOOST_REQUIRE(state.SetKeyId(pqmn::Role::OWNER, uint256S("01"), 5));
        BOOST_CHECK(state.KeyIdOf(role).IsNull());
        BOOST_CHECK(!state.SetKeyId(role, operator_key.GetKeyId(), 9));
        BOOST_CHECK(state.ownerKeyId == uint256S("01"));
        BOOST_CHECK(state.votingKeyId.IsNull() && state.operatorKeyId.IsNull());
        BOOST_CHECK_EQUAL(state.operatorKeyHeight, -1);
    }
}

BOOST_AUTO_TEST_CASE(the_operators_key_on_bls24_509_is_role_4_of_a_key_entry)
{
    // The library's frozen vectors (src/bls24/vectors/signatures.json, prove_possession/00 and
    // /01): the test secret 2 on the chain 80..9f, for the masternode 40..5f and for a registration
    const uint256 chain_id{uint256{ParseHex("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f")}};
    const uint256 pro_tx_hash{uint256{ParseHex("404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f")}};
    const uint256 registration{uint256{ParseHex("7f99a7bda671d6622c26689b7676cbfa1318426574f7b2191135d9f753a05d23")}};
    const std::vector<uint8_t> key{ParseHex(
        "801e22ffbc2a0b8ff2730c9fb270478a10fb72d318b902dff000d15180e9dbc225c335fe765cd2c30d2f030a8830750787caf9b5803c943d"
        "c15a617dc9b0cd7005d4610c38570afdac7021b49efe298271ab7d6b990241aa7145c3bcee27395fe35d59cf156df880fbf59f171b203bc1"
        "c6a319891e8204a24553e1bb8d35ac3400b6a4af688ba0f47b91a562d840a649a986e64d510373cfc574a31615607cd25564b3fe8cbc89fe"
        "2c2ff3eb2c3113e1a6931d4d5866fc6fc3a396ae7e26607c03460e5d16846ca302ac2c5f6d144aafebea2ec1d31d2b2c1f6f1cba510374ee"
        "3c0d0c4c3fedfa96a8653292c577c414ca6d01c494424bdc28a177d619ed4921")};
    const std::vector<uint8_t> secret{ParseHex("00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000002")};

    // keyId = SHA256d(05 || fd 00 01 || key)
    const auto key_id{pqmn::KeyId(pqmn::Role::BLS24_OPERATOR, key)};
    BOOST_REQUIRE(key_id);
    std::vector<uint8_t> id_preimage{0x05, 0xfd, 0x00, 0x01};
    id_preimage.insert(id_preimage.end(), key.begin(), key.end());
    BOOST_CHECK(*key_id == Hash(id_preimage));
    BOOST_CHECK_EQUAL(HexStr(*key_id), "909074d94b39d8639c9c127a55ea4812c76c3a3f155be4fd48f8ea2f02c8d9b4");
    BOOST_CHECK(!pqmn::RoleAlgorithm(pqmn::Role::BLS24_OPERATOR));
    BOOST_CHECK_EQUAL(pqmn::RoleName(pqmn::Role::BLS24_OPERATOR), "operatorBls24");

    // m_pop is the lattice keys' proof message under role 4, and the proof is the library's over its 32 bytes
    const uint256 m_pop{pqmn::PopMessage(chain_id, pqmn::Role::BLS24_OPERATOR, pqmn::Anchor::PROTX, pro_tx_hash, *key_id)};
    BOOST_CHECK_EQUAL(HexStr(m_pop), "c0e1d2f4c85be2832d8d39557485fbb17d690362440327fb9c4ed2e6f210b5c6");
    pqmn::CKeyEntry entry;
    entry.role = 4;
    entry.pubKey = key;
    entry.pop = pqmn::Bls24ProvePossession(secret, m_pop);
    BOOST_CHECK_EQUAL(HexStr(entry.pop), "9023e1f380366efbc9b91f08a1d5e344ab4bf38c690d4e1c838e5817e679aa042db83dabba9bcca1b4c94ff6071821116291fb28bbb0f0fead28e7b41e92b062");
    BOOST_CHECK_EQUAL(HexStr(pqmn::PopMessage(chain_id, pqmn::Role::BLS24_OPERATOR, pqmn::Anchor::REGISTRATION, registration, *key_id)),
                      "3b83094a444f3278dc9cb043ec63b6089e2432eb5f4ee133389b5d23bacadccb");
    pqmn::CKeyEntry for_registration{entry};
    for_registration.pop = ParseHex("a0cd4f995210ef990c27fc5fd95280da07ed14439ee99c0aa2f485973bb91951bf7ffd0e297ce4a8729c88c7a5bb8f06199d2737821721600d1cc244929fce28");
    BOOST_CHECK(for_registration.VerifyPop(chain_id, pqmn::Anchor::REGISTRATION, registration));
    BOOST_CHECK(!for_registration.VerifyPop(chain_id, pqmn::Anchor::PROTX, pro_tx_hash));
    // The frozen form: 04, fd 00 01 and the key, 40 and the proof: 325 bytes
    const auto bytes{Bytes(entry)};
    BOOST_REQUIRE_EQUAL(bytes.size(), 325U);
    BOOST_CHECK_EQUAL(HexStr(Span{bytes}.first(4)), "04fd0001");
    BOOST_CHECK_EQUAL(bytes[260], 0x40);
    BOOST_CHECK(entry.IsWellFormed() && entry.GetKeyId() == *key_id);
    BOOST_CHECK(entry.VerifyPop(chain_id, pqmn::Anchor::PROTX, pro_tx_hash));

    // the proof is of this key for this masternode on this chain under role 4, and nothing else
    BOOST_CHECK(!entry.VerifyPop(chain_id, pqmn::Anchor::PROTX, uint256S("0c")));
    BOOST_CHECK(!entry.VerifyPop(chain_id, pqmn::Anchor::REGISTRATION, pro_tx_hash));
    BOOST_CHECK(!entry.VerifyPop(uint256S("0d"), pqmn::Anchor::PROTX, pro_tx_hash));
    const auto other_key{pqmn::CSecretKey::FromSeed(pqmn::Role::BLS24_OPERATOR, std::vector<uint8_t>(32, 7))};
    BOOST_REQUIRE(other_key);
    pqmn::CKeyEntry other{entry};
    other.pop = pqmn::Bls24ProvePossession(other_key->SecretKey(), m_pop);
    BOOST_CHECK(!other.VerifyPop(chain_id, pqmn::Anchor::PROTX, pro_tx_hash));
    other.pubKey = other_key->PubKey();
    other.pop = entry.pop;
    BOOST_CHECK(!other.VerifyPop(chain_id, pqmn::Anchor::PROTX, pro_tx_hash));
    const pqmn::CKeyEntry made{pqmn::MakeKeyEntry(*other_key, chain_id, pqmn::Anchor::PROTX, pro_tx_hash)};
    BOOST_CHECK(made.IsWellFormed() && made.VerifyPop(chain_id, pqmn::Anchor::PROTX, pro_tx_hash));
    // a key and a proof of the sizes of another role are not an entry of this one
    pqmn::CKeyEntry wrong_size{entry};
    wrong_size.pubKey.pop_back();
    BOOST_CHECK(!wrong_size.IsWellFormed() && !wrong_size.VerifyPop(chain_id, pqmn::Anchor::PROTX, pro_tx_hash));
    const pqmn::CKeyEntry operator_entry{pqmn::MakeKeyEntry(KeyFromByte(pqmn::Role::OPERATOR, 2), chain_id, pqmn::Anchor::PROTX, pro_tx_hash)};
    pqmn::CKeyEntry lattice_as_role_4{operator_entry};
    lattice_as_role_4.role = 4;
    BOOST_CHECK(!lattice_as_role_4.IsWellFormed());
    // the point at infinity is no key and no proof, and bytes that are no point are neither
    std::vector<uint8_t> infinity(pqmn::BLS24_PUBKEY_SIZE, 0);
    infinity[0] = 0xc0;
    BOOST_CHECK(!pqmn::VerifyBls24OperatorKey(infinity, entry.pop, m_pop));
    std::vector<uint8_t> infinite_proof(pqmn::BLS24_SIG_SIZE, 0);
    infinite_proof[0] = 0xc0;
    BOOST_CHECK(!pqmn::VerifyBls24OperatorKey(key, infinite_proof, m_pop));
    BOOST_CHECK(!pqmn::VerifyBls24OperatorKey(std::vector<uint8_t>(pqmn::BLS24_PUBKEY_SIZE, 0), entry.pop, m_pop));

    // A key is made from a seed by the library's KeyGen (src/bls24/vectors/keys.json, keygen/00)
    const auto from_seed{pqmn::CSecretKey::FromSeed(pqmn::Role::BLS24_OPERATOR, ParseHex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"))};
    BOOST_REQUIRE(from_seed);
    BOOST_CHECK_EQUAL(HexStr(from_seed->PubKey()),
                      "8e24fd2863c1a28e61ebd28d9ab435b8d758085239a9feb8df6f2a5c174f9ddb1f9206fd8d2d9aa8ec80774fd85856bebfb0d8259ea72936"
                      "09152fcd7ec977fe0d4bc36994b618f24cdb159eae0b7fe1f6f92277b347713d0d132543b903365b54a908f4696b00a2fa4581a12adc8cd5"
                      "65ded59248db019aefd9c93fc12d64a70985b9232145c3558b36fee0b160a763443f4c38369ce892ec41f9d00c8a8766e75253817dee3d3e"
                      "dfd57f025b02efc7025bb89136e6632a2d2252ca3c15d2e102c59e57afeba3bac4cb14f5de6617e1f08376a67cd2761d0b9d152238d5d2f8"
                      "fa3c23c763b4b9d4d7d5c067a37a89e760289455584087e86323834c44042ffa");
    BOOST_CHECK(!pqmn::CSecretKey::FromSeed(pqmn::Role::BLS24_OPERATOR, std::vector<uint8_t>(31, 1)));
    // ... and signs nothing but its proof of possession
    std::vector<uint8_t> sig;
    BOOST_CHECK(!from_seed->Sign(m_pop, sig));

    // Roles ascending, at most one of each: role 4 after role 3
    BOOST_CHECK(pqmn::AreKeyEntriesWellFormed({operator_entry, entry}));
    BOOST_CHECK(!pqmn::AreKeyEntriesWellFormed({entry, operator_entry}));
    BOOST_CHECK(!pqmn::AreKeyEntriesWellFormed({entry, entry}));

    // In the state the key is 256 bytes or nothing
    pqmn::CMnState state;
    state.bls24OperatorKey = key;
    BOOST_CHECK(state.Bls24OperatorKeyId() == *key_id && !state.IsNull());
    pqmn::CMnState decoded;
    BOOST_CHECK(Decodes(Bytes(state), decoded) && decoded == state);
    // A state with a key of another size is refused when it is read
    state.bls24OperatorKey.clear();
    std::vector<uint8_t> malformed{Bytes(state)};
    // (the key's length is followed by lockSetHeight, -1)
    BOOST_REQUIRE(malformed.size() > 5 && std::equal(malformed.end() - 5, malformed.end(), std::vector<uint8_t>{0, 0xff, 0xff, 0xff, 0xff}.begin()));
    malformed.resize(malformed.size() - 4);
    malformed.back() = 0xfd;
    malformed.insert(malformed.end(), {0xff, 0x00});
    malformed.insert(malformed.end(), 255, 7);
    malformed.insert(malformed.end(), 4, 0xff);
    BOOST_CHECK(!Decodes(malformed, decoded));
}

BOOST_AUTO_TEST_CASE(a_key_entry_is_well_formed_and_proves_possession_for_one_anchor)
{
    const uint256 chain_id{uint256S("0a")};
    const uint256 anchor{uint256S("0b")};
    std::vector<pqmn::CKeyEntry> entries;
    for (const pqmn::Role role : ROLES) {
        const pqmn::CSecretKey key{KeyFromByte(role, 3)};
        const pqmn::CKeyEntry entry{pqmn::MakeKeyEntry(key, chain_id, pqmn::Anchor::PROTX, anchor)};
        BOOST_CHECK(entry.IsWellFormed());
        BOOST_CHECK(entry.VerifyPop(chain_id, pqmn::Anchor::PROTX, anchor));
        BOOST_CHECK(!entry.VerifyPop(chain_id, pqmn::Anchor::REGISTRATION, anchor));
        BOOST_CHECK(!entry.VerifyPop(chain_id, pqmn::Anchor::PROTX, uint256S("0c")));
        BOOST_CHECK(!entry.VerifyPop(uint256S("0d"), pqmn::Anchor::PROTX, anchor));

        for (const uint8_t bad_role : {0, 4, 5, 255}) {
            auto bad{entry};
            bad.role = bad_role;
            BOOST_CHECK(!bad.IsWellFormed());
        }
        auto short_key{entry};
        short_key.pubKey.pop_back();
        BOOST_CHECK(!short_key.IsWellFormed());
        auto long_pop{entry};
        long_pop.pop.push_back(0);
        BOOST_CHECK(!long_pop.IsWellFormed());
        // The proof of one key is none for another
        auto other_key{entry};
        other_key.pubKey = KeyFromByte(role, 4).PubKey();
        BOOST_CHECK(other_key.IsWellFormed());
        BOOST_CHECK(!other_key.VerifyPop(chain_id, pqmn::Anchor::PROTX, anchor));
        entries.push_back(entry);
    }
    BOOST_CHECK(pqmn::AreKeyEntriesWellFormed({}));
    BOOST_CHECK(pqmn::AreKeyEntriesWellFormed(entries));
    BOOST_CHECK(pqmn::AreKeyEntriesWellFormed({entries[0], entries[2]}));
    BOOST_CHECK(!pqmn::AreKeyEntriesWellFormed({entries[1], entries[0]}));
    BOOST_CHECK(!pqmn::AreKeyEntriesWellFormed({entries[1], entries[1]}));
    BOOST_CHECK(pqmn::FindKeyEntry(entries, pqmn::Role::VOTING) == &entries[1]);
    BOOST_CHECK(pqmn::FindKeyEntry({entries[0]}, pqmn::Role::VOTING) == nullptr);

    const pqmn::CSecretKey owner{KeyFromByte(pqmn::Role::OWNER, 3)};
    const pqmn::CAuth auth{pqmn::MakeAuth(owner, anchor)};
    BOOST_CHECK(auth.Verify(pqmn::Role::OWNER, owner.GetKeyId(), anchor));
    BOOST_CHECK(!auth.Verify(pqmn::Role::OWNER, uint256S("01"), anchor));
    BOOST_CHECK(!auth.Verify(pqmn::Role::OWNER, owner.GetKeyId(), chain_id));
    BOOST_CHECK(!pqmn::CAuth{}.Verify(pqmn::Role::OWNER, owner.GetKeyId(), anchor));
}

BOOST_AUTO_TEST_CASE(payloads_without_lattice_data_have_the_bytes_they_always_had)
{
    const pqmn::CSecretKey operator_key{KeyFromByte(pqmn::Role::OPERATOR, 5)};
    const pqmn::CAuth auth{pqmn::MakeAuth(operator_key, uint256S("01"))};

    // An update without a lattice signature ends with its BLS signature; one with it has the
    // signature behind that and nothing in front of it moves
    CProUpRevTx revocation;
    revocation.nVersion = ProTxVersion::BasicBLS;
    revocation.proTxHash = uint256S("02");
    const std::vector<uint8_t> plain{Bytes(revocation)};
    revocation.pqAuth = auth;
    const std::vector<uint8_t> with_auth{Bytes(revocation)};
    BOOST_CHECK_EQUAL(with_auth.size(), plain.size() + 5267);
    BOOST_CHECK(std::equal(plain.begin(), plain.end(), with_auth.begin()));
    CProUpRevTx decoded;
    BOOST_CHECK(Decodes(with_auth, decoded));
    BOOST_CHECK(decoded.pqAuth == auth);
    BOOST_CHECK(Decodes(plain, decoded));
    BOOST_CHECK(decoded.pqAuth.IsNull());
    // A section that is there and says nothing is no second encoding of the same update
    auto empty_section{plain};
    empty_section.insert(empty_section.end(), {0, 0});
    BOOST_CHECK(!Decodes(empty_section, decoded));
    // A section that is cut short
    BOOST_CHECK(!Decodes(Span{with_auth}.first(with_auth.size() - 1), decoded));

    // A masternode's state without lattice data is stored without the flag, and with it the
    // version it shows is the one it had
    CDeterministicMNState state;
    state.nVersion = ProTxVersion::BasicBLS;
    state.netInfo = NetInfoInterface::MakeNetInfo(state.nVersion);
    const std::vector<uint8_t> plain_state{Bytes(state)};
    state.pq.votingKeyId = uint256S("03");
    const std::vector<uint8_t> state_with_keys{Bytes(state)};
    BOOST_CHECK_EQUAL(ReadLE32(plain_state.data()) & CDeterministicMNState::PQMN_STATE_FLAG, 0U);
    BOOST_CHECK_EQUAL(ReadLE32(state_with_keys.data()), static_cast<uint32_t>(ProTxVersion::BasicBLS) | CDeterministicMNState::PQMN_STATE_FLAG);
    BOOST_CHECK_EQUAL(state_with_keys.size(), plain_state.size() + 111);
    BOOST_CHECK(std::equal(plain_state.begin() + 4, plain_state.end(), state_with_keys.begin() + 4));
    CDeterministicMNState decoded_state;
    BOOST_CHECK(Decodes(state_with_keys, decoded_state));
    BOOST_CHECK_EQUAL(decoded_state.nVersion, ProTxVersion::BasicBLS);
    BOOST_CHECK(decoded_state.pq == state.pq);
    // a masternode whose lattice operator key an elliptic curve key took away keeps the height of it
    pqmn::CMnState removed;
    BOOST_CHECK(removed.IsNull());
    removed.classicalAuthHeight = 0;
    BOOST_CHECK(!removed.IsNull());
    state.pq = removed;
    BOOST_CHECK(Decodes(Bytes(state), decoded_state));
    BOOST_CHECK_EQUAL(decoded_state.pq.classicalAuthHeight, 0);
    BOOST_CHECK(Decodes(plain_state, decoded_state));
    BOOST_CHECK(decoded_state.pq.IsNull());
    // the height of the operator's key, and the exclusion from new quorums, are state as well
    pqmn::CMnState with_operator;
    BOOST_REQUIRE(with_operator.SetKeyId(pqmn::Role::OPERATOR, uint256S("05"), 77));
    BOOST_CHECK_EQUAL(with_operator.operatorKeyHeight, 77);
    with_operator.ClearOperatorKey();
    BOOST_CHECK(with_operator.IsNull());
    pqmn::CMnState excluded;
    excluded.quorumExcluded = true;
    BOOST_CHECK(!excluded.IsNull());
    state.pq = excluded;
    BOOST_CHECK(Decodes(Bytes(state), decoded_state));
    BOOST_CHECK(decoded_state.pq.quorumExcluded);
    BOOST_CHECK(!decoded_state.IsBanned() && !decoded_state.IsQuorumSelectable());
}

BOOST_AUTO_TEST_CASE(the_consent_of_a_collateral_names_the_address_and_the_masternode_it_is_for)
{
    const auto message = [](const std::string& chain, const char* pro_tx_hash, const char* txid, uint32_t n, const CScript& script) {
        return pqmn::WithdrawalConsentMessage(chain, uint256S(pro_tx_hash), COutPoint{uint256S(txid), n}, script);
    };
    // The address comes first: it is what the holder of the collateral's key checks on the
    // device that signs, and a device that shows a long text in pages shows it on the first
    const std::string text{message("main", "0b", "0c", 3, P2PKH(1))};
    BOOST_CHECK_EQUAL(text, EncodeDestination(PKHash{uint160{std::vector<uint8_t>(20, 1)}}) +
                                " is the withdrawal address of Dash masternode "
                                "000000000000000000000000000000000000000000000000000000000000000b"
                                " (collateral 000000000000000000000000000000000000000000000000000000000000000c:3,"
                                " chain main)");
    BOOST_CHECK_LE(text.size(), 255U);
    for (const auto& other : {message("test", "0b", "0c", 3, P2PKH(1)), message("main", "1b", "0c", 3, P2PKH(1)),
                              message("main", "0b", "1c", 3, P2PKH(1)), message("main", "0b", "0c", 4, P2PKH(1)),
                              message("main", "0b", "0c", 3, P2PKH(2)),
                              message("main", "0b", "0c", 3, GetScriptForDestination(ScriptHash{uint160{std::vector<uint8_t>(20, 1)}}))}) {
        BOOST_CHECK(other != text);
    }
    // A post-quantum address is named the same whatever the node takes post-quantum outputs for
    const CScript pq_script{CScript{} << OP_2 << std::vector<uint8_t>(32, 0x11)};
    const std::string pq_address{EncodeDestination(PQMerkleRoot{uint256{std::vector<uint8_t>(32, 0x11)}})};
    const bool pq_known{ArePQOutputsKnown()};
    for (const bool known : {false, true}) {
        SetPQOutputsKnown(known);
        const std::string pq_text{message("main", "0b", "0c", 3, pq_script)};
        BOOST_CHECK_EQUAL(pq_text.substr(0, pq_address.size() + 1), pq_address + " ");
    }
    SetPQOutputsKnown(pq_known);
}

BOOST_AUTO_TEST_CASE(a_consent_signature_has_one_encoding)
{
    // The vector of the specification: the key 1, compressed, consents on mainnet
    CKey key;
    const std::vector<uint8_t> secret{ParseHex("0000000000000000000000000000000000000000000000000000000000000001")};
    key.Set(secret.begin(), secret.end(), /*fCompressedIn=*/true);
    const CKeyID key_id{key.GetPubKey().GetID()};
    const std::string text{pqmn::WithdrawalConsentMessage("main", uint256S("0b"), COutPoint{uint256S("0c"), 1},
                                                          GetScriptForDestination(PKHash{uint160{std::vector<uint8_t>(20, 1)}}))};
    std::vector<uint8_t> signature;
    BOOST_REQUIRE(CMessageSigner::SignMessage(text, signature, key));
    BOOST_TEST_MESSAGE("consent vector: text=" << text << " key address=" << EncodeDestination(PKHash{key_id})
                                               << " signature=" << HexStr(signature));
    std::string error;
    BOOST_CHECK(CMessageSigner::VerifyMessage(key_id, signature, text, error));
    BOOST_CHECK(pqmn::IsCanonicalConsentSignature(signature));
    BOOST_CHECK_EQUAL(HexStr(signature), CONSENT_VECTOR_SIGNATURE);

    // Every other encoding that recovers the key is refused, and is brought into the one that is valid
    const auto other_encoding = [&](std::vector<uint8_t> other) {
        BOOST_CHECK(other != signature);
        BOOST_CHECK(CMessageSigner::VerifyMessage(key_id, other, text, error));
        BOOST_CHECK(!pqmn::IsCanonicalConsentSignature(other));
        BOOST_CHECK(pqmn::CanonicalizeConsentSignature(other));
        BOOST_CHECK(other == signature);
    };
    for (const int turn : {8, 16, 96, 216, 248}) {
        std::vector<uint8_t> other{signature};
        other[0] = static_cast<uint8_t>(other[0] + turn);
        other_encoding(other);
    }
    std::vector<uint8_t> high_s{signature};
    {
        uint256 s;
        std::reverse_copy(signature.end() - 32, signature.end(), s.begin());
        const arith_uint256 order{UintToArith256(uint256S("fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141"))};
        const uint256 negative{ArithToUint256(order - UintToArith256(s))};
        std::reverse_copy(negative.begin(), negative.end(), high_s.end() - 32);
        high_s[0] = static_cast<uint8_t>(27 + (((high_s[0] - 27) & 7) ^ 1));
    }
    BOOST_TEST_MESSAGE("consent vector: high S twin=" << HexStr(high_s));
    other_encoding(high_s);
    high_s[0] += 8;
    other_encoding(high_s);

    // what is no signature of the key stays none
    std::vector<uint8_t> flipped{signature};
    flipped[0] = static_cast<uint8_t>(27 + ((flipped[0] - 27) ^ 4)); // the other compression: another key hash
    BOOST_CHECK(pqmn::IsCanonicalConsentSignature(flipped));
    BOOST_CHECK(!CMessageSigner::VerifyMessage(key_id, flipped, text, error));
    std::vector<uint8_t> short_one(64, 1);
    BOOST_CHECK(!pqmn::CanonicalizeConsentSignature(short_one));
    BOOST_CHECK(!pqmn::IsCanonicalConsentSignature(short_one));
}

BOOST_AUTO_TEST_CASE(a_seed_is_64_hex_characters)
{
    const std::string hex(64, 'a');
    const auto key{pqmn::SecretKeyFromHex(pqmn::Role::OPERATOR, hex)};
    BOOST_REQUIRE(key);
    BOOST_CHECK(key->PubKey() == pqmn::CSecretKey::FromSeed(pqmn::Role::OPERATOR, std::vector<uint8_t>(32, 0xaa))->PubKey());
    BOOST_CHECK(pqmn::SecretKeyFromHex(pqmn::Role::BLS24_OPERATOR, hex));
    BOOST_CHECK(!pqmn::SecretKeyFromHex(pqmn::Role::OPERATOR, hex.substr(1)));
    BOOST_CHECK(!pqmn::SecretKeyFromHex(pqmn::Role::OPERATOR, hex + "aa"));
    BOOST_CHECK(!pqmn::SecretKeyFromHex(pqmn::Role::OPERATOR, std::string(63, 'a') + "g"));
    BOOST_CHECK(!pqmn::SecretKeyFromHex(pqmn::Role::OPERATOR, "file:operator"));
    BOOST_CHECK(!pqmn::SecretKeyFromHex(static_cast<pqmn::Role>(0), hex));
}

BOOST_AUTO_TEST_CASE(a_lattice_key_update_is_checked_for_what_needs_no_masternode_list)
{
    const uint256 chain_id{uint256S("0a")};
    const uint256 pro_tx_hash{uint256S("0b")};
    const auto entry = [&](pqmn::Role role) {
        return pqmn::MakeKeyEntry(KeyFromByte(role, 6), chain_id, pqmn::Anchor::PROTX, pro_tx_hash);
    };
    const pqmn::CAuth owner_auth{pqmn::MakeAuth(KeyFromByte(pqmn::Role::OWNER, 6), uint256S("01"))};
    const pqmn::CAuth operator_auth{pqmn::MakeAuth(KeyFromByte(pqmn::Role::OPERATOR, 6), uint256S("01"))};
    const pqmn::CAuth voting_auth{pqmn::MakeAuth(KeyFromByte(pqmn::Role::VOTING, 6), uint256S("01"))};

    CProUpPqTx by_owner;
    by_owner.proTxHash = pro_tx_hash;
    by_owner.nAuth = CProUpPqTx::AUTH_PQ_OWNER;
    pqmn::CKeyEntry largest_bls24_entry;
    largest_bls24_entry.role = 4;
    largest_bls24_entry.pubKey.assign(pqmn::BLS24_PUBKEY_SIZE, 2);
    largest_bls24_entry.pop.assign(pqmn::BLS24_SIG_SIZE, 3);
    by_owner.keys = {entry(pqmn::Role::OWNER), entry(pqmn::Role::VOTING), entry(pqmn::Role::OPERATOR), largest_bls24_entry};
    by_owner.lockOp = static_cast<uint8_t>(pqmn::LockOp::SET);
    by_owner.scriptLock = P2PKH(1);
    by_owner.pqAuth = owner_auth;
    // An address is set with the consent of the collateral's key to it: this is the largest payload there is
    // (of the form of a signature: the header byte of a compressed key, and a low S)
    const auto consent_of_form = [](uint8_t header = 31) {
        std::vector<uint8_t> sig(CPubKey::COMPACT_SIGNATURE_SIZE, 1);
        sig[0] = header;
        return sig;
    };
    by_owner.vchCollateralSig = consent_of_form();
    BOOST_CHECK_EQUAL(TrivialReason(by_owner), "");
    BOOST_CHECK_EQUAL(Bytes(by_owner).size(), 20029U);
    BOOST_CHECK_LE(Bytes(by_owner).size(), MAX_TX_EXTRA_PAYLOAD_PQMN);
    // ... and the largest lattice section of a registration: four keys and the move of a collateral
    BOOST_CHECK_EQUAL(::GetSerializeSize(CProRegTx::PqSection{by_owner.keys, owner_auth}), MAX_PROREG_PQMN_SECTION);
    CProUpPqTx decoded;
    BOOST_CHECK(Decodes(Bytes(by_owner), decoded));
    BOOST_CHECK(decoded.keys == by_owner.keys && decoded.scriptLock == by_owner.scriptLock && decoded.pqAuth == by_owner.pqAuth);
    BOOST_CHECK(decoded.vchCollateralSig == by_owner.vchCollateralSig);
    {
        // the consent is part of what the owner's key signs
        CProUpPqTx other_consent{by_owner};
        other_consent.vchCollateralSig.assign(CPubKey::COMPACT_SIGNATURE_SIZE, 2);
        BOOST_CHECK(::SerializeSigHash(other_consent) != ::SerializeSigHash(by_owner));
    }
    const auto without_address = [](CProUpPqTx& ptx, uint8_t lock_op) {
        ptx.lockOp = lock_op;
        ptx.scriptLock.clear();
        ptx.vchCollateralSig.clear();
    };

    const auto with = [](CProUpPqTx ptx, const auto& change) {
        change(ptx);
        return TrivialReason(ptx);
    };
    BOOST_CHECK_EQUAL(with(by_owner, [](auto& p) { p.nVersion = 2; }), "bad-protx-version");
    BOOST_CHECK_EQUAL(with(by_owner, [&](auto& p) { p.keys.clear(); without_address(p, 0); }), "bad-protx-pq-empty");
    BOOST_CHECK_EQUAL(with(by_owner, [](auto& p) { std::swap(p.keys[0], p.keys[1]); }), "bad-protx-pq-key");
    BOOST_CHECK_EQUAL(with(by_owner, [](auto& p) { p.keys[3].pubKey.pop_back(); }), "bad-protx-pq-key");
    BOOST_CHECK_EQUAL(with(by_owner, [](auto& p) { p.lockOp = 3; }), "bad-protx-pq-withdrawal");
    BOOST_CHECK_EQUAL(with(by_owner, [&](auto& p) { without_address(p, 0); }), "");
    // there is no operation that removes an address
    BOOST_CHECK_EQUAL(with(by_owner, [&](auto& p) { without_address(p, 2); }), "bad-protx-pq-withdrawal");
    BOOST_CHECK_EQUAL(with(by_owner, [](auto& p) { p.scriptLock = CScript{} << OP_RETURN; }), "bad-protx-pq-withdrawal-address");
    BOOST_CHECK_EQUAL(with(by_owner, [](auto& p) { p.scriptLock.clear(); }), "bad-protx-pq-withdrawal-address");
    // a consent is a compact signature; it comes with every address that is set, and with nothing else
    for (const size_t size : {0U, 64U, 66U}) {
        BOOST_CHECK_EQUAL(with(by_owner, [&](auto& p) { p.vchCollateralSig.assign(size, 1); }),
                          "bad-protx-pq-withdrawal-consent");
    }
    BOOST_CHECK_EQUAL(with(by_owner, [&](auto& p) {
        without_address(p, 0);
        p.vchCollateralSig = consent_of_form();
    }), "bad-protx-pq-withdrawal-consent");
    // ... in one encoding: a header byte from 27 to 34, and S in the lower half of the order
    for (const uint8_t header : {27, 30, 31, 34}) {
        BOOST_CHECK_EQUAL(with(by_owner, [&](auto& p) { p.vchCollateralSig = consent_of_form(header); }), "");
    }
    for (const uint8_t header : {0, 7, 26, 35, 39, 255}) {
        BOOST_CHECK_EQUAL(with(by_owner, [&](auto& p) { p.vchCollateralSig = consent_of_form(header); }),
                          "bad-protx-pq-withdrawal-consent");
    }
    const auto with_s = [&](const std::string& s_hex) {
        std::vector<uint8_t> sig{consent_of_form()};
        const std::vector<uint8_t> s_bytes{ParseHex(s_hex)};
        std::copy(s_bytes.begin(), s_bytes.end(), sig.end() - 32);
        return with(by_owner, [&](auto& p) { p.vchCollateralSig = sig; });
    };
    BOOST_CHECK_EQUAL(with_s("7fffffffffffffffffffffffffffffff5d576e7357a4501ddfe92f46681b20a0"), "");
    BOOST_CHECK_EQUAL(with_s("7fffffffffffffffffffffffffffffff5d576e7357a4501ddfe92f46681b20a1"), "bad-protx-pq-withdrawal-consent");
    BOOST_CHECK_EQUAL(with_s("fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364140"), "bad-protx-pq-withdrawal-consent");
    BOOST_CHECK_EQUAL(with(by_owner, [](auto& p) { p.vchSig.assign(65, 1); }), "bad-protx-pq-auth");
    BOOST_CHECK_EQUAL(with(by_owner, [](auto& p) { p.pqAuth = {}; }), "bad-protx-pq-auth");
    BOOST_CHECK_EQUAL(with(by_owner, [&](auto& p) { p.pqAuth = voting_auth; }), "bad-protx-pq-auth");
    // (the owner's and the operator's keys are of one level: which key signed is a check against the
    // masternode's entry, not a trivial one)
    BOOST_CHECK_EQUAL(with(by_owner, [&](auto& p) { p.pqAuth = operator_auth; }), "");
    BOOST_CHECK_EQUAL(with(by_owner, [](auto& p) { p.nAuth = 0; }), "bad-protx-pq-auth");
    BOOST_CHECK_EQUAL(with(by_owner, [](auto& p) { p.nAuth = 4; }), "bad-protx-pq-auth");

    // The ECDSA owner key signs with a compact signature and with no lattice key
    CProUpPqTx bootstrap{by_owner};
    bootstrap.nAuth = CProUpPqTx::AUTH_ECDSA_OWNER;
    bootstrap.pqAuth = {};
    bootstrap.vchSig.assign(65, 1);
    BOOST_CHECK_EQUAL(TrivialReason(bootstrap), "");
    BOOST_CHECK_EQUAL(with(bootstrap, [](auto& p) { p.vchSig.assign(64, 1); }), "bad-protx-pq-auth");
    BOOST_CHECK_EQUAL(with(bootstrap, [&](auto& p) { p.pqAuth = owner_auth; }), "bad-protx-pq-auth");
    BOOST_CHECK_EQUAL(with(bootstrap, [&](auto& p) { without_address(p, 0); }), "");

    // The operator sets its own key and nothing else
    CProUpPqTx by_operator;
    by_operator.proTxHash = pro_tx_hash;
    by_operator.nAuth = CProUpPqTx::AUTH_OPERATOR;
    by_operator.keys = {entry(pqmn::Role::OPERATOR)};
    by_operator.vchSig.assign(96, 1);
    BOOST_CHECK_EQUAL(TrivialReason(by_operator), "");
    BOOST_CHECK_EQUAL(Bytes(by_operator).size(), 5436U);
    // with its BLS12-381 key alone: it sets keys only while it has none, so no key of its own signs
    BOOST_CHECK_EQUAL(with(by_operator, [&](auto& p) { p.pqAuth = operator_auth; }), "bad-protx-pq-auth");
    BOOST_CHECK_EQUAL(with(by_operator, [&](auto& p) { p.pqAuth = owner_auth; }), "bad-protx-pq-auth");
    pqmn::CKeyEntry bls24_entry;
    bls24_entry.role = 4;
    bls24_entry.pubKey.assign(pqmn::BLS24_PUBKEY_SIZE, 2);
    bls24_entry.pop.assign(pqmn::BLS24_SIG_SIZE, 3);
    BOOST_CHECK_EQUAL(with(by_operator, [&](auto& p) { p.keys = {entry(pqmn::Role::OPERATOR), bls24_entry}; }), "");
    BOOST_CHECK_EQUAL(with(by_operator, [&](auto& p) { p.keys = {bls24_entry}; }), "");
    BOOST_CHECK_EQUAL(with(by_operator, [&](auto& p) { p.keys = {bls24_entry, entry(pqmn::Role::OPERATOR)}; }), "bad-protx-pq-key");
    BOOST_CHECK_EQUAL(with(by_operator, [&](auto& p) { p.keys = {}; }), "bad-protx-pq-empty");
    BOOST_CHECK_EQUAL(with(by_operator, [&](auto& p) { p.keys = {entry(pqmn::Role::VOTING)}; }), "bad-protx-pq-auth");
    BOOST_CHECK_EQUAL(with(by_operator, [&](auto& p) { p.keys = {entry(pqmn::Role::VOTING), entry(pqmn::Role::OPERATOR)}; }), "bad-protx-pq-auth");
    BOOST_CHECK_EQUAL(with(by_operator, [&](auto& p) {
        p.lockOp = 1;
        p.scriptLock = P2PKH(1);
        p.vchCollateralSig = consent_of_form();
    }), "bad-protx-pq-auth");
    BOOST_CHECK_EQUAL(with(by_operator, [](auto& p) { p.vchSig.assign(65, 1); }), "bad-protx-pq-auth");

    // More than four keys is not read at all
    auto five_keys{Bytes(by_owner)};
    BOOST_REQUIRE_EQUAL(five_keys[35], 4);
    five_keys[35] = 5;
    BOOST_CHECK(!Decodes(five_keys, decoded));
}

BOOST_AUTO_TEST_CASE(the_operator_key_is_required_a_grace_after_its_block)
{
    BOOST_CHECK_EQUAL(pqmn::MnAuthRequiredHeight(1000, 0), 1000);
    BOOST_CHECK_EQUAL(pqmn::MnAuthRequiredHeight(1000, 576), 1576);
    // a grace that no chain lives to see is no height at all, and no overflow
    BOOST_CHECK_EQUAL(pqmn::MnAuthRequiredHeight(1000, std::numeric_limits<int32_t>::max()), std::numeric_limits<int32_t>::max());
}

BOOST_AUTO_TEST_CASE(a_spend_of_collaterals_pays_each_predefined_withdrawal_address_what_it_is_owed)
{
    const CScript d1{P2PKH(1)}, d2{P2PKH(2)}, elsewhere{P2PKH(9)};
    const CAmount regular{1000 * COIN}, evo{4000 * COIN};
    const auto unlocked{MakeMasternode(1, MnType::Regular, {})};
    const auto to_d1{MakeMasternode(2, MnType::Regular, d1)};
    const auto also_d1{MakeMasternode(3, MnType::Regular, d1)};
    const auto to_d2{MakeMasternode(4, MnType::Regular, d2)};
    const auto evo_d1{MakeMasternode(5, MnType::Evo, d1)};
    const int in_force_from{LOCK_SET_HEIGHT + Params().GetConsensus().pqmn.lockDelayBlocks};
    CDeterministicMNList list{uint256{}, in_force_from - 1, 0};
    for (const auto& dmn : {unlocked, to_d1, also_d1, to_d2, evo_d1}) list.AddMN(dmn);

    using Outputs = std::vector<std::pair<CScript, CAmount>>;
    const auto allowed = [&](const std::vector<CDeterministicMNCPtr>& spent, const Outputs& outputs) {
        TxValidationState state;
        const CTransaction tx{Spend(spent, outputs)};
        const bool ok{CheckCollateralLockSpends(tx, list, state)};
        BOOST_CHECK(ok || state.GetRejectReason() == "bad-collateral-withdrawal-address");
        BOOST_CHECK_EQUAL(SpendsLockedCollateral(tx, list), !spent.empty() && spent != std::vector{unlocked});
        return ok;
    };
    BOOST_CHECK(allowed({}, {{elsewhere, regular}}));
    BOOST_CHECK(allowed({unlocked}, {{elsewhere, regular}}));
    BOOST_CHECK(allowed({to_d1}, {{d1, regular}}));
    BOOST_CHECK(allowed({to_d1}, {{d1, regular + 1}, {elsewhere, 5}}));
    BOOST_CHECK(allowed({to_d1}, {{d1, regular - 1}, {elsewhere, 5}, {d1, 1}}));
    BOOST_CHECK(!allowed({to_d1}, {{d1, regular - 1}}));
    BOOST_CHECK(!allowed({to_d1}, {{elsewhere, regular}}));
    BOOST_CHECK(!allowed({to_d1}, {{d2, regular}}));
    BOOST_CHECK(!allowed({to_d1}, {}));
    BOOST_CHECK(allowed({to_d1, also_d1}, {{d1, 2 * regular}}));
    BOOST_CHECK(!allowed({to_d1, also_d1}, {{d1, 2 * regular - 1}}));
    BOOST_CHECK(allowed({to_d1, to_d2}, {{d1, regular}, {d2, regular}}));
    BOOST_CHECK(!allowed({to_d1, to_d2}, {{d1, 2 * regular}}));
    BOOST_CHECK(allowed({evo_d1}, {{d1, evo}}));
    BOOST_CHECK(!allowed({evo_d1}, {{d1, regular}}));
    BOOST_CHECK(allowed({to_d1, evo_d1, unlocked}, {{d1, regular + evo}}));
    // A script for the same key in another form is another destination
    BOOST_CHECK(!allowed({to_d1}, {{GetScriptForDestination(ScriptHash{d1}), regular}}));

    BOOST_CHECK(LockedCollateralFilterFor(list)(to_d1->collateralOutpoint));
    BOOST_CHECK(!LockedCollateralFilterFor(list)(unlocked->collateralOutpoint));
    BOOST_CHECK(!LockedCollateralFilterFor(list)(COutPoint{uint256{0xee}, 3}));

    // One block before the address is in force nothing binds a spend of the collateral, and an
    // InstantSend lock on one decides as on any other coin
    list.SetHeight(in_force_from - 2);
    TxValidationState state;
    const CTransaction early{Spend({to_d1, evo_d1}, {{elsewhere, regular + evo}})};
    BOOST_CHECK(CheckCollateralLockSpends(early, list, state));
    BOOST_CHECK(!SpendsLockedCollateral(early, list));
    BOOST_CHECK(!LockedCollateralFilterFor(list)(to_d1->collateralOutpoint));
}

BOOST_AUTO_TEST_CASE(withdrawal_scripts_key_sets_and_heights)
{
    CKey key;
    key.MakeNewKey(/*fCompressed=*/true);
    const CPubKey pubkey{key.GetPubKey()};
    BOOST_CHECK(pqmn::IsLockDestination(GetScriptForDestination(PKHash{pubkey})));
    BOOST_CHECK(pqmn::IsLockDestination(GetScriptForDestination(ScriptHash{CScript{} << OP_TRUE})));
    // A script that states its keys is no address to outlast a key
    BOOST_CHECK(!pqmn::IsLockDestination(GetScriptForRawPubKey(pubkey)));
    BOOST_CHECK(!pqmn::IsLockDestination(GetScriptForMultisig(1, {pubkey, pubkey})));
    BOOST_CHECK(!pqmn::IsLockDestination({}));
    BOOST_CHECK(!pqmn::IsLockDestination(CScript{} << OP_RETURN));
    BOOST_CHECK(!pqmn::IsLockDestination(CScript{} << OP_RETURN << std::vector<uint8_t>(20, 1)));
    BOOST_CHECK(!pqmn::IsLockDestination(CScript{} << OP_TRUE));
    // A post-quantum output is one only on a chain that knows such outputs
    const CScript pq_script{CScript{} << OP_2 << std::vector<uint8_t>(32, 0x11)};
    const bool pq_known{ArePQOutputsKnown()};
    SetPQOutputsKnown(false);
    BOOST_CHECK(!pqmn::IsLockDestination(pq_script));
    SetPQOutputsKnown(true);
    BOOST_CHECK(pqmn::IsLockDestination(pq_script));
    BOOST_CHECK(!pqmn::IsLockDestination(CScript{} << OP_2 << std::vector<uint8_t>(31, 0x11)));
    SetPQOutputsKnown(pq_known);

    pqmn::CMnState pq;
    BOOST_CHECK(pq.IsNull() && !pq.HasFullSet(false) && !pq.HasFullSet(true) && !pq.HasPqOperatorKey());
    pq.operatorKeyId = uint256S("01");
    BOOST_CHECK(!pq.HasFullSet(false) && pq.HasFullSet(true) && pq.HasPqOperatorKey());
    pq.ownerKeyId = uint256S("02");
    BOOST_CHECK(!pq.HasFullSet(false));
    pq.votingKeyId = uint256S("03");
    BOOST_CHECK(pq.HasFullSet(false));
    pq.operatorKeyId.SetNull();
    BOOST_CHECK(!pq.HasFullSet(false) && !pq.HasFullSet(true) && !pq.HasPqOperatorKey());
    // the operator's key on BLS24-509 is an operator key, and no part of the set the deadline asks for
    pq.bls24OperatorKey.assign(pqmn::BLS24_PUBKEY_SIZE, 7);
    BOOST_CHECK(pq.HasPqOperatorKey() && !pq.HasFullSet(true));
    pq.ClearOperatorKey();
    BOOST_CHECK(!pq.HasBls24OperatorKey() && !pq.HasPqOperatorKey());
    BOOST_CHECK(!pq.IsLocked() && !pq.IsLockInForceAt(1000000, 0));
    pq.scriptLock = P2PKH(1);
    pq.lockSetHeight = 100;
    BOOST_CHECK(pq.IsLocked() && !pq.IsNull());
    BOOST_CHECK(!pq.IsLockInForceAt(107, 8) && pq.IsLockInForceAt(108, 8) && pq.IsLockInForceAt(1000, 8));
    BOOST_CHECK(pq.IsLockInForceAt(100, 0));
    {
        // the stored state has the address and the height that set it together, or neither
        pqmn::CMnState decoded;
        DataStream stream{};
        stream << pq;
        stream >> decoded;
        BOOST_CHECK_EQUAL(decoded.lockSetHeight, 100);
        // Half the pair is written field by field: the state's own serialization never writes it
        const auto fields = [&](const CScript& script, int32_t height) {
            DataStream s{};
            s << pq.ownerKeyId << pq.votingKeyId << pq.operatorKeyId << script << pq.classicalAuthHeight
              << pq.operatorKeyHeight << pq.quorumExcluded << pq.bls24OperatorKey << height;
            return s;
        };
        DataStream whole{};
        whole << pq;
        const DataStream same{fields(pq.scriptLock, pq.lockSetHeight)};
        BOOST_CHECK(std::ranges::equal(same, whole));
        // ... and a height that set an address is one of a block
        for (DataStream bad : {fields(pq.scriptLock, -1), fields(CScript{}, pq.lockSetHeight), fields(pq.scriptLock, -2),
                               fields(CScript{}, -2)}) {
            pqmn::CMnState refused;
            BOOST_CHECK_THROW(bad >> refused, std::ios_base::failure);
        }
        DataStream at_zero{fields(pq.scriptLock, 0)};
        pqmn::CMnState taken;
        at_zero >> taken;
        BOOST_CHECK_EQUAL(taken.lockSetHeight, 0);
    }

    // The owner's and the operator's lattice keys are of one level, so one seed makes the same key,
    // with one identifier, for both roles; a state that has it in both is what the rules refuse
    const pqmn::CSecretKey as_owner{KeyFromByte(pqmn::Role::OWNER, 9)};
    BOOST_CHECK(as_owner.GetKeyId() == KeyFromByte(pqmn::Role::OPERATOR, 9).GetKeyId());
    pqmn::CMnState reused;
    BOOST_CHECK(!reused.OwnerKeyIsOperatorKey());
    BOOST_CHECK(reused.SetKeyId(pqmn::Role::OPERATOR, as_owner.GetKeyId(), 1) && !reused.OwnerKeyIsOperatorKey());
    BOOST_CHECK(reused.SetKeyId(pqmn::Role::VOTING, as_owner.GetKeyId(), 1) && !reused.OwnerKeyIsOperatorKey());
    BOOST_CHECK(reused.SetKeyId(pqmn::Role::OWNER, as_owner.GetKeyId(), 1) && reused.OwnerKeyIsOperatorKey());
    reused.ClearOperatorKey();
    BOOST_CHECK(!reused.OwnerKeyIsOperatorKey());
    BOOST_CHECK(reused.SetKeyId(pqmn::Role::OPERATOR, uint256S("01"), 1) && !reused.OwnerKeyIsOperatorKey());
}

BOOST_AUTO_TEST_CASE(a_transaction_costs_the_key_checks_its_payload_asks_for)
{
    const auto entry = [](pqmn::Role role) {
        pqmn::CKeyEntry key;
        key.role = static_cast<uint8_t>(role);
        return key;
    };
    const auto auth = [](pqmn::Role role) {
        pqmn::CAuth signed_by;
        signed_by.pubKey.resize(*pqmn::RolePubKeySize(role));
        signed_by.sig.resize(*pqmn::RoleSigSize(role));
        return signed_by;
    };
    const auto cost_of = [](uint16_t type, const auto& payload) {
        CMutableTransaction tx;
        tx.nVersion = 3;
        tx.nType = type;
        SetTxPayload(tx, payload);
        return PqKeyCheckCost(CTransaction{tx});
    };
    // a type 19 of every role, signed by the owner's lattice key: each proof and the signature
    CProUpPqTx update;
    update.nAuth = CProUpPqTx::AUTH_PQ_OWNER;
    update.keys = {entry(pqmn::Role::OWNER), entry(pqmn::Role::VOTING), entry(pqmn::Role::OPERATOR),
                   entry(pqmn::Role::BLS24_OPERATOR)};
    update.pqAuth = auth(pqmn::Role::OWNER);
    BOOST_CHECK_EQUAL(cost_of(TRANSACTION_PROVIDER_UPDATE_PQ, update),
                      2 * pqmn::KEY_CHECK_COST_ML_DSA_65 + pqmn::KEY_CHECK_COST_ML_DSA_44 +
                          pqmn::KEY_CHECK_COST_ML_DSA_65 + pqmn::KEY_CHECK_COST_BLS24_POP);
    // ... an entry of no known role at the highest weight, a signature by the size of its key
    update.keys = {entry(static_cast<pqmn::Role>(9))};
    update.pqAuth = auth(pqmn::Role::OPERATOR);
    BOOST_CHECK_EQUAL(cost_of(TRANSACTION_PROVIDER_UPDATE_PQ, update),
                      pqmn::KEY_CHECK_COST_BLS24_POP + pqmn::KEY_CHECK_COST_ML_DSA_65);
    update.keys.clear();
    update.pqAuth.pubKey.resize(7);
    BOOST_CHECK_EQUAL(cost_of(TRANSACTION_PROVIDER_UPDATE_PQ, update), pqmn::KEY_CHECK_COST_ML_DSA_65);
    // an update of the registrar by the owner's lattice key, and one without a lattice signature
    CProUpRegTx registrar;
    registrar.pqAuth = auth(pqmn::Role::OWNER);
    BOOST_CHECK_EQUAL(cost_of(TRANSACTION_PROVIDER_UPDATE_REGISTRAR, registrar), pqmn::KEY_CHECK_COST_ML_DSA_65);
    registrar.pqAuth = {};
    BOOST_CHECK_EQUAL(cost_of(TRANSACTION_PROVIDER_UPDATE_REGISTRAR, registrar), 0);
    // nothing else costs anything
    BOOST_CHECK_EQUAL(PqKeyCheckCost(CTransaction{CMutableTransaction{}}), 0);
    // the budget is 100 proofs of BLS24-509 keys
    BOOST_CHECK_EQUAL(pqmn::MAX_BLOCK_KEY_CHECK_COST, 100 * pqmn::KEY_CHECK_COST_BLS24_POP);
}

BOOST_AUTO_TEST_CASE(the_heights_of_the_rules_follow_from_pqai_and_the_chain)
{
    // pqai can activate on devnets and regtest only, until its dates are set
    for (const ChainType chain : {ChainType::MAIN, ChainType::TESTNET}) {
        BOOST_CHECK(!CreateChainParams(ArgsManager{}, chain)->GetConsensus().PqmnCanActivate());
    }
    const auto regtest{CreateChainParams(ArgsManager{}, ChainType::REGTEST)};
    const Consensus::Params& consensus{regtest->GetConsensus()};
    BOOST_CHECK(consensus.PqmnCanActivate());

    // On mainnet the longest life is that of the 400-member quorums: 576 blocks a cycle,
    // signingActiveQuorumCount of them in use and two to spare
    const auto main{CreateChainParams(ArgsManager{}, ChainType::MAIN)};
    BOOST_CHECK_EQUAL(main->GetConsensus().PqmnQuorumLifeBlocks(), 3456);
    BOOST_CHECK_EQUAL(CreateChainParams(ArgsManager{}, ChainType::TESTNET)->GetConsensus().PqmnQuorumLifeBlocks(), 3456);
    BOOST_CHECK_EQUAL(main->GetConsensus().pqmn.deadlineDelayBlocks, 24192);
    BOOST_CHECK_EQUAL(main->GetConsensus().pqmn.lockDelayBlocks, 576);
    BOOST_CHECK_EQUAL(main->GetConsensus().pqmn.mnauthGraceBlocks, 576);

    // Regtest: the deadline 1,000 blocks after the activation, the selection one quorum life before it
    BOOST_CHECK_EQUAL(consensus.PqmnQuorumLifeBlocks(), 144);
    const Consensus::PqmnSchedule schedule{consensus.PqmnScheduleFrom(300)};
    BOOST_CHECK_EQUAL(schedule.activation, 300);
    BOOST_CHECK_EQUAL(schedule.deadline, 1300);
    BOOST_CHECK_EQUAL(schedule.selection, 1300 - 144);
    BOOST_CHECK(!schedule.KeysRequiredAt(1155) && schedule.KeysRequiredAt(1156));
    BOOST_CHECK(!schedule.IsDeadline(1299) && schedule.IsDeadline(1300) && !schedule.IsDeadline(1301));
    BOOST_CHECK(!schedule.DeadlinePassedAt(1299) && schedule.DeadlinePassedAt(1300) && schedule.DeadlinePassedAt(1301));
}

BOOST_AUTO_TEST_CASE(votes_with_lattice_signatures_are_read_only_where_masternodes_can_have_lattice_keys)
{
    for (const size_t size : {size_t{64}, size_t{65}, size_t{96}, size_t{97}, size_t{2419}, size_t{2420}, size_t{2421},
                              size_t{3404}, size_t{3405}, size_t{3406}}) {
        CGovernanceVote vote{COutPoint{uint256S("01"), 1}, uint256S("02"), VOTE_SIGNAL_FUNDING, VOTE_OUTCOME_YES};
        vote.SetSignature(std::vector<uint8_t>(size, 1));
        DataStream bytes{};
        bytes << GOVERNANCE_NETWORK(vote);
        const auto reads = [&](const GovernanceSerParams& params) {
            DataStream copy{bytes};
            CGovernanceVote decoded;
            try {
                copy >> params(decoded);
                return true;
            } catch (const std::ios_base::failure&) {
                return false;
            }
        };
        const bool classical{size == 65 || size == 96};
        const bool lattice{size == 2420 || size == 3405};
        BOOST_CHECK_EQUAL(reads(GOVERNANCE_NETWORK), classical);
        BOOST_CHECK_EQUAL(reads(GOVERNANCE_NETWORK_LATTICE), classical || lattice);
    }
}

BOOST_AUTO_TEST_SUITE_END()
