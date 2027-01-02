// Copyright (c) 2018-2025 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <test/util/setup_common.h>

#include <addresstype.h>
#include <bls/bls.h>
#include <bls/scheme.h>
#include <consensus/amount.h>
#include <evo/deterministicmns.h>
#include <evo/dmn_types.h>
#include <evo/dmnstate.h>
#include <evo/netinfo.h>
#include <evo/providertx.h>
#include <evo/simplifiedmns.h>
#include <evo/smldiff.h>
#include <evo/types.h>
#include <node/protocol_version.h>
#include <pqmn/keys.h>
#include <primitives/transaction.h>
#include <protocol_ser_params.h>
#include <pubkey.h>
#include <script/script.h>
#include <span.h>
#include <streams.h>
#include <tinyformat.h>
#include <uint256.h>
#include <univalue.h>
#include <util/strencodings.h>

#include <boost/test/unit_test.hpp>

#include <functional>
#include <ios>
#include <memory>
#include <numeric>
#include <stddef.h>
#include <stdint.h>
#include <string>
#include <tuple>
#include <utility>
#include <vector>

BOOST_FIXTURE_TEST_SUITE(evo_simplifiedmns_tests, RegTestingSetup)

BOOST_AUTO_TEST_CASE(simplifiedmns_merkleroots)
{
    // Historical merkle root for legacy-encoded entries.
    std::vector<std::unique_ptr<CSimplifiedMNListEntry>> entries;
    for (size_t i = 1; i < 16; i++) {
        CSimplifiedMNListEntry smle;
        smle.nVersion = ProTxVersion::LegacyBLS;
        smle.netInfo = NetInfoInterface::MakeNetInfo(smle.nVersion);
        smle.proRegTxHash.SetHexDeprecated(strprintf("%064x", i));
        smle.confirmedHash.SetHexDeprecated(strprintf("%064x", i));

        BOOST_CHECK_EQUAL(smle.netInfo->AddEntry(NetInfoPurpose::CORE_P2P, strprintf("%d.%d.%d.%d:%d", 0, 0, 0, i, i)),
                          NetInfoStatus::Success);

        std::vector<unsigned char> vecBytes{static_cast<unsigned char>(i)};
        vecBytes.resize(CBLSSecretKey::SerSize);

        smle.pubKeyOperator.Set(CBLSSecretKey(vecBytes).GetPublicKey());
        smle.keyIDVoting.SetHexDeprecated(strprintf("%040x", i));
        smle.isValid = true;

        entries.emplace_back(std::make_unique<CSimplifiedMNListEntry>(smle));
    }

    std::vector<std::string> expectedHashes = {
        "3a1010e28226558560e5296bcee6bf0b9b963b73a1514f5aa2885e270f6b90c1",
        "85d3d93b28689128daf3a41d706ae5002f447b9b6372776f0ca9d53b31146884",
        "8930eee6bd2e7971a7090edfb79f74c00a12280e59adfc2cc99d406a01e368f9",
        "dc2e69caa0ef97e8f5cf40a9530641bd4933dd8c9ad533054537728f7e5f58c2",
        "3e4a0e0a0d2ed397fa27221de3047de21f50d17d0ba43738cbdb9fee96c7cb46",
        "eb18476a1496e1cb912b1d4dd93314b78c6a679d83cae8e144a717b967dc4b8c",
        "6c0d01fa40ac11d7b523facd2bf5632c83f7e4df3f60fd1b364ea90f6c852156",
        "c9e3e69d54e6e95b280ae102593fe114cf4620fa89dd88da1a146ada08815d68",
        "1023f67f735e8e9403d5f083e7a17489619b1790feac4f6b133e9dda15999ae6",
        "5d5fc77944f7c72df236a5baf460c7b9a947144d54d0953521f1494c8a2f7aaa",
        "ac7db66820de3c7506f8c6415fd352e36ac5f27c6adbdfb74de3e109d0d277df",
        "cbc25ca965d0fa69a1fdc1d796b8ee2726a0e2137414e92fb9541630e3189901",
        "ac9934c4049ae952d41fb38e7e9659a558a5ce748bdb7fb613741598d1b16a27",
        "a61177eb14450bb8c56e5f0547035e0f3a70fe46f36901351cc568b2e48e29d0",
        "67798d40a2196f446114c68d86445fe088750515a96eb65392c6bcfac8f3be9b"
    };
    std::vector<std::string> calculatedHashes;
    calculatedHashes.reserve(entries.size());

    for (auto& smle : entries) {
        calculatedHashes.emplace_back(smle->CalcHash().ToString());
        //printf("\"%s\",\n", calculatedHashes.back().c_str());
    }

    BOOST_CHECK(expectedHashes == calculatedHashes);

    CSimplifiedMNList sml{std::move(entries)};

    std::string expectedMerkleRoot = "0bae2176078cf42fa3e1fda761d4255d1c1c54777c6a793d0ab2b07c85ed4022";
    std::string calculatedMerkleRoot = sml.CalcMerkleRoot(nullptr).ToString();
    //printf("merkleRoot=\"%s\",\n", calculatedMerkleRoot.c_str());

    BOOST_CHECK(expectedMerkleRoot == calculatedMerkleRoot);
}

BOOST_AUTO_TEST_CASE(simplifiedmns_extended_diff_share_reward)
{
    auto make_keyid = [](uint8_t i) {
        CKeyID ret;
        ret.SetHexDeprecated(strprintf("%040x", i));
        return ret;
    };
    auto make_p2pkh = [&](uint8_t i) { return GetScriptForDestination(PKHash(make_keyid(i))); };

    auto state = std::make_shared<CDeterministicMNState>();
    state->nVersion = ProTxVersion::ExtAddr;
    state->confirmedHash.SetHexDeprecated(strprintf("%064x", 1));
    state->netInfo = NetInfoInterface::MakeNetInfo(state->nVersion);
    BOOST_CHECK_EQUAL(state->netInfo->AddEntry(NetInfoPurpose::CORE_P2P, "1.1.1.1:9999"), NetInfoStatus::Success);
    std::vector<unsigned char> vecBytes{1};
    vecBytes.resize(CBLSSecretKey::SerSize);
    state->pubKeyOperator.Set(CBLSSecretKey(vecBytes).GetPublicKey());
    state->keyIDVoting = make_keyid(2);
    state->shares = CollateralShares{CCollateralShare(600 * COIN, make_p2pkh(3), CScript(), make_keyid(4)),
                                     CCollateralShare(400 * COIN, make_p2pkh(5), CScript(), make_keyid(6))};

    auto dmn = std::make_shared<CDeterministicMN>(/*_internalId=*/1, MnType::Regular);
    dmn->proTxHash.SetHexDeprecated(strprintf("%064x", 7));
    dmn->collateralOutpoint = COutPoint(Txid::FromUint256(uint256::ONE), 0);
    dmn->pdmnState = state;

    CDeterministicMNList from(uint256::ONE, /*_height=*/1, /*_totalRegisteredCount=*/1);
    from.AddMN(dmn);

    // Same list except one share's reward script changed, as a ProUpShareTx would do
    auto newState = std::make_shared<CDeterministicMNState>(*state);
    newState->shares[1].scriptReward = make_p2pkh(8);
    CDeterministicMNList to(from);
    to.UpdateMN(dmn->proTxHash, newState);

    // The consensus SML leaf must not be affected by share data
    BOOST_CHECK(from.GetMN(dmn->proTxHash)->to_sml_entry().CalcHash() ==
                to.GetMN(dmn->proTxHash)->to_sml_entry().CalcHash());

    // A non-extended diff sees no change, but an extended diff must carry the updated entry
    BOOST_CHECK(BuildSimplifiedDiff(from, to, /*extended=*/false).mnList.empty());
    const auto extDiff = BuildSimplifiedDiff(from, to, /*extended=*/true);
    BOOST_REQUIRE_EQUAL(extDiff.mnList.size(), 1U);
    BOOST_CHECK(extDiff.mnList[0].proRegTxHash == dmn->proTxHash);
    BOOST_CHECK(extDiff.mnList[0].shares == newState->shares);
}

BOOST_AUTO_TEST_CASE(simplifiedmns_json_operator_key)
{
    std::vector<unsigned char> secret(CBLSSecretKey::SerSize);
    secret.front() = 1;
    const CBLSPublicKey key{CBLSSecretKey(secret).GetPublicKey()};

    CSimplifiedMNListEntry entry;
    for (const auto version : {ProTxVersion::LegacyBLS, ProTxVersion::BasicBLS}) {
        entry.nVersion = version;
        entry.netInfo = NetInfoInterface::MakeNetInfo(version);
        const auto printed_key = [&] { return entry.ToJson()["pubKeyOperator"].get_str(); };

        entry.pubKeyOperator = CBLSLazyPublicKey();
        BOOST_CHECK_EQUAL(printed_key(), CBLSPublicKey().ToString(entry.OperatorKeyScheme()));

        entry.pubKeyOperator.Set(key);
        BOOST_CHECK_EQUAL(printed_key(), key.ToString(entry.OperatorKeyScheme()));

        for (const auto stored_scheme : {BLSScheme::Legacy, BLSScheme::Basic}) {
            DataStream stored{};
            entry.pubKeyOperator.Serialize(stored, stored_scheme);
            entry.pubKeyOperator.Unserialize(stored, stored_scheme);
            BOOST_CHECK_EQUAL(printed_key(), key.ToString(entry.OperatorKeyScheme()));
        }
    }
}

BOOST_AUTO_TEST_CASE(simplifiedmns_post_quantum_key_identifiers)
{
    const auto repeated = [](uint8_t byte) { return uint256{std::vector<uint8_t>(32, byte)}; };
    const auto ascending = [](uint8_t first) {
        uint256 ret;
        std::iota(ret.begin(), ret.end(), first);
        return ret;
    };
    CSimplifiedMNListEntry entry;
    entry.nVersion = ProTxVersion::BasicBLS;
    entry.proRegTxHash = ascending(0x01);
    entry.confirmedHash = ascending(0x21);
    entry.netInfo = NetInfoInterface::MakeNetInfo(entry.nVersion);
    BOOST_REQUIRE_EQUAL(entry.netInfo->AddEntry(NetInfoPurpose::CORE_P2P, "1.2.3.4:9999"), NetInfoStatus::Success);
    DataStream operator_key{std::vector<uint8_t>(CBLSPublicKey::SerSize, 0x44)};
    entry.pubKeyOperator.Unserialize(operator_key, BLSScheme::Basic);
    entry.keyIDVoting = CKeyID{uint160{std::vector<uint8_t>(20, 0x33)}};
    entry.isValid = true;
    const CSimplifiedMNListEntry plain{entry};

    const auto encode = [](const CSimplifiedMNListEntry& e, int version) {
        DataStream ds{};
        ds << ProtocolSerParams::Network(version)(e);
        return ds;
    };
    const auto decode = [](DataStream ds) {
        CSimplifiedMNListEntry e;
        ds >> ProtocolSerParams::Network(PROTOCOL_VERSION)(e);
        BOOST_CHECK(ds.empty());
        return e;
    };
    const auto plain_bytes{encode(plain, PROTOCOL_VERSION)};
    CSimplifiedMNListEntry reused;

    // The hashes are the vectors of dashpay/dips#200
    for (const auto& [voting, oper, size, hash] : {
             std::tuple{false, false, 0, "13d12fb61206e757579aea044638f1b5456202f0abb1634d54d144fcda69c18c"},
             std::tuple{true, false, 33, "78c90056bdc1619edb14d70537d19de51ad93a7c2fa9b82b8bc4a95e8ab596ee"},
             std::tuple{false, true, 33, "55f27654f85ebbc3ebae1946ec4888c09e19d8cd4adefa4d8ffe95b8aee6fb5c"},
             std::tuple{true, true, 65, "4c23383d0a0e4b11f6dcf4983ca764a4c03fe7d7fd8d05123cd55524e401334f"},
         }) {
        entry.votingKeyId = voting ? repeated(0x55) : uint256{};
        entry.operatorKeyId = oper ? repeated(0x66) : uint256{};
        BOOST_CHECK_EQUAL(HexStr(entry.CalcHash()), hash);
        BOOST_CHECK_EQUAL(entry == plain, !voting && !oper);

        const auto bytes{encode(entry, PROTOCOL_VERSION)};
        BOOST_CHECK_EQUAL(bytes.size(), plain_bytes.size() + size);
        const auto decoded{decode(bytes)};
        BOOST_CHECK(decoded == entry);
        BOOST_CHECK_EQUAL(decoded.nVersion, ProTxVersion::BasicBLS);
        BOOST_CHECK(decoded.CalcHash() == entry.CalcHash());
        // Nothing stays of what was read before
        for (const auto& next : {bytes, plain_bytes, bytes}) {
            DataStream ds{next};
            ds >> ProtocolSerParams::Network(PROTOCOL_VERSION)(reused);
            BOOST_CHECK_EQUAL(HexStr(encode(reused, PROTOCOL_VERSION)), HexStr(next));
        }
        // An older peer gets the entry that it knows
        BOOST_CHECK_EQUAL(HexStr(encode(entry, SMNLE_PQ_KEYS_PROTO_VERSION - 1)), HexStr(plain_bytes));

        const UniValue json{entry.ToJson()};
        BOOST_CHECK_EQUAL(json.exists("votingKeyId"), voting);
        BOOST_CHECK_EQUAL(json.exists("operatorKeyId"), oper);
    }

    // No field, a field that is not known, and an identifier that says there is no key
    for (const auto& [ext_flags, fields] : {std::pair{0x00, 0}, std::pair{0x01, 32}, std::pair{0x08, 32}, std::pair{0x02, 32}}) {
        DataStream malformed{};
        malformed << uint16_t{ProTxVersion::BasicBLS | CSimplifiedMNListEntry::EXTENDED_VERSION_FLAG};
        malformed.write(MakeByteSpan(plain_bytes).subspan(2));
        malformed << static_cast<uint8_t>(ext_flags);
        malformed.write(MakeByteSpan(std::vector<uint8_t>(fields, 0)));
        CSimplifiedMNListEntry e;
        BOOST_CHECK_THROW(malformed >> ProtocolSerParams::Network(PROTOCOL_VERSION)(e), std::ios_base::failure);
    }
}

BOOST_AUTO_TEST_CASE(simplifiedmns_change_with_a_post_quantum_key)
{
    auto state{std::make_shared<CDeterministicMNState>()};
    state->nVersion = ProTxVersion::ExtAddr;
    state->netInfo = NetInfoInterface::MakeNetInfo(state->nVersion);
    BOOST_REQUIRE_EQUAL(state->netInfo->AddEntry(NetInfoPurpose::CORE_P2P, "1.1.1.1:9999"), NetInfoStatus::Success);
    state->keyIDOwner = CKeyID{uint160{std::vector<uint8_t>(20, 0x11)}};
    std::vector<unsigned char> secret{1};
    secret.resize(CBLSSecretKey::SerSize);
    state->pubKeyOperator.Set(CBLSSecretKey(secret).GetPublicKey());
    auto dmn{std::make_shared<CDeterministicMN>(/*_internalId=*/1, MnType::Regular)};
    dmn->proTxHash = uint256::ONE;
    dmn->collateralOutpoint = COutPoint(Txid::FromUint256(uint256::ONE), 0);
    dmn->pdmnState = state;
    CDeterministicMNList before(uint256::ONE, /*_height=*/1, /*_totalRegisteredCount=*/1);
    before.AddMN(dmn);
    const auto list_before{before.to_sml()};

    const auto after_change = [&](const std::function<void(pqmn::MnPqState&)>& change) {
        auto new_state{std::make_shared<CDeterministicMNState>(*state)};
        change(new_state->pq);
        CDeterministicMNList after{before};
        after.UpdateMN(dmn->proTxHash, new_state);
        const auto diff{BuildSimplifiedDiff(before, after, /*extended=*/false)};
        const bool is_changed{!(*after.to_sml() == *list_before)};
        BOOST_CHECK_EQUAL(diff.mnList.size(), is_changed ? 1U : 0U);
        BOOST_CHECK_EQUAL(after.to_sml()->CalcMerkleRoot() != list_before->CalcMerkleRoot(), is_changed);
        if (is_changed) {
            BOOST_CHECK(diff.mnList.at(0).votingKeyId == new_state->pq.votingKeyId);
            BOOST_CHECK(diff.mnList.at(0).operatorKeyId == new_state->pq.operatorKeyId);
        }
        return is_changed;
    };
    BOOST_CHECK(after_change([](auto& pq) { pq.votingKeyId = uint256::ONE; }));
    BOOST_CHECK(after_change([](auto& pq) { pq.operatorKeyId = uint256::ONE; }));
    // The owner's key is not for light clients, like its ECDSA key
    BOOST_CHECK(!after_change([](auto& pq) { pq.ownerKeyId = uint256::ONE; }));
}
BOOST_AUTO_TEST_SUITE_END()
