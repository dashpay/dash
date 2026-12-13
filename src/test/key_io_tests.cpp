// Copyright (c) 2011-2022 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <test/data/key_io_invalid.json.h>
#include <test/data/key_io_valid.json.h>

#include <bech32.h>
#include <chainparams.h>
#include <key.h>
#include <key_io.h>
#include <script/script.h>
#include <test/util/json.h>
#include <test/util/setup_common.h>
#include <util/chaintype.h>
#include <util/strencodings.h>

#include <boost/test/unit_test.hpp>

#include <univalue.h>

BOOST_FIXTURE_TEST_SUITE(key_io_tests, BasicTestingSetup)

// Goal: check that parsed keys match test payload
BOOST_AUTO_TEST_CASE(key_io_valid_parse)
{
    UniValue tests = read_json(json_tests::key_io_valid);
    CKey privkey;
    CTxDestination destination;
    SelectParams(ChainType::MAIN);

    for (unsigned int idx = 0; idx < tests.size(); idx++) {
        const UniValue& test = tests[idx];
        std::string strTest = test.write();
        if (test.size() < 3) { // Allow for extra stuff (useful for comments)
            BOOST_ERROR("Bad test: " << strTest);
            continue;
        }
        std::string exp_base58string = test[0].get_str();
        const std::vector<std::byte> exp_payload{ParseHex<std::byte>(test[1].get_str())};
        const UniValue &metadata = test[2].get_obj();
        bool isPrivkey = metadata.find_value("isPrivkey").get_bool();
        SelectParams(ChainTypeFromString(metadata.find_value("chain").get_str()).value());
        bool try_case_flip = metadata.find_value("tryCaseFlip").isNull() ? false : metadata.find_value("tryCaseFlip").get_bool();
        if (isPrivkey) {
            bool isCompressed = metadata.find_value("isCompressed").get_bool();
            // Must be valid private key
            privkey = DecodeSecret(exp_base58string);
            BOOST_CHECK_MESSAGE(privkey.IsValid(), "!IsValid:" + strTest);
            BOOST_CHECK_MESSAGE(privkey.IsCompressed() == isCompressed, "compressed mismatch:" + strTest);
            BOOST_CHECK_MESSAGE(Span{privkey} == Span{exp_payload}, "key mismatch:" + strTest);

            // Private key must be invalid public key
            destination = DecodeDestination(exp_base58string);
            BOOST_CHECK_MESSAGE(!IsValidDestination(destination), "IsValid privkey as pubkey:" + strTest);
        } else {
            // Must be valid public key
            destination = DecodeDestination(exp_base58string);
            CScript script = GetScriptForDestination(destination);
            BOOST_CHECK_MESSAGE(IsValidDestination(destination), "!IsValid:" + strTest);
            BOOST_CHECK_EQUAL(HexStr(script), HexStr(exp_payload));

            // Try flipped case version
            for (char& c : exp_base58string) {
                if (c >= 'a' && c <= 'z') {
                    c = (c - 'a') + 'A';
                } else if (c >= 'A' && c <= 'Z') {
                    c = (c - 'A') + 'a';
                }
            }
            destination = DecodeDestination(exp_base58string);
            BOOST_CHECK_MESSAGE(IsValidDestination(destination) == try_case_flip, "!IsValid case flipped:" + strTest);
            if (IsValidDestination(destination)) {
                script = GetScriptForDestination(destination);
                BOOST_CHECK_EQUAL(HexStr(script), HexStr(exp_payload));
            }

            // Public key must be invalid private key
            privkey = DecodeSecret(exp_base58string);
            BOOST_CHECK_MESSAGE(!privkey.IsValid(), "IsValid pubkey as privkey:" + strTest);
        }
    }
}

// Goal: check that generated keys match test vectors
BOOST_AUTO_TEST_CASE(key_io_valid_gen)
{
    UniValue tests = read_json(json_tests::key_io_valid);

    for (unsigned int idx = 0; idx < tests.size(); idx++) {
        const UniValue& test = tests[idx];
        std::string strTest = test.write();
        if (test.size() < 3) // Allow for extra stuff (useful for comments)
        {
            BOOST_ERROR("Bad test: " << strTest);
            continue;
        }
        std::string exp_base58string = test[0].get_str();
        std::vector<unsigned char> exp_payload = ParseHex(test[1].get_str());
        const UniValue &metadata = test[2].get_obj();
        bool isPrivkey = metadata.find_value("isPrivkey").get_bool();
        SelectParams(ChainTypeFromString(metadata.find_value("chain").get_str()).value());
        if (isPrivkey) {
            bool isCompressed = metadata.find_value("isCompressed").get_bool();
            CKey key;
            key.Set(exp_payload.begin(), exp_payload.end(), isCompressed);
            assert(key.IsValid());
            BOOST_CHECK_MESSAGE(EncodeSecret(key) == exp_base58string, "result mismatch: " + strTest);
        } else {
            CTxDestination dest;
            CScript exp_script(exp_payload.begin(), exp_payload.end());
            BOOST_CHECK(ExtractDestination(exp_script, dest));
            std::string address = EncodeDestination(dest);

            BOOST_CHECK_EQUAL(address, exp_base58string);
        }
    }

    SelectParams(ChainType::MAIN);
}


// Goal: check that base58 parsing code is robust against a variety of corrupted data
BOOST_AUTO_TEST_CASE(key_io_invalid)
{
    UniValue tests = read_json(json_tests::key_io_invalid); // Negative testcases
    CKey privkey;
    CTxDestination destination;

    for (unsigned int idx = 0; idx < tests.size(); idx++) {
        const UniValue& test = tests[idx];
        std::string strTest = test.write();
        if (test.size() < 1) // Allow for extra stuff (useful for comments)
        {
            BOOST_ERROR("Bad test: " << strTest);
            continue;
        }
        std::string exp_base58string = test[0].get_str();

        // must be invalid as public and as private key
        for (const auto& chain : {ChainType::MAIN, ChainType::TESTNET, ChainType::REGTEST}) {
            SelectParams(chain);
            destination = DecodeDestination(exp_base58string);
            BOOST_CHECK_MESSAGE(!IsValidDestination(destination), "IsValid pubkey in mainnet:" + strTest);
            privkey = DecodeSecret(exp_base58string);
            BOOST_CHECK_MESSAGE(!privkey.IsValid(), "IsValid privkey in mainnet:" + strTest);
        }
    }
}

// DIP-18: Dash Platform bech32m address encoding.
BOOST_AUTO_TEST_CASE(dip18_platform_roundtrip)
{
    struct Sample {
        std::string hash_hex;
        std::string address;
        ChainType chain;
        bool is_p2sh;
    };
    // Samples from DIP-0018 (Test Vectors section).
    const Sample samples[] = {
        {"f7da0a2b5cbd4ff6bb2c4d89b67d2f3ffeec0525", "dash1krma5z3ttj75la4m93xcndna9ullamq9y5e9n5rs",  ChainType::MAIN, false},
        {"a5ff0046217fd1c7d238e3e146cc5bfd90832a7e", "dash1kzjl7qzxy9lar37j8r37z3kvt07epqe20ckxfezw",  ChainType::MAIN, false},
        {"6d92674fd64472a3dfcfc3ebcfed7382bf699d7b", "dash1kpkeye606ez89g7lelp7hnldwwpt76va0v3j6x28",  ChainType::MAIN, false},
        {"f7da0a2b5cbd4ff6bb2c4d89b67d2f3ffeec0525", "tdash1krma5z3ttj75la4m93xcndna9ullamq9y5fzq2j7", ChainType::TESTNET, false},
        {"a5ff0046217fd1c7d238e3e146cc5bfd90832a7e", "tdash1kzjl7qzxy9lar37j8r37z3kvt07epqe20cxp68nq", ChainType::TESTNET, false},
        {"6d92674fd64472a3dfcfc3ebcfed7382bf699d7b", "tdash1kpkeye606ez89g7lelp7hnldwwpt76va0vp4fcmf", ChainType::TESTNET, false},
        {"43fa183cf3fb6e9e7dc62b692aeb4fc8d8045636", "dash1sppl5xpu70aka8nacc4kj2htflydspzkxch4cad6",  ChainType::MAIN, true},
        {"43fa183cf3fb6e9e7dc62b692aeb4fc8d8045636", "tdash1sppl5xpu70aka8nacc4kj2htflydspzkxc8jtru5", ChainType::TESTNET, true},
    };
    for (const auto& s : samples) {
        SelectParams(s.chain);
        std::string err;
        PlatformDestination dest = DecodePlatformDestination(s.address, err);
        BOOST_REQUIRE_MESSAGE(IsValidPlatformDestination(dest),
                              std::string{"decode failed: "} + s.address + " err=" + err);
        std::vector<unsigned char> got_hash;
        if (s.is_p2sh) {
            BOOST_REQUIRE(std::holds_alternative<PlatformP2SHDestination>(dest));
            const auto& h = std::get<PlatformP2SHDestination>(dest);
            got_hash.assign(h.begin(), h.end());
        } else {
            BOOST_REQUIRE(std::holds_alternative<PlatformP2PKHDestination>(dest));
            const auto& h = std::get<PlatformP2PKHDestination>(dest);
            got_hash.assign(h.begin(), h.end());
        }
        BOOST_CHECK_EQUAL(HexStr(got_hash), std::string(s.hash_hex));
        BOOST_CHECK_EQUAL(EncodePlatformDestination(dest), std::string(s.address));
    }
    SelectParams(ChainType::MAIN);
}

BOOST_AUTO_TEST_CASE(dip18_platform_invalid)
{
    SelectParams(ChainType::MAIN);
    std::string err;

    // Wrong HRP for the selected network (testnet string on mainnet).
    BOOST_CHECK(!IsValidPlatformDestination(
        DecodePlatformDestination("tdash1krma5z3ttj75la4m93xcndna9ullamq9y5fzq2j7", err)));

    // Mixed case is forbidden by BIP-173.
    BOOST_CHECK(!IsValidPlatformDestination(
        DecodePlatformDestination("Dash1krma5z3ttj75la4m93xcndna9ullamq9y5e9n5rs", err)));

    // Bech32 (BIP-173) checksum MUST be rejected; only bech32m is valid for DIP-18.
    // Re-encode the same 21-byte payload with the BIP-173 generator and verify rejection.
    {
        std::vector<uint8_t> payload = ParseHex("b0f7da0a2b5cbd4ff6bb2c4d89b67d2f3ffeec0525");
        std::vector<uint8_t> values;
        ConvertBits<8, 5, true>([&](uint8_t b) { values.push_back(b); }, payload.begin(), payload.end());
        const std::string bech32_str = bech32::Encode(bech32::Encoding::BECH32, "dash", values);
        BOOST_REQUIRE(!bech32_str.empty());
        BOOST_CHECK(!IsValidPlatformDestination(DecodePlatformDestination(bech32_str, err)));
    }

    // Unknown DIP-18 type byte (0x00) must be rejected.
    {
        std::vector<uint8_t> payload = ParseHex("00f7da0a2b5cbd4ff6bb2c4d89b67d2f3ffeec0525");
        std::vector<uint8_t> values;
        ConvertBits<8, 5, true>([&](uint8_t b) { values.push_back(b); }, payload.begin(), payload.end());
        const std::string bad = bech32::Encode(bech32::Encoding::BECH32M, "dash", values);
        BOOST_REQUIRE(!bad.empty());
        BOOST_CHECK(!IsValidPlatformDestination(DecodePlatformDestination(bad, err)));
    }

    // Wrong payload length (19-byte hash) must be rejected.
    {
        std::vector<uint8_t> payload = ParseHex("b0f7da0a2b5cbd4ff6bb2c4d89b67d2f3ffeec05");
        std::vector<uint8_t> values;
        ConvertBits<8, 5, true>([&](uint8_t b) { values.push_back(b); }, payload.begin(), payload.end());
        const std::string bad = bech32::Encode(bech32::Encoding::BECH32M, "dash", values);
        BOOST_REQUIRE(!bad.empty());
        BOOST_CHECK(!IsValidPlatformDestination(DecodePlatformDestination(bad, err)));
    }

    // A valid checksum does not make non-zero or excessive padding valid.
    for (const auto& values : {std::vector<uint8_t>{22, 1}, std::vector<uint8_t>{22, 0, 0}}) {
        const auto bad = bech32::Encode(bech32::Encoding::BECH32M, "dash", values);
        BOOST_CHECK(!IsValidPlatformDestination(DecodePlatformDestination(bad, err)));
        BOOST_CHECK_EQUAL(err, "Invalid Platform address payload encoding");
    }

    // Empty / garbage inputs.
    BOOST_CHECK(!IsValidPlatformDestination(DecodePlatformDestination("", err)));
    BOOST_CHECK(!IsValidPlatformDestination(DecodePlatformDestination("not-an-address", err)));

    // Mainnet address on testnet must fail.
    SelectParams(ChainType::TESTNET);
    BOOST_CHECK(!IsValidPlatformDestination(
        DecodePlatformDestination("dash1krma5z3ttj75la4m93xcndna9ullamq9y5e9n5rs", err)));

    SelectParams(ChainType::MAIN);
}

BOOST_AUTO_TEST_SUITE_END()
