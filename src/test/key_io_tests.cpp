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

namespace {
constexpr uint8_t DIP18_TYPE_BYTE_PQ_OUTPUT{0x30};

std::string DecodeError(const std::string& address, std::vector<int>* locations = nullptr)
{
    std::string error;
    BOOST_CHECK_MESSAGE(!IsValidDestination(DecodeDestination(address, error, locations)), address);
    BOOST_CHECK_MESSAGE(!error.empty(), address);
    return error;
}

//! A string under the network's HRP that is well-formed down to the checksum: the type byte and the data, as DIP-18 lays them out
std::string RawAddress(bech32::Encoding encoding, const std::string& hrp, uint8_t type_byte,
                       const std::vector<unsigned char>& data)
{
    std::vector<unsigned char> payload{type_byte};
    payload.insert(payload.end(), data.begin(), data.end());
    std::vector<uint8_t> values;
    ConvertBits<8, 5, true>([&](uint8_t value) { values.push_back(value); }, payload.begin(), payload.end());
    return bech32::Encode(encoding, hrp, values);
}

const std::vector<unsigned char> COUNTING_ROOT{
    ParseHex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")};
} // namespace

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

BOOST_AUTO_TEST_CASE(pq_addresses_of_each_network)
{
    struct Vector {
        std::string root;
        std::string mainnet;
        std::string testnet;
    };
    const Vector vectors[]{
        {"000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
         "dash1xqqqzqsrqszsvpcgpy9qkrqdpc83qygjzv2p29shrqv35xcur50p735sl35",
         "tdash1xqqqzqsrqszsvpcgpy9qkrqdpc83qygjzv2p29shrqv35xcur50p7w4yukl"},
        {"3f8180dc28dbfc8ff9995b8052ba808c3a85b9f8e3053fb8e011ac3c83290749",
         "dash1xqlcrqxu9rdlerlen9dcq546szxr4pdelr3s20acuqg6c0yr9yr5jj0jd38",
         "tdash1xqlcrqxu9rdlerlen9dcq546szxr4pdelr3s20acuqg6c0yr9yr5jdwxwkv"},
        {"e359b5d92990b29500572cad9b78541064b4ba656c89673d728c7b8b8c909fa0",
         "dash1xr34ndwe9xgt99gq2uk2mxmc2sgxfd96v4kgjeeaw2x8hzuvjz06qzed3gd",
         "tdash1xr34ndwe9xgt99gq2uk2mxmc2sgxfd96v4kgjeeaw2x8hzuvjz06qacej0x"},
        {"0000000000000000000000000000000000000000000000000000000000000000",
         "dash1xqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqslvm72",
         "tdash1xqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq07ccep"},
        {"ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
         "dash1xrllllllllllllllllllllllllllllllllllllllllllllllllll7y4cvuf",
         "tdash1xrllllllllllllllllllllllllllllllllllllllllllllllllll7m5v0mz"},
    };
    const std::pair<ChainType, std::string Vector::*> chains[]{
        {ChainType::MAIN, &Vector::mainnet},
        {ChainType::TESTNET, &Vector::testnet},
        {ChainType::DEVNET, &Vector::testnet},
        {ChainType::REGTEST, &Vector::testnet},
    };
    for (const auto& vector : vectors) {
        const std::vector<unsigned char> root{ParseHex(vector.root)};
        const CTxDestination dest{PQMerkleRoot{uint256{root}}};
        for (const auto& [chain, address_of] : chains) {
            SelectParams(chain);
            const std::string& address{vector.*address_of};
            BOOST_CHECK_EQUAL(address.size(), chain == ChainType::MAIN ? 64U : 65U);
            BOOST_CHECK(address.starts_with(Params().Bech32PlatformHRP() + "1x"));
            BOOST_CHECK_EQUAL(RawAddress(bech32::Encoding::BECH32M, Params().Bech32PlatformHRP(),
                                         DIP18_TYPE_BYTE_PQ_OUTPUT, root),
                              address);
            BOOST_CHECK_EQUAL(EncodeDestination(dest), address);
            BOOST_CHECK(DecodeDestination(address) == dest);
            BOOST_CHECK(DecodeDestination(ToUpper(address)) == dest);
            BOOST_CHECK(IsValidDestinationString(address));
            const CScript script = CScript{} << OP_2 << root;
            BOOST_CHECK(GetScriptForDestination(DecodeDestination(address)) == script);
            CTxDestination extracted;
            BOOST_REQUIRE(ExtractDestination(script, extracted));
            BOOST_CHECK(extracted == dest);
            BOOST_CHECK(!ExtractLegacyDestination(script, extracted));
            BOOST_CHECK(std::holds_alternative<CNoDestination>(extracted));
        }
        // An address of the other network is refused, and the error says which network it is of
        SelectParams(ChainType::MAIN);
        BOOST_CHECK_EQUAL(DecodeError(vector.testnet),
                          "Invalid or unsupported prefix for Bech32m address (expected dash, got tdash).");
        SelectParams(ChainType::TESTNET);
        BOOST_CHECK_EQUAL(DecodeError(vector.mainnet),
                          "Invalid or unsupported prefix for Bech32m address (expected tdash, got dash).");
    }
    SelectParams(ChainType::MAIN);
}

// The type byte says whose address a string is (DIP-18's registry). Dash Core decodes 0x30 with 32
// bytes of data and reserves its other bytes; a string of any other type byte is read as a
// Platform address, which is refused as it always was.
BOOST_AUTO_TEST_CASE(pq_address_type_bytes)
{
    SelectParams(ChainType::REGTEST);
    const std::string hrp{Params().Bech32PlatformHRP()};
    const std::vector<unsigned char> hash(20, 0x5a);
    for (int type_byte{0}; type_byte <= 0xff; ++type_byte) {
        const std::string address{RawAddress(bech32::Encoding::BECH32M, hrp, type_byte, COUNTING_ROOT)};
        const std::string platform_sized{RawAddress(bech32::Encoding::BECH32M, hrp, type_byte, hash)};
        if (type_byte == DIP18_TYPE_BYTE_PQ_OUTPUT) {
            BOOST_CHECK(DecodeDestination(address) == CTxDestination{PQMerkleRoot{uint256{COUNTING_ROOT}}});
            BOOST_CHECK_EQUAL(DecodeError(platform_sized),
                              "Invalid payload length for a post-quantum address (21 bytes, must be 33)");
        } else if ((type_byte >= 0x31 && type_byte <= 0x7f) || (type_byte >= 0xc0 && type_byte <= 0xc7)) {
            for (const auto& candidate : {address, platform_sized}) {
                BOOST_CHECK_EQUAL(DecodeError(candidate), strprintf("Reserved Dash Core address type (0x%02x)", type_byte));
            }
        } else {
            BOOST_CHECK_EQUAL(DecodeError(address), "Invalid Platform address payload length");
            BOOST_CHECK_EQUAL(DecodeError(platform_sized),
                              type_byte == 0xb0 || type_byte == 0x80
                                  ? "This is a Dash Platform address, not a Dash Core address"
                                  : "Unknown DIP-18 type byte");
        }
    }

    // 0x30 with any other length of data
    for (const size_t size : {0U, 1U, 20U, 31U, 33U, 40U}) {
        BOOST_CHECK_EQUAL(DecodeError(RawAddress(bech32::Encoding::BECH32M, hrp, DIP18_TYPE_BYTE_PQ_OUTPUT,
                                                 std::vector<unsigned char>(size, 0x5a))),
                          strprintf("Invalid payload length for a post-quantum address (%d bytes, must be 33)", size + 1));
    }
    SelectParams(ChainType::MAIN);
}

BOOST_AUTO_TEST_CASE(pq_address_rules)
{
    SelectParams(ChainType::MAIN);
    const std::string hrp{Params().Bech32PlatformHRP()};
    const std::string address{"dash1xqqqzqsrqszsvpcgpy9qkrqdpc83qygjzv2p29shrqv35xcur50p735sl35"};

    // DIP-18's checksum is Bech32m; BIP 173's is refused whatever the payload
    for (const uint8_t type_byte : {DIP18_TYPE_BYTE_PQ_OUTPUT, uint8_t{0x31}, uint8_t{0xc0}}) {
        BOOST_CHECK_EQUAL(DecodeError(RawAddress(bech32::Encoding::BECH32, hrp, type_byte, COUNTING_ROOT)),
                          "Dash Bech32m addresses require the Bech32m checksum");
    }
    BOOST_CHECK_EQUAL(DecodeError(RawAddress(bech32::Encoding::BECH32, hrp, 0xb0, std::vector<unsigned char>(20, 0x5a))),
                      "DIP-18 Platform addresses require bech32m checksum");
    BOOST_CHECK_EQUAL(DecodeError(bech32::Encode(bech32::Encoding::BECH32M, hrp, {})),
                      "Invalid Platform address payload length");

    // Padding: 53 characters carry 265 bits for a 264-bit payload, and the last one is zero
    {
        std::vector<unsigned char> payload{DIP18_TYPE_BYTE_PQ_OUTPUT};
        payload.insert(payload.end(), COUNTING_ROOT.begin(), COUNTING_ROOT.end());
        std::vector<uint8_t> values;
        ConvertBits<8, 5, true>([&](uint8_t value) { values.push_back(value); }, payload.begin(), payload.end());
        BOOST_CHECK_EQUAL(bech32::Encode(bech32::Encoding::BECH32M, hrp, values), address);
        values.back() |= 1;
        BOOST_CHECK_EQUAL(DecodeError(bech32::Encode(bech32::Encoding::BECH32M, hrp, values)),
                          "Invalid padding in Bech32m data section");
        values.back() &= ~1;
        values.push_back(0);
        BOOST_CHECK_EQUAL(DecodeError(bech32::Encode(bech32::Encoding::BECH32M, hrp, values)),
                          "Invalid padding in Bech32m data section");
    }

    // Case: all lower or all upper
    std::vector<int> locations;
    std::string mixed{address};
    mixed[10] = ToUpper(mixed[10]);
    BOOST_CHECK_EQUAL(DecodeError(mixed, &locations), "Invalid character or mixed case");
    BOOST_CHECK(locations == std::vector<int>{10});

    // The checksum finds one and two substituted characters
    std::string one_error{address};
    one_error[30] = one_error[30] == 'q' ? 'p' : 'q';
    BOOST_CHECK_EQUAL(DecodeError(one_error, &locations), "Invalid Bech32m checksum");
    BOOST_CHECK(locations == std::vector<int>{30});
    std::string two_errors{one_error};
    two_errors[58] = two_errors[58] == 'q' ? 'p' : 'q';
    BOOST_CHECK_EQUAL(DecodeError(two_errors, &locations), "Invalid Bech32m checksum");
    BOOST_CHECK((locations == std::vector<int>{30, 58}));

    // BIP 173's limit of 90 characters
    const std::string too_long{"dash1" + std::string(86, 'q')};
    BOOST_CHECK_EQUAL(too_long.size(), 91U);
    BOOST_CHECK_EQUAL(DecodeError(too_long, &locations), "Bech32 string too long");
    BOOST_CHECK(locations == std::vector<int>{90});

    // A Bech32m string under another prefix is refused
    BOOST_CHECK_EQUAL(DecodeError("bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0"),
                      "Invalid or unsupported prefix for Bech32m address (expected dash, got bc).");
    BOOST_CHECK(IsValidDestinationString("XiDcCr21QL3cpqkoxEhwHKVaFzYSa5ogY2"));

    SelectParams(ChainType::MAIN);
}

BOOST_AUTO_TEST_CASE(pq_addresses_invalid_vectors)
{
    SelectParams(ChainType::MAIN);
    const std::pair<std::string, std::string> invalid[]{
        {"dash1xyqqzqsrqszsvpcgpy9qkrqdpc83qygjzv2p29shrqv35xcur50p7tt9qjr", "Reserved Dash Core address type (0x31)"},
        {"dash1cqqqzqsrqszsvpcgpy9qkrqdpc83qygjzv2p29shrqv35xcur50p7neuzxg", "Reserved Dash Core address type (0xc0)"},
        {"dash1xqqqzqsrqszsvpcgpy9qkrqdpc83qygjzv7d864u",
         "Invalid payload length for a post-quantum address (21 bytes, must be 33)"},
        {"dash1xqqqzqsrqszsvpcgpy9qkrqdpc83qygjzv2p29shrqv35xcur50p7ygqn5k",
         "Dash Bech32m addresses require the Bech32m checksum"},
        {"dash1kqqqzqsrqszsvpcgpy9qkrqdpc83qygjzv2p29shrqv35xcur50p7dq2ayc", "Invalid Platform address payload length"},
        {"Xq2RrfSBvQJw4eQ6vSrQHQs7jPSvyc5fbr4iSNdjV99N7LVahLSd",
         "Invalid checksum or length of Base58 address (P2PKH or P2SH)"},
    };
    for (const auto& [address, error] : invalid) {
        BOOST_CHECK_EQUAL(DecodeError(address), error);
    }
}

BOOST_AUTO_TEST_SUITE_END()
