// Copyright (c) 2011-2022 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <test/data/key_io_invalid.json.h>
#include <test/data/key_io_valid.json.h>

#include <addresstype.h>
#include <bech32.h>
#include <chainparams.h>
#include <key.h>
#include <key_io.h>
#include <script/script.h>
#include <script/solver.h>
#include <test/util/json.h>
#include <test/util/setup_common.h>
#include <util/chaintype.h>
#include <util/strencodings.h>

#include <boost/test/unit_test.hpp>

#include <univalue.h>

namespace {
/** Mainnet and testnet do not schedule post-quantum outputs, and SelectParams() says so. */
void SelectParamsWithPQ(ChainType chain)
{
    SelectParams(chain);
    SetPQOutputsKnown(true);
}

std::string DecodeError(const std::string& address, std::vector<int>* locations = nullptr)
{
    std::string error;
    BOOST_CHECK_MESSAGE(!IsValidDestination(DecodeDestination(address, error, locations)), address);
    BOOST_CHECK_MESSAGE(!error.empty(), address);
    return error;
}

CScript ProgramScript(int version, const std::vector<unsigned char>& program)
{
    return CScript{} << CScript::EncodeOP_N(version) << program;
}

//! A string of the chain's Bech32m addresses that is well-formed down to the checksum
std::string RawAddress(bech32::Encoding encoding, const std::string& hrp, int version, const std::vector<unsigned char>& program)
{
    std::vector<uint8_t> data{static_cast<uint8_t>(version)};
    ConvertBits<8, 5, true>([&](uint8_t value) { data.push_back(value); }, program.begin(), program.end());
    return bech32::Encode(encoding, hrp, data);
}

const std::vector<unsigned char> COUNTING_ROOT{ParseHex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")};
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

    // Empty / garbage inputs.
    BOOST_CHECK(!IsValidPlatformDestination(DecodePlatformDestination("", err)));
    BOOST_CHECK(!IsValidPlatformDestination(DecodePlatformDestination("not-an-address", err)));

    // Mainnet address on testnet must fail.
    SelectParams(ChainType::TESTNET);
    BOOST_CHECK(!IsValidPlatformDestination(
        DecodePlatformDestination("dash1krma5z3ttj75la4m93xcndna9ullamq9y5e9n5rs", err)));

    SelectParams(ChainType::MAIN);
}

// BIP 350's vectors for addresses, each under the human-readable part it was written for.
// Dash has no version 0, so the vectors of that version are refused with the others.
// The first check that fails gives the error: the data is there, the version is not 0, the
// checksum is Bech32m, the version is at most 16, the padding, the size of the program.
BOOST_AUTO_TEST_CASE(bip350_address_vectors)
{
    struct Valid {
        std::string address;
        std::string hrp;
        std::string script;
    };
    const Valid valid[]{
        {"bc1pw508d6qejxtdg4y5r3zarvary0c5xw7kw508d6qejxtdg4y5r3zarvary0c5xw7kt5nd6y", "bc", "5128751e76e8199196d454941c45d1b3a323f1433bd6751e76e8199196d454941c45d1b3a323f1433bd6"},
        {"BC1SW50QGDZ25J", "bc", "6002751e"},
        {"bc1zw508d6qejxtdg4y5r3zarvaryvaxxpcs", "bc", "5210751e76e8199196d454941c45d1b3a323"},
        {"tb1pqqqqp399et2xygdj5xreqhjjvcmzhxw4aywxecjdzew6hylgvsesf3hn0c", "tb", "5120000000c4a5cad46221b2a187905e5266362b99d5e91c6ce24d165dab93e86433"},
        {"bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0", "bc", "512079be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"},
    };
    for (const auto& vector : valid) {
        std::string error;
        std::vector<int> locations;
        const auto address{DecodeProgramAddress(vector.address, vector.hrp, error, &locations)};
        BOOST_REQUIRE_MESSAGE(address, vector.address + ": " + error);
        BOOST_CHECK(error.empty() && locations.empty());
        BOOST_CHECK_EQUAL(HexStr(ProgramScript(address->version, address->program)), vector.script);
        BOOST_CHECK_EQUAL(EncodeProgramAddress(vector.hrp, address->version, address->program), ToLower(vector.address));
    }

    struct Invalid {
        std::string address;
        std::string hrp;
        std::string error;
        std::vector<int> locations;
    };
    const std::string need_bech32m{"Dash Core addresses require the Bech32m checksum"};
    const std::string no_version_0{"Version 0 programs do not exist on Dash"};
    const std::string padding{"Invalid padding in Bech32m data section"};
    const Invalid invalid[]{
        // Valid in BIP 350: version 0 with the Bech32 checksum
        {"BC1QW508D6QEJXTDG4Y5R3ZARVARY0C5XW7KV8F3T4", "bc", no_version_0, {}},
        {"tb1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3q0sl5k7", "tb", no_version_0, {}},
        {"tb1qqqqqp399et2xygdj5xreqhjjvcmzhxw4aywxecjdzew6hylgvsesrxh6hy", "tb", no_version_0, {}},
        // Invalid in BIP 350, in its order
        {"tc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vq5zuyut", "bc", "Invalid or unsupported prefix for Bech32m address (expected bc, got tc).", {}},
        {"bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqh2y7hd", "bc", need_bech32m, {}},
        {"tb1z0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqglt7rf", "tb", need_bech32m, {}},
        {"BC1S0XLXVLHEMJA6C4DQV22UAPCTQUPFHLXM9H8Z3K2E72Q4K9HCZ7VQ54WELL", "bc", need_bech32m, {}},
        {"bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kemeawh", "bc", no_version_0, {}},
        {"tb1q0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vq24jc47", "tb", no_version_0, {}},
        {"bc1p38j9r5y49hruaue7wxjce0updqjuyyx0kh56v8s25huc6995vvpql3jow4", "bc", "Invalid Base 32 character", {59}},
        {"BC130XLXVLHEMJA6C4DQV22UAPCTQUPFHLXM9H8Z3K2E72Q4K9HCZ7VQ7ZWS8R", "bc", "Invalid Bech32m address program version", {}},
        {"bc1pw5dgrnzv", "bc", "Invalid Bech32m address program size (1 byte)", {}},
        {"bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7v8n0nx0muaewav253zgeav", "bc", "Invalid Bech32m address program size (41 bytes)", {}},
        {"BC1QR508D6QEJXTDG4Y5R3ZARVARYV98GJ9P", "bc", no_version_0, {}},
        {"tb1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vq47Zagq", "tb", "Invalid character or mixed case", {58}},
        {"bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7v07qwwzcrf", "bc", padding, {}},
        {"tb1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vpggkg4j", "tb", padding, {}},
        {"bc1gmk9yu", "bc", "Empty Bech32 data section", {}},
    };
    for (const auto& vector : invalid) {
        std::string error;
        std::vector<int> locations;
        BOOST_CHECK_MESSAGE(!DecodeProgramAddress(vector.address, vector.hrp, error, &locations), vector.address);
        BOOST_CHECK_MESSAGE(error == vector.error, vector.address + ": " + error);
        BOOST_CHECK_EQUAL_COLLECTIONS(locations.begin(), locations.end(), vector.locations.begin(), vector.locations.end());
    }
}

BOOST_AUTO_TEST_CASE(bech32m_addresses_of_each_network)
{
    struct Vector {
        std::string root;
        std::string mainnet;
        std::string testnet;
        std::string regtest;
    };
    // Computed with the reference code of BIP 350, see the design note of this address form
    const Vector vectors[]{
        {"000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
         "ds1zqqqsyqcyq5rqwzqfpg9scrgwpugpzysnzs23v9ccrydpk8qarc0sk4e462",
         "tds1zqqqsyqcyq5rqwzqfpg9scrgwpugpzysnzs23v9ccrydpk8qarc0shvtjt9",
         "dsrt1zqqqsyqcyq5rqwzqfpg9scrgwpugpzysnzs23v9ccrydpk8qarc0sc02u38"},
        {"469005860639b70e270dcf9b76691037b25ebbcc1864c7a969407d018c76416a",
         "ds1zg6gqtpsx8xmsufcde7dhv6gsx7e9aw7vrpjv02tfgp7srrrkg94qzzaasn",
         "tds1zg6gqtpsx8xmsufcde7dhv6gsx7e9aw7vrpjv02tfgp7srrrkg94qrm06pu",
         "dsrt1zg6gqtpsx8xmsufcde7dhv6gsx7e9aw7vrpjv02tfgp7srrrkg94qvcw5m7"},
        {"b5f1d484fbbb53afdede90802432d51bf1d931318d98dd46f7791fe35a2d9d33",
         "ds1zkhcafp8mhdf6lhk7jzqzgvk4r0cajvf33kvd63hh0y07xk3dn5esl6yz6r",
         "tds1zkhcafp8mhdf6lhk7jzqzgvk4r0cajvf33kvd63hh0y07xk3dn5es7rk9tv",
         "dsrt1zkhcafp8mhdf6lhk7jzqzgvk4r0cajvf33kvd63hh0y07xk3dn5es3qht3w"},
        {"0000000000000000000000000000000000000000000000000000000000000000",
         "ds1zqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqlpjh6n",
         "tds1zqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq7cqstu",
         "dsrt1zqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq3mp737"},
        {"ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
         "ds1zlllllllllllllllllllllllllllllllllllllllllllllllllllsal3xny",
         "tds1zlllllllllllllllllllllllllllllllllllllllllllllllllllsuxrpzt",
         "dsrt1zlllllllllllllllllllllllllllllllllllllllllllllllllllsn9z0cf"},
    };
    const std::pair<ChainType, std::string Vector::*> chains[]{
        {ChainType::MAIN, &Vector::mainnet},
        {ChainType::TESTNET, &Vector::testnet},
        {ChainType::DEVNET, &Vector::testnet},
        {ChainType::REGTEST, &Vector::regtest},
    };
    for (const auto& vector : vectors) {
        const std::vector<unsigned char> root{ParseHex(vector.root)};
        const CTxDestination dest{PQMerkleRoot{uint256{root}}};
        for (const auto& [chain, address_of] : chains) {
            SelectParamsWithPQ(chain);
            const std::string& address{vector.*address_of};
            BOOST_CHECK_EQUAL(EncodeDestination(dest), address);
            BOOST_CHECK(DecodeDestination(address) == dest);
            BOOST_CHECK(DecodeDestination(ToUpper(address)) == dest);
            BOOST_CHECK(IsValidDestinationString(address));
            BOOST_CHECK(GetScriptForDestination(DecodeDestination(address)) == ProgramScript(2, root));

            // An address of another network is refused, and the error says which network it is of
            for (const auto& [other_chain, other_address_of] : chains) {
                const std::string& other{vector.*other_address_of};
                if (other == address) continue;
                const std::string other_hrp{other.substr(0, other.find('1'))};
                BOOST_CHECK_EQUAL(DecodeError(other), "Invalid or unsupported prefix for Bech32m address (expected " + Params().Bech32HRP() + ", got " + other_hrp + ").");
            }
        }
    }

    // A string under the Platform prefix is read as a Platform address before anything else, so
    // the prefix of this address form must not begin with it
    for (const auto chain : {ChainType::MAIN, ChainType::TESTNET, ChainType::DEVNET, ChainType::REGTEST}) {
        SelectParams(chain);
        BOOST_CHECK(!Params().Bech32HRP().empty());
        BOOST_CHECK(!Params().Bech32HRP().starts_with(Params().Bech32PlatformHRP()));
    }
    SelectParams(ChainType::MAIN);
}

BOOST_AUTO_TEST_CASE(bech32m_address_rules)
{
    SelectParamsWithPQ(ChainType::MAIN);
    const std::string hrp{Params().Bech32HRP()};
    const std::string address{"ds1zqqqsyqcyq5rqwzqfpg9scrgwpugpzysnzs23v9ccrydpk8qarc0sk4e462"};
    BOOST_CHECK_EQUAL(RawAddress(bech32::Encoding::BECH32M, hrp, 2, COUNTING_ROOT), address);

    // Version 2 with a 32-byte program is the only address. Every other version and every
    // other size is refused, whatever BIP 350 lets a sender do with versions it does not know.
    for (int version{0}; version <= 16; ++version) {
        for (size_t size{2}; size <= 40; ++size) {
            const std::vector<unsigned char> program(size, 0x5a);
            const std::string candidate{RawAddress(bech32::Encoding::BECH32M, hrp, version, program)};
            if (version == 2 && size == 32) {
                BOOST_CHECK(DecodeDestination(candidate) == CTxDestination{PQMerkleRoot{uint256{program}}});
                BOOST_CHECK_EQUAL(EncodeDestination(DecodeDestination(candidate)), candidate);
                continue;
            }
            const std::string error{DecodeError(candidate)};
            if (version == 0) {
                BOOST_CHECK_EQUAL(error, "Version 0 programs do not exist on Dash");
            } else if (version != 2) {
                BOOST_CHECK_EQUAL(error, strprintf("Unsupported Bech32m address program version (%d)", version));
            } else {
                BOOST_CHECK_EQUAL(error, strprintf("Invalid program size for a version 2 address (%d bytes, must be 32)", size));
            }
        }
    }
    BOOST_CHECK_EQUAL(DecodeError(RawAddress(bech32::Encoding::BECH32M, hrp, 2, std::vector<unsigned char>(1, 0x5a))), "Invalid Bech32m address program size (1 byte)");
    BOOST_CHECK_EQUAL(DecodeError(RawAddress(bech32::Encoding::BECH32M, hrp, 2, std::vector<unsigned char>(41, 0x5a))), "Invalid Bech32m address program size (41 bytes)");
    BOOST_CHECK_EQUAL(DecodeError(RawAddress(bech32::Encoding::BECH32M, hrp, 17, COUNTING_ROOT)), "Invalid Bech32m address program version");
    for (const auto encoding : {bech32::Encoding::BECH32, bech32::Encoding::BECH32M}) {
        BOOST_CHECK_EQUAL(DecodeError(bech32::Encode(encoding, hrp, {})), "Empty Bech32 data section");
    }

    // BIP 173's checksum is for version 0 alone, which Dash does not have
    for (const int version : {1, 2, 16, 17}) {
        BOOST_CHECK_EQUAL(DecodeError(RawAddress(bech32::Encoding::BECH32, hrp, version, COUNTING_ROOT)), "Dash Core addresses require the Bech32m checksum");
    }
    for (const size_t size : {20U, 32U}) {
        BOOST_CHECK_EQUAL(DecodeError(RawAddress(bech32::Encoding::BECH32, hrp, 0, std::vector<unsigned char>(size, 0x5a))), "Version 0 programs do not exist on Dash");
    }

    // Padding: 52 characters carry 260 bits for a 256-bit program, and the last four are zero
    {
        std::vector<uint8_t> data{2};
        ConvertBits<8, 5, true>([&](uint8_t value) { data.push_back(value); }, COUNTING_ROOT.begin(), COUNTING_ROOT.end());
        data.back() |= 1;
        BOOST_CHECK_EQUAL(DecodeError(bech32::Encode(bech32::Encoding::BECH32M, hrp, data)), "Invalid padding in Bech32m data section");
        data.back() &= ~1;
        data.insert(data.end(), 2, 0);
        BOOST_CHECK_EQUAL(DecodeError(bech32::Encode(bech32::Encoding::BECH32M, hrp, data)), "Invalid padding in Bech32m data section");
    }

    // Case: all lower or all upper
    std::vector<int> locations;
    std::string mixed{address};
    mixed[20] = ToUpper(mixed[20]);
    BOOST_CHECK_EQUAL(DecodeError(mixed, &locations), "Invalid character or mixed case");
    BOOST_CHECK(locations == std::vector<int>{20});
    BOOST_CHECK_EQUAL(DecodeError("Ds" + address.substr(2), &locations), "Invalid character or mixed case");
    BOOST_CHECK_EQUAL(EncodeDestination(DecodeDestination(ToUpper(address))), address);

    // The checksum finds one and two substituted characters
    std::string one_error{address};
    one_error[30] = one_error[30] == 'q' ? 'p' : 'q';
    BOOST_CHECK_EQUAL(DecodeError(one_error, &locations), "Invalid Bech32m checksum");
    BOOST_CHECK(locations == std::vector<int>{30});
    std::string two_errors{one_error};
    two_errors[58] = two_errors[58] == 'q' ? 'p' : 'q';
    BOOST_CHECK_EQUAL(DecodeError(two_errors, &locations), "Invalid Bech32m checksum");
    BOOST_CHECK((locations == std::vector<int>{30, 58}));
    // A character that is missing is found, though not where
    BOOST_CHECK_EQUAL(DecodeError("ds1z" + address.substr(5), &locations), "Invalid checksum");
    BOOST_CHECK_EQUAL(DecodeError("ds1zqqqsyqcyq5rqwzqfpg9scrgwpugpzysnzs23v9ccrydpk8qarc0sk4e46b", &locations), "Invalid Base 32 character");
    BOOST_CHECK(locations == std::vector<int>{61});
    BOOST_CHECK_EQUAL(DecodeError("ds1", &locations), "Invalid separator position");

    // BIP 173's limit of 90 characters. An address of this form is 62 to 64.
    const std::string too_long{"ds1" + std::string(88, 'q')};
    BOOST_CHECK_EQUAL(too_long.size(), 91U);
    BOOST_CHECK_EQUAL(DecodeError(too_long, &locations), "Bech32 string too long");
    BOOST_CHECK(locations == std::vector<int>{90});
    BOOST_CHECK_EQUAL(address.size(), 62U);

    // Other strings are what they were
    BOOST_CHECK_EQUAL(DecodeError("bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0"), "Invalid or unsupported prefix for Bech32m address (expected ds, got bc).");
    BOOST_CHECK_EQUAL(DecodeError("ds"), "Invalid checksum or length of Base58 address (P2PKH or P2SH)");
    BOOST_CHECK_EQUAL(DecodeError("dsz1qqqsyqcyq5rqwzqfpg9scrgwpugpzysnzs23v9ccrydpk8qarc0sk4e462"), "Invalid or unsupported Bech32m or Base58 encoding.");
    BOOST_CHECK(IsValidDestinationString("XiDcCr21QL3cpqkoxEhwHKVaFzYSa5ogY2"));

    SelectParams(ChainType::MAIN);
}

// Platform's DIP-18 addresses use the same checksum under other prefixes and another layout.
BOOST_AUTO_TEST_CASE(bech32m_and_platform_addresses_are_apart)
{
    const std::pair<ChainType, std::string> platform[]{
        {ChainType::MAIN, "dash1krma5z3ttj75la4m93xcndna9ullamq9y5e9n5rs"},
        {ChainType::MAIN, "dash1sppl5xpu70aka8nacc4kj2htflydspzkxch4cad6"},
        {ChainType::TESTNET, "tdash1krma5z3ttj75la4m93xcndna9ullamq9y5fzq2j7"},
        {ChainType::REGTEST, "tdash1sppl5xpu70aka8nacc4kj2htflydspzkxc8jtru5"},
    };
    for (const auto& [chain, address] : platform) {
        SelectParamsWithPQ(chain);
        BOOST_CHECK(IsValidPlatformDestination(DecodePlatformDestination(address)));
        BOOST_CHECK_EQUAL(DecodeError(address), "This is a Dash Platform address, not a Dash Core address");
        BOOST_CHECK_EQUAL(DecodeError(ToUpper(address)), "This is a Dash Platform address, not a Dash Core address");

        std::string error;
        const std::string core{EncodeDestination(PQMerkleRoot{uint256{COUNTING_ROOT}})};
        BOOST_CHECK(!IsValidPlatformDestination(DecodePlatformDestination(core, error)));
        BOOST_CHECK_EQUAL(error, "Invalid Platform HRP for the selected network");

        // Were the two to share a prefix, no string would be valid in both: an address of this
        // form never has the 34 data characters that a DIP-18 address always has. Nothing here
        // relies on it.
        const std::string& platform_hrp{Params().Bech32PlatformHRP()};
        for (int version{1}; version <= 16; ++version) {
            for (size_t size{2}; size <= 40; ++size) {
                std::vector<unsigned char> program(size);
                for (size_t i{0}; i < size; ++i) program[i] = static_cast<unsigned char>(version * 17 + i * 29);
                const std::string shared{EncodeProgramAddress(platform_hrp, version, program)};
                BOOST_CHECK(DecodeProgramAddress(shared, platform_hrp, error));
                BOOST_CHECK_MESSAGE(!IsValidPlatformDestination(DecodePlatformDestination(shared, error)), shared);
            }
        }
        BOOST_CHECK(!DecodeProgramAddress(address, platform_hrp, error));
    }
    SelectParams(ChainType::MAIN);
}

// The Base58 form that test builds gave these addresses before the Bech32m form is no address.
BOOST_AUTO_TEST_CASE(pq_base58_form_is_not_an_address)
{
    const CTxDestination dest{PQMerkleRoot{uint256{COUNTING_ROOT}}};
    const std::pair<ChainType, std::string> base58_forms[]{
        {ChainType::MAIN, "Xq2RrfSBvQJw4eQ6vSrQHQs7jPSvyc5fbr4iSNdjV99N7LVahLSd"},
        {ChainType::TESTNET, "Tq12EN9xqstnGC1yERpToDnNVamYYA1maGDR9RdcNHb5EyHrR88U"},
        {ChainType::DEVNET, "Tq12EN9xqstnGC1yERpToDnNVamYYA1maGDR9RdcNHb5EyHrR88U"},
        {ChainType::REGTEST, "Tq12EN9xqstnGC1yERpToDnNVamYYA1maGDR9RdcNHb5EyHrR88U"},
    };
    for (const auto& [chain, base58_form] : base58_forms) {
        SelectParamsWithPQ(chain);
        BOOST_CHECK_EQUAL(DecodeError(base58_form), "Invalid checksum or length of Base58 address (P2PKH or P2SH)");
        BOOST_CHECK(DecodeDestination(EncodeDestination(dest)) == dest);
    }
    SelectParams(ChainType::MAIN);
}

// On a chain whose rules do not schedule post-quantum outputs the string is not an address.
BOOST_AUTO_TEST_CASE(bech32m_address_without_a_schedule)
{
    const std::pair<ChainType, std::string> addresses[]{
        {ChainType::MAIN, "ds1zqqqsyqcyq5rqwzqfpg9scrgwpugpzysnzs23v9ccrydpk8qarc0sk4e462"},
        {ChainType::TESTNET, "tds1zqqqsyqcyq5rqwzqfpg9scrgwpugpzysnzs23v9ccrydpk8qarc0shvtjt9"},
        {ChainType::REGTEST, "dsrt1zqqqsyqcyq5rqwzqfpg9scrgwpugpzysnzs23v9ccrydpk8qarc0sc02u38"},
    };
    for (const auto& [chain, address] : addresses) {
        // Regtest schedules them unless told that they never activate
        if (chain == ChainType::REGTEST) gArgs.ForceSetArg("-vbparams", "pqai2:-2:0");
        SelectParams(chain);
        gArgs.ForceRemoveArg("vbparams");
        BOOST_CHECK(!ArePQOutputsKnown());
        BOOST_CHECK(!IsValidDestinationString(address));
        BOOST_CHECK_EQUAL(DecodeError(address), "Post-quantum addresses are not in use on this chain");
        BOOST_CHECK_EQUAL(DecodeError(ToUpper(address)), "Post-quantum addresses are not in use on this chain");

        // The checks that do not depend on the chain's rules come first
        std::vector<int> locations;
        std::string one_error{address};
        one_error[30] = one_error[30] == 'q' ? 'p' : 'q';
        BOOST_CHECK_EQUAL(DecodeError(one_error, &locations), "Invalid Bech32m checksum");
        BOOST_CHECK(locations == std::vector<int>{30});
        BOOST_CHECK_EQUAL(DecodeError(RawAddress(bech32::Encoding::BECH32M, Params().Bech32HRP(), 1, COUNTING_ROOT)), "Unsupported Bech32m address program version (1)");
    }
    SelectParams(ChainType::MAIN);
}

BOOST_AUTO_TEST_SUITE_END()
