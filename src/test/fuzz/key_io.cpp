// Copyright (c) 2020-2021 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <addresstype.h>
#include <chainparams.h>
#include <key_io.h>
#include <script/solver.h>
#include <test/fuzz/FuzzedDataProvider.h>
#include <test/fuzz/fuzz.h>
#include <test/util/str.h>
#include <util/chaintype.h>

#include <cassert>
#include <cstdint>
#include <optional>
#include <string>
#include <variant>
#include <vector>

void initialize_key_io()
{
    ECC_Start();
    SelectParams(ChainType::MAIN);
}

FUZZ_TARGET(key_io, .init = initialize_key_io)
{
    const std::string random_string(buffer.begin(), buffer.end());

    const CKey key = DecodeSecret(random_string);
    if (key.IsValid()) {
        assert(key == DecodeSecret(EncodeSecret(key)));
    }

    const CExtKey ext_key = DecodeExtKey(random_string);
    if (ext_key.key.size() == 32) {
        assert(ext_key == DecodeExtKey(EncodeExtKey(ext_key)));
    }

    const CExtPubKey ext_pub_key = DecodeExtPubKey(random_string);
    if (ext_pub_key.pubkey.size() == CPubKey::COMPRESSED_SIZE) {
        assert(ext_pub_key == DecodeExtPubKey(EncodeExtPubKey(ext_pub_key)));
    }
}

void initialize_program_address()
{
    SelectParams(ChainType::MAIN);
    SetPQOutputsKnown(true);
}

FUZZ_TARGET(program_address, .init = initialize_program_address)
{
    FuzzedDataProvider provider{buffer.data(), buffer.size()};
    const std::string hrp{provider.PickValueInArray<std::string>({"ds", "tds", "dsrt", "dash", "bc"})};

    // What is encoded decodes to itself
    const int version{provider.ConsumeIntegralInRange<int>(1, 16)};
    const std::vector<unsigned char> program{provider.ConsumeBytes<unsigned char>(provider.ConsumeIntegralInRange<size_t>(2, 40))};
    std::string error;
    std::vector<int> locations;
    if (program.size() >= 2) {
        const auto decoded{DecodeProgramAddress(EncodeProgramAddress(hrp, version, program), hrp, error, &locations)};
        assert(decoded && decoded->version == version && decoded->program == program);
        assert(error.empty() && locations.empty());
    }

    // What decodes has one spelling but for its case, and what does not decode has a reason
    const std::string random_string{provider.ConsumeRemainingBytesAsString()};
    if (const auto decoded{DecodeProgramAddress(random_string, hrp, error, &locations)}) {
        assert(error.empty() && locations.empty());
        assert(decoded->version >= 1 && decoded->version <= 16);
        assert(decoded->program.size() >= 2 && decoded->program.size() <= 40);
        assert(CaseInsensitiveEqual(EncodeProgramAddress(hrp, decoded->version, decoded->program), random_string));
    } else {
        assert(!error.empty());
        for (const int location : locations) {
            assert(location >= 0 && static_cast<size_t>(location) < random_string.size());
        }
    }

    locations.clear();
    const CTxDestination dest{DecodeDestination(random_string, error, &locations)};
    if (IsValidDestination(dest)) {
        assert(error.empty() && locations.empty());
        assert(DecodeDestination(EncodeDestination(dest)) == dest);
        // Mainnet reads no other form of a post-quantum address
        if (std::holds_alternative<PQMerkleRoot>(dest)) assert(CaseInsensitiveEqual(EncodeDestination(dest), random_string));
    } else {
        assert(!error.empty());
    }
}
