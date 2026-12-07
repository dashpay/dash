// Copyright (c) 2014-2021 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <key_io.h>

#include <base58.h>
#include <bech32.h>
#include <chainparams.h>
#include <script/interpreter.h>
#include <script/solver.h>
#include <tinyformat.h>
#include <util/check.h>
#include <util/strencodings.h>

#include <algorithm>
#include <assert.h>
#include <optional>
#include <string.h>
#include <utility>

namespace {
//! DIP-18's type bytes of Dash Core: 0x30 to 0x7f and 0xc0 to 0xc7
bool IsCoreTypeByte(uint8_t type_byte)
{
    return (type_byte >= 0x30 && type_byte <= 0x7f) || (type_byte >= 0xc0 && type_byte <= 0xc7);
}

class DestinationEncoder
{
private:
    const CChainParams& m_params;

public:
    explicit DestinationEncoder(const CChainParams& params) : m_params(params) {}

    std::string operator()(const PKHash& id) const
    {
        std::vector<unsigned char> data = m_params.Base58Prefix(CChainParams::PUBKEY_ADDRESS);
        data.insert(data.end(), id.begin(), id.end());
        return EncodeBase58Check(data);
    }

    std::string operator()(const ScriptHash& id) const
    {
        std::vector<unsigned char> data = m_params.Base58Prefix(CChainParams::SCRIPT_ADDRESS);
        data.insert(data.end(), id.begin(), id.end());
        return EncodeBase58Check(data);
    }

    std::string operator()(const PQMerkleRoot& id) const
    {
        return EncodeDip18Address(m_params.Bech32PlatformHRP(), DIP18_TYPE_BYTE_PQ_OUTPUT, id);
    }

    std::string operator()(const CNoDestination& no) const { return {}; }
    std::string operator()(const PubKeyDestination& pk) const { return {}; }
};

CTxDestination DecodeBech32mDestination(const std::string& str, const CChainParams& params, std::string& error_str, std::vector<int>* error_locations)
{
    // DIP-18's registry: a string whose type byte is Dash Core's is read here, any other as a Platform address
    const std::string& hrp{params.Bech32PlatformHRP()};
    const bech32::DecodeResult dec{bech32::Decode(str)};
    const bool core_type{dec.hrp == hrp && dec.data.size() >= 2 && IsCoreTypeByte((dec.data[0] << 3) | (dec.data[1] >> 2))};
    if (dec.encoding == bech32::Encoding::INVALID || dec.hrp != hrp || core_type) {
        const auto address{DecodeDip18Address(str, hrp, error_str, error_locations)};
        if (!address) return CNoDestination();
        if (address->type_byte != DIP18_TYPE_BYTE_PQ_OUTPUT) {
            error_str = strprintf("Reserved Dash Core address type (0x%02x)", address->type_byte);
            return CNoDestination();
        }
        if (address->data.size() != uint256::size()) {
            error_str = strprintf("Invalid payload length for a post-quantum address (%d bytes, must be %d)", 1 + address->data.size(), 1 + uint256::size());
            return CNoDestination();
        }
        if (!ArePQOutputsKnown()) {
            error_str = "Post-quantum addresses are not in use on this chain";
            return CNoDestination();
        }
        return PQMerkleRoot(uint256(address->data));
    }

    // Platform addresses never encode an L1 destination. Decode it anyway to tell the user why exactly it got rejected.
    std::string platform_error_str;
    const bool is_platform = IsValidPlatformDestination(DecodePlatformDestination(str, params, platform_error_str));
    error_str = is_platform ? "This is a Dash Platform address, not a Dash Core address" : platform_error_str;
    return CNoDestination();
}

CTxDestination DecodeDestination(const std::string& str, const CChainParams& params, std::string& error_str, std::vector<int>* error_locations)
{
    std::vector<unsigned char> data;
    uint160 hash;
    error_str = "";

    // Note this will be false if it is a valid Bech32 address for a different network
    bool is_bech32 = (ToLower(str.substr(0, params.Bech32PlatformHRP().size())) == params.Bech32PlatformHRP());

    if (!is_bech32 && DecodeBase58Check(str, data, 21)) {
        // base58-encoded Dash addresses.
        // Public-key-hash-addresses have version 76 (or 140 testnet).
        // The data vector contains RIPEMD160(SHA256(pubkey)), where pubkey is the serialized public key.
        const std::vector<unsigned char>& pubkey_prefix = params.Base58Prefix(CChainParams::PUBKEY_ADDRESS);
        if (data.size() == hash.size() + pubkey_prefix.size() && std::equal(pubkey_prefix.begin(), pubkey_prefix.end(), data.begin())) {
            std::copy(data.begin() + pubkey_prefix.size(), data.end(), hash.begin());
            return PKHash(hash);
        }
        // Script-hash-addresses have version 16 (or 19 testnet).
        // The data vector contains RIPEMD160(SHA256(cscript)), where cscript is the serialized redemption script.
        const std::vector<unsigned char>& script_prefix = params.Base58Prefix(CChainParams::SCRIPT_ADDRESS);
        if (data.size() == hash.size() + script_prefix.size() && std::equal(script_prefix.begin(), script_prefix.end(), data.begin())) {
            std::copy(data.begin() + script_prefix.size(), data.end(), hash.begin());
            return ScriptHash(hash);
        }

        // If the prefix of data matches either the script or pubkey prefix, the length must have been wrong
        if ((data.size() >= script_prefix.size() &&
                std::equal(script_prefix.begin(), script_prefix.end(), data.begin())) ||
            (data.size() >= pubkey_prefix.size() &&
                std::equal(pubkey_prefix.begin(), pubkey_prefix.end(), data.begin()))) {
            error_str = "Invalid length for Base58 address (P2PKH or P2SH)";
        } else {
            error_str = "Invalid or unsupported Base58-encoded address.";
        }
        return CNoDestination();
    } else if (!is_bech32) {
        // An address of another network or of another coin: say so
        if (bech32::Decode(str).encoding != bech32::Encoding::INVALID) {
            return DecodeBech32mDestination(str, params, error_str, error_locations);
        }
        // Try Base58 decoding without the checksum, using a much larger max length
        if (!DecodeBase58(str, data, 100)) {
            error_str = "Invalid or unsupported Bech32m or Base58 encoding.";
        } else {
            error_str = "Invalid checksum or length of Base58 address (P2PKH or P2SH)";
        }
        return CNoDestination();
    }

    return DecodeBech32mDestination(str, params, error_str, error_locations);
}
} // namespace

CKey DecodeSecret(const std::string& str)
{
    CKey key;
    std::vector<unsigned char> data;
    if (DecodeBase58Check(str, data, 34)) {
        const std::vector<unsigned char>& privkey_prefix = Params().Base58Prefix(CChainParams::SECRET_KEY);
        if ((data.size() == 32 + privkey_prefix.size() || (data.size() == 33 + privkey_prefix.size() && data.back() == 1)) &&
            std::equal(privkey_prefix.begin(), privkey_prefix.end(), data.begin())) {
            bool compressed = data.size() == 33 + privkey_prefix.size();
            key.Set(data.begin() + privkey_prefix.size(), data.begin() + privkey_prefix.size() + 32, compressed);
        }
    }
    if (!data.empty()) {
        memory_cleanse(data.data(), data.size());
    }
    return key;
}

std::string EncodeSecret(const CKey& key)
{
    assert(key.IsValid());
    std::vector<unsigned char> data = Params().Base58Prefix(CChainParams::SECRET_KEY);
    data.insert(data.end(), UCharCast(key.begin()), UCharCast(key.end()));
    if (key.IsCompressed()) {
        data.push_back(1);
    }
    std::string ret = EncodeBase58Check(data);
    memory_cleanse(data.data(), data.size());
    return ret;
}

CExtPubKey DecodeExtPubKey(const std::string& str)
{
    CExtPubKey key;
    std::vector<unsigned char> data;
    if (DecodeBase58Check(str, data, 78)) {
        const std::vector<unsigned char>& prefix = Params().Base58Prefix(CChainParams::EXT_PUBLIC_KEY);
        if (data.size() == BIP32_EXTKEY_SIZE + prefix.size() && std::equal(prefix.begin(), prefix.end(), data.begin())) {
            key.Decode(data.data() + prefix.size());
        }
    }
    return key;
}

std::string EncodeExtPubKey(const CExtPubKey& key)
{
    std::vector<unsigned char> data = Params().Base58Prefix(CChainParams::EXT_PUBLIC_KEY);
    size_t size = data.size();
    data.resize(size + BIP32_EXTKEY_SIZE);
    key.Encode(data.data() + size);
    std::string ret = EncodeBase58Check(data);
    return ret;
}

CExtKey DecodeExtKey(const std::string& str)
{
    CExtKey key;
    std::vector<unsigned char> data;
    if (DecodeBase58Check(str, data, 78)) {
        const std::vector<unsigned char>& prefix = Params().Base58Prefix(CChainParams::EXT_SECRET_KEY);
        if (data.size() == BIP32_EXTKEY_SIZE + prefix.size() && std::equal(prefix.begin(), prefix.end(), data.begin())) {
            key.Decode(data.data() + prefix.size());
        }
    }
    return key;
}

std::string EncodeExtKey(const CExtKey& key)
{
    std::vector<unsigned char> data = Params().Base58Prefix(CChainParams::EXT_SECRET_KEY);
    size_t size = data.size();
    data.resize(size + BIP32_EXTKEY_SIZE);
    key.Encode(data.data() + size);
    std::string ret = EncodeBase58Check(data);
    if (!data.empty()) {
        memory_cleanse(data.data(), data.size());
    }
    return ret;
}

std::string EncodeDip18Address(const std::string& hrp, uint8_t type_byte, Span<const unsigned char> data)
{
    // BIP 173's 90 characters: the HRP, the separator, the data and six of checksum
    if (!Assume(hrp.size() + 7 + ((1 + data.size()) * 8 + 4) / 5 <= 90)) return {};
    std::vector<uint8_t> payload{type_byte};
    payload.insert(payload.end(), data.begin(), data.end());
    std::vector<uint8_t> values;
    values.reserve((payload.size() * 8 + 4) / 5);
    ConvertBits<8, 5, true>([&](uint8_t value) { values.push_back(value); }, payload.begin(), payload.end());
    return bech32::Encode(bech32::Encoding::BECH32M, hrp, values);
}

std::optional<Dip18Address> DecodeDip18Address(const std::string& str, const std::string& hrp, std::string& error_str, std::vector<int>* error_locations)
{
    error_str.clear();
    const bech32::DecodeResult dec{bech32::Decode(str)};
    if (dec.encoding == bech32::Encoding::INVALID) {
        auto [error, locations]{bech32::LocateErrors(str)};
        error_str = std::move(error);
        if (error_locations) *error_locations = std::move(locations);
        return std::nullopt;
    }
    if (dec.hrp != hrp) {
        error_str = strprintf("Invalid or unsupported prefix for Bech32m address (expected %s, got %s).", hrp, dec.hrp);
        return std::nullopt;
    }
    if (dec.encoding != bech32::Encoding::BECH32M) {
        error_str = "Dash Bech32m addresses require the Bech32m checksum";
        return std::nullopt;
    }
    std::vector<unsigned char> payload;
    payload.reserve((dec.data.size() * 5) / 8);
    if (!ConvertBits<5, 8, false>([&](unsigned char byte) { payload.push_back(byte); }, dec.data.begin(), dec.data.end())) {
        error_str = "Invalid padding in Bech32m data section";
        return std::nullopt;
    }
    if (payload.empty()) {
        error_str = "Empty Bech32m data section";
        return std::nullopt;
    }
    return Dip18Address{payload[0], std::vector<unsigned char>(payload.begin() + 1, payload.end())};
}

std::string EncodeDestination(const CTxDestination& dest)
{
    return std::visit(DestinationEncoder(Params()), dest);
}

CTxDestination DecodeDestination(const std::string& str, std::string& error_msg, std::vector<int>* error_locations)
{
    return DecodeDestination(str, Params(), error_msg, error_locations);
}

CTxDestination DecodeDestination(const std::string& str)
{
    std::string error_msg;
    return DecodeDestination(str, error_msg);
}

bool IsValidDestinationString(const std::string& str, const CChainParams& params)
{
    std::string error_msg;
    return IsValidDestination(DecodeDestination(str, params, error_msg, nullptr));
}

bool IsValidDestinationString(const std::string& str)
{
    return IsValidDestinationString(str, Params());
}

namespace {
constexpr uint8_t DIP18_TYPE_BYTE_P2PKH = 0xb0;
constexpr uint8_t DIP18_TYPE_BYTE_P2SH  = 0x80;
constexpr size_t  DIP18_PAYLOAD_SIZE    = 21; // 1 type byte + 20-byte HASH160

std::string EncodePlatformBech32m(const CChainParams& params, uint8_t type_byte, const BaseHash<uint160>& hash)
{
    std::vector<uint8_t> payload;
    payload.reserve(DIP18_PAYLOAD_SIZE);
    payload.push_back(type_byte);
    payload.insert(payload.end(), hash.begin(), hash.end());
    std::vector<uint8_t> values;
    values.reserve(((DIP18_PAYLOAD_SIZE * 8) + 4) / 5);
    ConvertBits<8, 5, true>([&](uint8_t v) { values.push_back(v); }, payload.begin(), payload.end());
    return bech32::Encode(bech32::Encoding::BECH32M, params.Bech32PlatformHRP(), values);
}

class PlatformDestinationEncoder
{
private:
    const CChainParams& m_params;

public:
    explicit PlatformDestinationEncoder(const CChainParams& params) : m_params(params) {}

    std::string operator()(const PlatformP2PKHDestination& id) const
    {
        return EncodePlatformBech32m(m_params, DIP18_TYPE_BYTE_P2PKH, id);
    }
    std::string operator()(const PlatformP2SHDestination& id) const
    {
        return EncodePlatformBech32m(m_params, DIP18_TYPE_BYTE_P2SH, id);
    }
    std::string operator()(const CNoDestination&) const { return {}; }
};
} // namespace

bool IsValidPlatformDestination(const PlatformDestination& dest)
{
    return !std::holds_alternative<CNoDestination>(dest);
}

std::string EncodePlatformDestination(const PlatformDestination& dest)
{
    return std::visit(PlatformDestinationEncoder(Params()), dest);
}

PlatformDestination DecodePlatformDestination(const std::string& str, const CChainParams& params, std::string& error_str)
{
    error_str.clear();
    const bech32::DecodeResult dec = bech32::Decode(str);
    if (dec.encoding == bech32::Encoding::INVALID) {
        error_str = "Invalid bech32m encoding";
        return CNoDestination();
    }
    if (dec.encoding != bech32::Encoding::BECH32M) {
        error_str = "DIP-18 Platform addresses require bech32m checksum";
        return CNoDestination();
    }
    if (dec.hrp != params.Bech32PlatformHRP()) {
        error_str = "Invalid Platform HRP for the selected network";
        return CNoDestination();
    }
    std::vector<uint8_t> payload;
    payload.reserve((dec.data.size() * 5) / 8);
    if (!ConvertBits<5, 8, false>([&](uint8_t b) { payload.push_back(b); }, dec.data.begin(), dec.data.end())) {
        error_str = "Invalid Platform address payload encoding";
        return CNoDestination();
    }
    if (payload.size() != DIP18_PAYLOAD_SIZE) {
        error_str = "Invalid Platform address payload length";
        return CNoDestination();
    }
    uint160 hash;
    std::copy(payload.begin() + 1, payload.end(), hash.begin());
    switch (payload[0]) {
    case DIP18_TYPE_BYTE_P2PKH:
        return PlatformP2PKHDestination(hash);
    case DIP18_TYPE_BYTE_P2SH:
        return PlatformP2SHDestination(hash);
    }
    error_str = "Unknown DIP-18 type byte";
    return CNoDestination();
}

PlatformDestination DecodePlatformDestination(const std::string& str, std::string& error_str)
{
    return DecodePlatformDestination(str, Params(), error_str);
}

PlatformDestination DecodePlatformDestination(const std::string& str)
{
    std::string error_str;
    return DecodePlatformDestination(str, error_str);
}

CScript GetScriptForPlatformDestination(const PlatformDestination& dest)
{
    if (const auto* pkh = std::get_if<PlatformP2PKHDestination>(&dest)) {
        return GetScriptForDestination(PKHash(uint160(*pkh)));
    }
    if (const auto* sh = std::get_if<PlatformP2SHDestination>(&dest)) {
        return GetScriptForDestination(ScriptHash(uint160(*sh)));
    }
    return {};
}

PlatformDestination PlatformDestinationFromScript(const CScript& script)
{
    CTxDestination dest;
    if (!ExtractDestination(script, dest)) return CNoDestination();
    if (const auto* pkh = std::get_if<PKHash>(&dest)) {
        return PlatformP2PKHDestination(uint160(*pkh));
    }
    if (const auto* sh = std::get_if<ScriptHash>(&dest)) {
        return PlatformP2SHDestination(uint160(*sh));
    }
    return CNoDestination();
}
