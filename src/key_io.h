// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-2021 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_KEY_IO_H
#define BITCOIN_KEY_IO_H

#include <addresstype.h>
#include <key.h>
#include <pubkey.h>
#include <span.h>

#include <optional>
#include <string>
#include <vector>

class CChainParams;

CKey DecodeSecret(const std::string& str);
std::string EncodeSecret(const CKey& key);

CExtKey DecodeExtKey(const std::string& str);
std::string EncodeExtKey(const CExtKey& extkey);
CExtPubKey DecodeExtPubKey(const std::string& str);
std::string EncodeExtPubKey(const CExtPubKey& extpubkey);

std::string EncodeDestination(const CTxDestination& dest);
CTxDestination DecodeDestination(const std::string& str);
CTxDestination DecodeDestination(const std::string& str, std::string& error_msg, std::vector<int>* error_locations = nullptr);
bool IsValidDestinationString(const std::string& str);
bool IsValidDestinationString(const std::string& str, const CChainParams& params);

/**
 * BIP 350 addresses: a human-readable part, the version of an output's program, and the program.
 * The script of such an address is OP_<version> <program>.
 *
 * The two functions know what BIP 350 knows of versions 1 to 16: the Bech32m checksum and
 * programs of 2 to 40 bytes. Version 0 and its Bech32 checksum do not exist on Dash. Which
 * programs are Dash addresses is for DecodeDestination to say.
 */
struct ProgramAddress {
    int version;
    std::vector<unsigned char> program;
};
std::string EncodeProgramAddress(const std::string& hrp, int version, Span<const unsigned char> program);
std::optional<ProgramAddress> DecodeProgramAddress(const std::string& str, const std::string& hrp, std::string& error_str, std::vector<int>* error_locations = nullptr);

/**
 * DIP-18 Dash Platform addresses (bech32m).
 *
 * Platform addresses decode to a 20-byte HASH160 prefixed by a type byte:
 *   0xb0 -> Platform P2PKH (addresses of the form dash1k... / tdash1k...)
 *   0x80 -> Platform P2SH  (addresses of the form dash1s... / tdash1s...)
 *
 * Unlike base58 Dash addresses, Platform destinations have no on-chain
 * scriptPubKey: they are only valid as credit output recipients of an
 * asset-lock special transaction (see DIP-27 and src/evo/assetlocktx.h).
 */
struct PlatformP2PKHDestination : public BaseHash<uint160>
{
    PlatformP2PKHDestination() = default;
    explicit PlatformP2PKHDestination(const uint160& hash) : BaseHash(hash) {}
};

struct PlatformP2SHDestination : public BaseHash<uint160>
{
    PlatformP2SHDestination() = default;
    explicit PlatformP2SHDestination(const uint160& hash) : BaseHash(hash) {}
};

using PlatformDestination = std::variant<CNoDestination, PlatformP2PKHDestination, PlatformP2SHDestination>;

bool IsValidPlatformDestination(const PlatformDestination& dest);
std::string EncodePlatformDestination(const PlatformDestination& dest);
PlatformDestination DecodePlatformDestination(const std::string& str);
PlatformDestination DecodePlatformDestination(const std::string& str, std::string& error_str);
PlatformDestination DecodePlatformDestination(const std::string& str, const CChainParams& params, std::string& error_str);

/** The credit output script an asset lock carries for this Platform destination. */
CScript GetScriptForPlatformDestination(const PlatformDestination& dest);
/** Inverse of GetScriptForPlatformDestination; CNoDestination for any other script. */
PlatformDestination PlatformDestinationFromScript(const CScript& script);

#endif // BITCOIN_KEY_IO_H
