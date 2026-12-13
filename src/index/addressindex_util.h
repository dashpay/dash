// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_INDEX_ADDRESSINDEX_UTIL_H
#define BITCOIN_INDEX_ADDRESSINDEX_UTIL_H

#include <cstdint>

class CScript;
class uint256;
enum class AddressType : uint8_t;

/** The address a script pays, as the indexes name it. pq_output: see IsPQIndexed(). */
bool AddressBytesFromScript(const CScript& script, AddressType& address_type, uint256& address_bytes, bool pq_output);

#endif // BITCOIN_INDEX_ADDRESSINDEX_UTIL_H
