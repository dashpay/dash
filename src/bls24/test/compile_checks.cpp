// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// What the interface accepts and refuses at compile time.

#include <bls24/bls24.h>

#include <test/harness.h>

#include <array>
#include <cstdint>
#include <string>
#include <vector>

namespace {
//! 32 bytes long by value only, as a small-buffer container of 32 bytes can be
struct SizedByValue {
    uint8_t buffer[24];
    uint64_t length;
    const uint8_t* data() const { return buffer; }
    size_t size() const { return length; }
};
static_assert(sizeof(SizedByValue) == 32);

static_assert(std::is_convertible_v<std::array<uint8_t, 32>, bls24::Bytes32>);
static_assert(std::is_convertible_v<uint256, bls24::Bytes32>);
static_assert(!std::is_convertible_v<std::array<uint8_t, 31>, bls24::Bytes32>);
static_assert(!std::is_convertible_v<std::array<uint8_t, 33>, bls24::Bytes32>);
static_assert(!std::is_convertible_v<std::vector<uint8_t>, bls24::Bytes32>);
static_assert(!std::is_convertible_v<std::basic_string<unsigned char>, bls24::Bytes32>);
static_assert(!std::is_convertible_v<SizedByValue, bls24::Bytes32>);
static_assert(!std::is_convertible_v<const uint8_t*, bls24::Bytes32>);
} // namespace
