// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-2015 The Bitcoin Core developers
// Copyright (c) 2016 BitPay Inc.
// Copyright (c) 2023-2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_INDEX_ADDRESSINDEX_TYPES_H
#define BITCOIN_INDEX_ADDRESSINDEX_TYPES_H

#include <consensus/amount.h>
#include <script/script.h>
#include <serialize.h>
#include <span.h>
#include <uint256.h>
#include <util/std23.h>

#include <algorithm>
#include <chrono>
#include <compare>
#include <optional>
#include <stddef.h>
#include <stdint.h>
#include <tuple>
#include <type_traits>
#include <utility>

struct CAddressIndexKey;
struct CMempoolAddressDelta;
struct CMempoolAddressDeltaKey;

enum class AddressType : uint8_t {
    P2PK_OR_P2PKH = 1,
    P2SH = 2,
    //! An OP_2 <32 bytes> output of a block for which post-quantum outputs are active
    PQ_MERKLE_ROOT = 3,

    UNKNOWN = 0
};
template<> struct is_serializable_enum<AddressType> : std::true_type {};

/**
 * The bytes that name an address of a type: a 160-bit hash, or the 256-bit root of a
 * post-quantum output. In memory they are the first bytes of a uint256 whose rest is zero. On
 * disk a record holds exactly as many as its type has, so a record of a hash type is what it
 * was when no other type existed.
 */
constexpr size_t AddressBytesSize(AddressType type)
{
    return type == AddressType::PQ_MERKLE_ROOT ? uint256::size() : uint160::size();
}

inline uint256 AddressBytes(const uint160& hash)
{
    uint256 bytes;
    std::copy(hash.begin(), hash.end(), bytes.begin());
    return bytes;
}

inline uint160 AddressHash160(const uint256& bytes)
{
    uint160 hash;
    std::copy(bytes.begin(), bytes.begin() + uint160::size(), hash.begin());
    return hash;
}

template <typename Stream>
void SerializeAddressBytes(Stream& s, AddressType type, const uint256& bytes)
{
    s.write(AsBytes(Span{bytes.data(), AddressBytesSize(type)}));
}

template <typename Stream>
void UnserializeAddressBytes(Stream& s, AddressType type, uint256& bytes)
{
    bytes.SetNull();
    s.read(AsWritableBytes(Span{bytes.data(), AddressBytesSize(type)}));
}

using CAddressIndexEntry = std::pair<CAddressIndexKey, CAmount>;
using CMempoolAddressDeltaEntry = std::pair<CMempoolAddressDeltaKey, CMempoolAddressDelta>;

struct CAddressUnspentKey;
struct CAddressUnspentValue;
using CAddressUnspentIndexEntry = std::pair<CAddressUnspentKey, CAddressUnspentValue>;

/**
 * The first height at which an OP_2 <32 bytes> output is a post-quantum address for the address
 * and spent indexes, on the chain of the block they are asked about. Nothing while such outputs
 * are not active for that block. An output of that form in an earlier block is no address:
 * anyone could spend it then.
 */
using PQIndexHeight = std::optional<int>;

inline bool IsPQIndexed(const PQIndexHeight& pq_height, int output_height)
{
    return pq_height && output_height >= *pq_height;
}

struct CMempoolAddressDelta {
public:
    std::chrono::seconds m_time;
    CAmount m_amount;
    uint256 m_prev_hash;
    uint32_t m_prev_out{0};

public:
    CMempoolAddressDelta(std::chrono::seconds time, CAmount amount, uint256 prev_hash, uint32_t prev_out) :
        m_time{time},
        m_amount{amount},
        m_prev_hash{prev_hash},
        m_prev_out{prev_out}
    {
    }

    CMempoolAddressDelta(std::chrono::seconds time, CAmount amount) :
        m_time{time},
        m_amount{amount}
    {
    }
};

struct CMempoolAddressDeltaKey {
public:
    AddressType m_address_type{AddressType::UNKNOWN};
    uint256 m_address_bytes;
    uint256 m_tx_hash;
    uint32_t m_tx_index{0};
    bool m_tx_spent{false};

public:
    CMempoolAddressDeltaKey(AddressType address_type, uint256 address_bytes, uint256 tx_hash, uint32_t tx_index,
                            bool tx_spent) :
        m_address_type{address_type},
        m_address_bytes{address_bytes},
        m_tx_hash{tx_hash},
        m_tx_index{tx_index},
        m_tx_spent{tx_spent} {};

    CMempoolAddressDeltaKey(AddressType address_type, uint256 address_bytes) :
        m_address_type{address_type},
        m_address_bytes{address_bytes} {};
};

struct CMempoolAddressDeltaKeyCompare {
    bool operator()(const CMempoolAddressDeltaKey& a, const CMempoolAddressDeltaKey& b) const
    {
        auto to_tuple = [](const CMempoolAddressDeltaKey& obj) {
            return std::tie(obj.m_address_type, obj.m_address_bytes, obj.m_tx_hash, obj.m_tx_index, obj.m_tx_spent);
        };
        return to_tuple(a) < to_tuple(b);
    }
};

struct CAddressIndexKey {
public:
    AddressType m_address_type{AddressType::UNKNOWN};
    uint256 m_address_bytes;
    int32_t m_block_height{0};
    uint32_t m_block_tx_pos{0};
    uint256 m_tx_hash;
    uint32_t m_tx_index{0};
    bool m_tx_spent{false};

public:
    CAddressIndexKey() { SetNull(); }

    CAddressIndexKey(AddressType address_type, uint256 address_bytes, int32_t block_height, uint32_t block_tx_pos,
                     uint256 tx_hash, uint32_t tx_index, bool tx_spent) :
        m_address_type{address_type},
        m_address_bytes{address_bytes},
        m_block_height{block_height},
        m_block_tx_pos{block_tx_pos},
        m_tx_hash{tx_hash},
        m_tx_index{tx_index},
        m_tx_spent{tx_spent} {};

    void SetNull()
    {
        m_address_type = AddressType::UNKNOWN;
        m_address_bytes.SetNull();
        m_block_height = 0;
        m_block_tx_pos = 0;
        m_tx_hash.SetNull();
        m_tx_index = 0;
        m_tx_spent = false;
    }

public:
    template <typename Stream>
    void Serialize(Stream& s) const
    {
        ser_writedata8(s, std23::to_underlying(m_address_type));
        SerializeAddressBytes(s, m_address_type, m_address_bytes);
        // Heights are stored big-endian for key sorting in LevelDB
        ser_writedata32be(s, m_block_height);
        ser_writedata32be(s, m_block_tx_pos);
        m_tx_hash.Serialize(s);
        ser_writedata32(s, m_tx_index);
        ser_writedata8(s, static_cast<uint8_t>(m_tx_spent));
    }

    template <typename Stream>
    void Unserialize(Stream& s)
    {
        m_address_type = static_cast<AddressType>(ser_readdata8(s));
        UnserializeAddressBytes(s, m_address_type, m_address_bytes);
        m_block_height = static_cast<int32_t>(ser_readdata32be(s));
        m_block_tx_pos = ser_readdata32be(s);
        m_tx_hash.Unserialize(s);
        m_tx_index = ser_readdata32(s);
        m_tx_spent = static_cast<bool>(ser_readdata8(s));
    }
};

struct CAddressIndexIteratorKey {
public:
    AddressType m_address_type{AddressType::UNKNOWN};
    uint256 m_address_bytes;

public:
    CAddressIndexIteratorKey() { SetNull(); }

    CAddressIndexIteratorKey(AddressType address_type, uint256 address_bytes) :
        m_address_type{address_type},
        m_address_bytes{address_bytes} {};

    void SetNull()
    {
        m_address_type = AddressType::UNKNOWN;
        m_address_bytes.SetNull();
    }

public:
    template <typename Stream>
    void Serialize(Stream& s) const
    {
        ser_writedata8(s, std23::to_underlying(m_address_type));
        SerializeAddressBytes(s, m_address_type, m_address_bytes);
    }

    template <typename Stream>
    void Unserialize(Stream& s)
    {
        m_address_type = static_cast<AddressType>(ser_readdata8(s));
        UnserializeAddressBytes(s, m_address_type, m_address_bytes);
    }
};

struct CAddressIndexIteratorHeightKey {
public:
    AddressType m_address_type{AddressType::UNKNOWN};
    uint256 m_address_bytes;
    int32_t m_block_height{0};

public:
    CAddressIndexIteratorHeightKey() { SetNull(); }

    CAddressIndexIteratorHeightKey(AddressType address_type, uint256 address_bytes, int32_t block_height) :
        m_address_type{address_type},
        m_address_bytes{address_bytes},
        m_block_height{block_height} {};

    void SetNull()
    {
        m_address_type = AddressType::UNKNOWN;
        m_address_bytes.SetNull();
        m_block_height = 0;
    }

public:
    template <typename Stream>
    void Serialize(Stream& s) const
    {
        ser_writedata8(s, std23::to_underlying(m_address_type));
        SerializeAddressBytes(s, m_address_type, m_address_bytes);
        ser_writedata32be(s, m_block_height);
    }

    template <typename Stream>
    void Unserialize(Stream& s)
    {
        m_address_type = static_cast<AddressType>(ser_readdata8(s));
        UnserializeAddressBytes(s, m_address_type, m_address_bytes);
        m_block_height = static_cast<int32_t>(ser_readdata32be(s));
    }
};

struct CAddressUnspentKey {
public:
    AddressType m_address_type{AddressType::UNKNOWN};
    uint256 m_address_bytes;
    uint256 m_tx_hash;
    uint32_t m_tx_index{0};

public:
    CAddressUnspentKey() { SetNull(); }

    CAddressUnspentKey(AddressType address_type, uint256 address_bytes, uint256 tx_hash, uint32_t tx_index) :
        m_address_type{address_type},
        m_address_bytes{address_bytes},
        m_tx_hash{tx_hash},
        m_tx_index{tx_index} {};

    void SetNull()
    {
        m_address_type = AddressType::UNKNOWN;
        m_address_bytes.SetNull();
        m_tx_hash.SetNull();
        m_tx_index = 0;
    }

public:
    template <typename Stream>
    void Serialize(Stream& s) const
    {
        ser_writedata8(s, std23::to_underlying(m_address_type));
        SerializeAddressBytes(s, m_address_type, m_address_bytes);
        m_tx_hash.Serialize(s);
        ser_writedata32(s, m_tx_index);
    }

    template <typename Stream>
    void Unserialize(Stream& s)
    {
        m_address_type = static_cast<AddressType>(ser_readdata8(s));
        UnserializeAddressBytes(s, m_address_type, m_address_bytes);
        m_tx_hash.Unserialize(s);
        m_tx_index = ser_readdata32(s);
    }
};

struct CAddressUnspentValue {
public:
    CAmount m_amount{-1};
    CScript m_tx_script;
    int32_t m_block_height{0};

public:
    CAddressUnspentValue() { SetNull(); }

    CAddressUnspentValue(CAmount amount, CScript tx_script, int32_t block_height) :
        m_amount{amount},
        m_tx_script{tx_script},
        m_block_height{block_height} {};

    void SetNull()
    {
        m_amount = -1;
        m_tx_script.clear();
        m_block_height = 0;
    }

    bool IsNull() const { return (m_amount == -1); }

public:
    SERIALIZE_METHODS(CAddressUnspentValue, obj) { READWRITE(obj.m_amount, obj.m_tx_script, obj.m_block_height); }
};

#endif // BITCOIN_INDEX_ADDRESSINDEX_TYPES_H
