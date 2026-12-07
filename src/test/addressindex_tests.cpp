// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <hash.h>
#include <index/addressindex_types.h>
#include <index/addressindex_util.h>
#include <index/spentindex_types.h>
#include <key.h>
#include <script/script.h>
#include <streams.h>
#include <test/util/setup_common.h>
#include <txmempool.h>
#include <uint256.h>
#include <util/strencodings.h>

#include <boost/test/unit_test.hpp>

#include <string>
#include <vector>

namespace {
const std::string HASH_HEX{"000102030405060708090a0b0c0d0e0f10111213"};
const std::string ROOT_HEX{"a0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebf"};
const std::string TXID_HEX{"404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f"};

const uint256 HASH{AddressBytes(uint160{ParseHex(HASH_HEX)})};
const uint256 ROOT{ParseHex(ROOT_HEX)};
const uint256 TXID{ParseHex(TXID_HEX)};

template <typename T>
std::string Serialized(const T& obj)
{
    DataStream stream;
    stream << obj;
    return HexStr(stream);
}

template <typename T>
T Unserialized(const std::string& hex)
{
    // The object held a root before, as one that an iterator reads keys into does
    T obj;
    obj.m_address_bytes = ROOT;
    DataStream stream{ParseHex(hex)};
    stream >> obj;
    BOOST_CHECK(stream.empty());
    return obj;
}

std::string TypeHex(AddressType type) { return HexStr(std::vector<uint8_t>{static_cast<uint8_t>(type)}); }
} // namespace

BOOST_FIXTURE_TEST_SUITE(addressindex_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(a_hash_address_is_keyed_by_its_twenty_bytes)
{
    // Every type but the post-quantum one, a value that no version assigned included
    for (const AddressType type :
         {AddressType::UNKNOWN, AddressType::P2PK_OR_P2PKH, AddressType::P2SH, AddressType{4}, AddressType{255}}) {
        const std::string prefix{TypeHex(type) + HASH_HEX};

        const std::string history{prefix + "01020304" + "0a0b0c0d" + TXID_HEX + "07000000" + "01"};
        BOOST_CHECK_EQUAL(Serialized(CAddressIndexKey{type, HASH, 0x01020304, 0x0a0b0c0d, TXID, 7, true}), history);
        BOOST_CHECK_EQUAL(history.size(), 2 * 66U);
        const auto key{Unserialized<CAddressIndexKey>(history)};
        BOOST_CHECK(key.m_address_type == type && key.m_address_bytes == HASH && key.m_block_height == 0x01020304 &&
                    key.m_block_tx_pos == 0x0a0b0c0d && key.m_tx_hash == TXID && key.m_tx_index == 7 && key.m_tx_spent);

        BOOST_CHECK_EQUAL(Serialized(CAddressIndexIteratorKey{type, HASH}), prefix);
        BOOST_CHECK_EQUAL(Serialized(CAddressIndexIteratorHeightKey{type, HASH, 0x01020304}), prefix + "01020304");

        const std::string unspent{prefix + TXID_HEX + "07000000"};
        BOOST_CHECK_EQUAL(Serialized(CAddressUnspentKey{type, HASH, TXID, 7}), unspent);
        BOOST_CHECK_EQUAL(unspent.size(), 2 * 57U);
        const auto unspent_key{Unserialized<CAddressUnspentKey>(unspent)};
        BOOST_CHECK(unspent_key.m_address_type == type && unspent_key.m_address_bytes == HASH &&
                    unspent_key.m_tx_hash == TXID && unspent_key.m_tx_index == 7);

        const std::string spent{TXID_HEX + "07000000" + "04030201" + "0807060504030201" + prefix};
        BOOST_CHECK_EQUAL(Serialized(CSpentIndexValue{TXID, 7, 0x01020304, 0x0102030405060708, type, HASH}), spent);
        BOOST_CHECK_EQUAL(spent.size(), 2 * 69U);
        const auto value{Unserialized<CSpentIndexValue>(spent)};
        BOOST_CHECK(value.m_tx_hash == TXID && value.m_tx_index == 7 && value.m_block_height == 0x01020304 &&
                    value.m_amount == 0x0102030405060708 && value.m_address_type == type && value.m_address_bytes == HASH);
    }
}

BOOST_AUTO_TEST_CASE(a_post_quantum_address_is_keyed_by_its_root)
{
    const AddressType type{AddressType::PQ_MERKLE_ROOT};
    const std::string prefix{"03" + ROOT_HEX};

    const std::string history{prefix + "01020304" + "0a0b0c0d" + TXID_HEX + "07000000" + "00"};
    BOOST_CHECK_EQUAL(Serialized(CAddressIndexKey{type, ROOT, 0x01020304, 0x0a0b0c0d, TXID, 7, false}), history);
    const auto key{Unserialized<CAddressIndexKey>(history)};
    BOOST_CHECK(key.m_address_type == type && key.m_address_bytes == ROOT && key.m_block_height == 0x01020304 &&
                key.m_block_tx_pos == 0x0a0b0c0d && key.m_tx_hash == TXID && key.m_tx_index == 7 && !key.m_tx_spent);

    BOOST_CHECK_EQUAL(Serialized(CAddressIndexIteratorKey{type, ROOT}), prefix);
    BOOST_CHECK_EQUAL(Serialized(CAddressIndexIteratorHeightKey{type, ROOT, 0x01020304}), prefix + "01020304");

    const std::string unspent{prefix + TXID_HEX + "07000000"};
    BOOST_CHECK_EQUAL(Serialized(CAddressUnspentKey{type, ROOT, TXID, 7}), unspent);
    const auto unspent_key{Unserialized<CAddressUnspentKey>(unspent)};
    BOOST_CHECK(unspent_key.m_address_type == type && unspent_key.m_address_bytes == ROOT &&
                unspent_key.m_tx_hash == TXID && unspent_key.m_tx_index == 7);

    const std::string spent{TXID_HEX + "07000000" + "04030201" + "0807060504030201" + prefix};
    BOOST_CHECK_EQUAL(Serialized(CSpentIndexValue{TXID, 7, 0x01020304, 0x0102030405060708, type, ROOT}), spent);
    const auto value{Unserialized<CSpentIndexValue>(spent)};
    BOOST_CHECK(value.m_address_type == type && value.m_address_bytes == ROOT && value.m_amount == 0x0102030405060708);

    // Two roots that begin with the same twenty bytes are two addresses, on disk and in the mempool
    uint256 other{ROOT};
    *(other.end() - 1) ^= 1;
    BOOST_CHECK(Serialized(CAddressIndexIteratorKey{type, other}) != prefix);
    const CMempoolAddressDeltaKeyCompare less;
    BOOST_CHECK(less(CMempoolAddressDeltaKey{type, other}, CMempoolAddressDeltaKey{type, ROOT}) !=
                less(CMempoolAddressDeltaKey{type, ROOT}, CMempoolAddressDeltaKey{type, other}));
}

BOOST_AUTO_TEST_CASE(the_address_of_a_script)
{
    const std::vector<uint8_t> hash{ParseHex(HASH_HEX)};
    const std::vector<uint8_t> root{ParseHex(ROOT_HEX)};
    CKey key;
    key.MakeNewKey(/*fCompressed=*/true);
    const CPubKey pubkey{key.GetPubKey()};

    const CScript p2pkh{CScript() << OP_DUP << OP_HASH160 << hash << OP_EQUALVERIFY << OP_CHECKSIG};
    const CScript p2sh{CScript() << OP_HASH160 << hash << OP_EQUAL};
    const CScript p2pk{CScript() << ToByteVector(pubkey) << OP_CHECKSIG};
    const CScript pq{CScript() << OP_2 << root};

    for (const bool pq_output : {false, true}) {
        AddressType type{AddressType::UNKNOWN};
        uint256 bytes{ROOT};
        BOOST_CHECK(AddressBytesFromScript(p2pkh, type, bytes, pq_output));
        BOOST_CHECK(type == AddressType::P2PK_OR_P2PKH && bytes == HASH);
        bytes = ROOT;
        BOOST_CHECK(AddressBytesFromScript(p2sh, type, bytes, pq_output));
        BOOST_CHECK(type == AddressType::P2SH && bytes == HASH);
        bytes = ROOT;
        BOOST_CHECK(AddressBytesFromScript(p2pk, type, bytes, pq_output));
        BOOST_CHECK(type == AddressType::P2PK_OR_P2PKH && bytes == AddressBytes(Hash160(pubkey)));

        // An OP_2 <32 bytes> script is an address only where the caller says the output is one
        BOOST_CHECK_EQUAL(AddressBytesFromScript(pq, type, bytes, pq_output), pq_output);
        BOOST_CHECK(type == (pq_output ? AddressType::PQ_MERKLE_ROOT : AddressType::UNKNOWN));
        BOOST_CHECK(bytes == (pq_output ? ROOT : uint256{}));

        // and nothing near it is one anywhere
        for (const CScript& script : {CScript() << OP_2 << hash, CScript() << OP_2 << std::vector<uint8_t>(33, 1),
                                      CScript() << OP_1 << root, CScript() << OP_3 << root,
                                      CScript() << OP_2 << root << OP_DROP, CScript() << OP_RETURN << root, CScript{}}) {
            BOOST_CHECK(!AddressBytesFromScript(script, type, bytes, pq_output));
            BOOST_CHECK(type == AddressType::UNKNOWN && bytes.IsNull());
        }
    }
}

BOOST_AUTO_TEST_CASE(an_output_is_indexed_from_the_activation_height)
{
    BOOST_CHECK(!IsPQIndexed(std::nullopt, 0));
    BOOST_CHECK(!IsPQIndexed(std::nullopt, 100));
    BOOST_CHECK(!IsPQIndexed(std::nullopt, MEMPOOL_HEIGHT));
    BOOST_CHECK(!IsPQIndexed(100, 0));
    BOOST_CHECK(!IsPQIndexed(100, 99));
    BOOST_CHECK(IsPQIndexed(100, 100));
    BOOST_CHECK(IsPQIndexed(100, 101));
    BOOST_CHECK(IsPQIndexed(100, MEMPOOL_HEIGHT));
    BOOST_CHECK(IsPQIndexed(0, 0));
}

BOOST_AUTO_TEST_SUITE_END()
