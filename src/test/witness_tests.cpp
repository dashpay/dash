// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <addresstype.h>
#include <coins.h>
#include <consensus/amount.h>
#include <consensus/consensus.h>
#include <consensus/merkle.h>
#include <consensus/tx_check.h>
#include <consensus/tx_verify.h>
#include <consensus/validation.h>
#include <core_io.h>
#include <crypto/sha256.h>
#include <evo/cbtx.h>
#include <evo/specialtx.h>
#include <hash.h>
#include <key.h>
#include <policy/policy.h>
#include <primitives/block.h>
#include <primitives/transaction.h>
#include <psbt.h>
#include <script/interpreter.h>
#include <script/script.h>
#include <script/sign.h>
#include <script/signingprovider.h>
#include <serialize.h>
#include <span.h>
#include <streams.h>
#include <test/util/setup_common.h>
#include <uint256.h>
#include <univalue.h>
#include <util/error.h>
#include <util/strencodings.h>
#include <util/translation.h>
#include <validation.h>

#include <boost/test/unit_test.hpp>

#include <cstddef>
#include <cstdint>
#include <initializer_list>
#include <ios>
#include <iterator>
#include <map>
#include <memory>
#include <utility>
#include <vector>

namespace {
using valtype = std::vector<unsigned char>;

uint256 Sha(const std::string& data)
{
    uint256 out;
    CSHA256().Write(UCharCast(data.data()), data.size()).Finalize(out.begin());
    return out;
}

valtype Bytes(const DataStream& ss) { return valtype{UCharCast(ss.data()), UCharCast(ss.data()) + ss.size()}; }

template <typename T>
valtype Ser(const T& obj)
{
    DataStream ss;
    ss << obj;
    return Bytes(ss);
}

template <typename T>
bool ReadsWhole(const valtype& bytes, T&& obj)
{
    DataStream ss{bytes};
    ss >> obj;
    return ss.empty();
}

const CScript P2PKH{CScript{} << OP_DUP << OP_HASH160
                              << valtype{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19}
                              << OP_EQUALVERIFY << OP_CHECKSIG};
const CScript LEGACY_SCRIPT_SIG{CScript{} << valtype(71, 0x30) << valtype(33, 0x02)};

struct OtherParams {
};

//! Test vector 1 of the DIP in the extended form
const std::string LEGACY_AND_WITNESS_INPUT_HEX{
    "030000000001023e23e8160039594a33894f6564e1b1348bbd7a0088d42c4acb73eeaed59c009d000000006a473030303030"
    "3030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030"
    "3030303030303030303030303030303021020202020202020202020202020202020202020202020202020202020202020202"
    "feffffff2e7d2c03a9507ae265ecf5b5356885a53393a2029d241394997265a1a25aefc60500000000feffffff0201000000"
    "000000001976a914000102030405060708090a0b0c0d0e0f1011121388ac02000000000000002252204813494d137e1631bb"
    "a301d5acab6e7bb7aa74ce1185d456565ef51d737677b20003fd250244444444444444444444444444444444444444444444"
    "4444444444444444444444444444444444444444444444444444444444444444444444444444444444444444444444444444"
    "4444444444444444444444444444444444444444444444444444444444444444444444444444444444444444444444444444"
    "4444444444444444444444444444444444444444444444444444444444444444444444444444444444444444444444444444"
    "4444444444444444444444444444444444444444444444444444444444444444444444444444444444444444444444444444"
    "4444444444444444444444444444444444444444444444444444444444444444444444444444444444444444444444444444"
    "4444444444444444444444444444444444444444444444444444444444444444444444444444444444444444444444444444"
    "4444444444444444444444444444444444444444444444444444444444444444444444444444444444444444444444444444"
    "4444444444444444444444444444444444444444444444444444444444444444444444444444444444444444444444444444"
    "4444444444444444444444444444444444444444444444444444444444444444444444444444444444444444444444444444"
    "4444444444444444444444444444444444444444444444444444444444444444444444444444444444444444444444444444"
    "4444444444444444444444444444444444444444444444444444443331015555555555555555555555555555555555555555"
    "55555555555555555555555555555555555555555555555555555555ac21d166666666666666666666666666666666666666"
    "6666666666666666666666666600000000"};

//! Test vector 3 of the DIP
const std::string NO_WITNESS_HEX{
    "030000000118ac3e7343f016890c510e93f935261169d9e3f565436429830faf0934f4f8e4020000006a473030303030"
    "3030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030"
    "3030303030303030303030303030303021020202020202020202020202020202020202020202020202020202020202020202"
    "feffffff0103000000000000001976a914000102030405060708090a0b0c0d0e0f1011121388ac00000000"};

//! Test vector 1 of the DIP
CMutableTransaction LegacyAndWitnessInput()
{
    CMutableTransaction tx;
    tx.nVersion = 3;
    tx.nType = TRANSACTION_NORMAL;
    tx.vin.emplace_back(COutPoint{Txid::FromUint256(Sha("b")), 0}, LEGACY_SCRIPT_SIG, 0xfffffffe);
    tx.vin.emplace_back(COutPoint{Txid::FromUint256(Sha("c")), 5}, CScript{}, 0xfffffffe);
    valtype leaf{0x31, 0x01};
    leaf.insert(leaf.end(), 48, 0x55);
    leaf.push_back(0xac);
    valtype control{0xd1};
    control.insert(control.end(), 32, 0x66);
    tx.vin[1].scriptWitness.stack = {valtype(549, 0x44), leaf, control};
    tx.vout.emplace_back(1, P2PKH);
    const uint256 root{Sha("root")};
    tx.vout.emplace_back(2, CScript{} << OP_2 << valtype{root.begin(), root.end()});
    return tx;
}

//! Test vector 2 of the DIP
CMutableTransaction OneWitnessInput()
{
    CMutableTransaction tx;
    tx.nVersion = 3;
    tx.nType = TRANSACTION_NORMAL;
    tx.vin.emplace_back(COutPoint{Txid::FromUint256(Sha("a")), 1}, CScript{}, 0xfffffffe);
    valtype leaf{0x21, 0x01};
    leaf.insert(leaf.end(), 48, 0x33);
    leaf.push_back(0xac);
    tx.vin[0].scriptWitness.stack = {valtype(5778, 0x11), leaf, valtype{0xd1}};
    tx.vout.emplace_back(12345678, P2PKH);
    tx.nLockTime = 777;
    return tx;
}

//! Test vector 3 of the DIP
CMutableTransaction NoWitness()
{
    CMutableTransaction tx;
    tx.nVersion = 3;
    tx.nType = TRANSACTION_NORMAL;
    tx.vin.emplace_back(COutPoint{Txid::FromUint256(Sha("d")), 2}, LEGACY_SCRIPT_SIG, 0xfffffffe);
    tx.vout.emplace_back(3, P2PKH);
    return tx;
}

int64_t VirtualSize(const CTransaction& tx)
{
    return (GetTransactionWeight(tx) + WITNESS_SCALE_FACTOR - 1) / WITNESS_SCALE_FACTOR;
}
} // namespace

BOOST_FIXTURE_TEST_SUITE(witness_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(transaction_without_witness_serializes_as_before)
{
    CMutableTransaction mtx;
    mtx.nVersion = 3;
    mtx.nType = TRANSACTION_PROVIDER_REGISTER;
    mtx.vin.emplace_back(COutPoint{Txid::FromUint256(uint256::ONE), 7}, CScript{} << valtype(72, 1) << valtype(33, 2));
    mtx.vout.emplace_back(5 * COIN, P2PKH);
    mtx.nLockTime = 99;
    mtx.vExtraPayload = {1, 2, 3};

    DataStream expected;
    expected << int32_t{3 | (1 << 16)} << mtx.vin << mtx.vout << mtx.nLockTime << mtx.vExtraPayload;
    const valtype bytes{Bytes(expected)};

    const CTransaction tx{mtx};
    BOOST_CHECK(Ser(mtx) == bytes);
    BOOST_CHECK(Ser(tx) == bytes);
    BOOST_CHECK(Ser(TX_WITH_WITNESS(tx)) == bytes);
    BOOST_CHECK(Ser(TX_NO_WITNESS(tx)) == bytes);
    BOOST_CHECK(Ser(TX_WITH_WITNESS(mtx)) == bytes);
    BOOST_CHECK(!tx.HasWitness());
    BOOST_CHECK(!mtx.HasWitness());
    BOOST_CHECK_EQUAL(tx.GetTotalSize(), bytes.size());
    BOOST_CHECK_EQUAL(GetTransactionWeight(tx), WITNESS_SCALE_FACTOR * static_cast<int32_t>(bytes.size()));
    BOOST_CHECK(tx.GetHash().ToUint256() == Hash(bytes));
    BOOST_CHECK(tx.GetWitnessHash().ToUint256() == Hash(bytes));

    for (const TransactionSerParams& params : {TX_WITH_WITNESS, TX_NO_WITNESS}) {
        CMutableTransaction read;
        BOOST_CHECK(ReadsWhole(bytes, params(read)));
        BOOST_CHECK(Ser(read) == bytes);
        BOOST_CHECK(!read.HasWitness());
    }
    CMutableTransaction read;
    BOOST_CHECK(ReadsWhole(bytes, read));
    BOOST_CHECK(Ser(read) == bytes);
}

BOOST_AUTO_TEST_CASE(extended_serialization_matches_the_dip_vectors)
{
    struct Vector {
        CMutableTransaction mtx;
        std::string txid;
        std::string wtxid;
        unsigned int base_size;
        unsigned int total_size;
        int32_t weight;
        int64_t vsize;
    };
    const Vector vectors[]{
        {LegacyAndWitnessInput(), "7c33fd164fb4fff5aee5c48cb4eeb778e85a85e429432bbde3641ca4bfbc3477",
         "4f8ea74850915291eb9fe8217cde3d41323e582da7c29761d679acf4e970e18e", 275, 917, 5042, 316},
        {OneWitnessInput(), "4c4033f16ce8bb93a5d9343a02e4c2f73827582b6fddcdfd9f05d958d3705ba5",
         "cbd081c468cc5ce3450bd3f9a9414e5f77c8606a27014329e22649da5418eb3a", 85, 5923, 7198, 450},
        {NoWitness(), "9edce9dc0565f98ba68092b92c653467431accbeca64bd9578f0eca60fbc81e5",
         "9edce9dc0565f98ba68092b92c653467431accbeca64bd9578f0eca60fbc81e5", 191, 191, 3056, 191},
    };
    BOOST_CHECK_EQUAL(HexStr(Ser(TX_WITH_WITNESS(vectors[0].mtx))), LEGACY_AND_WITNESS_INPUT_HEX);
    BOOST_CHECK_EQUAL(HexStr(Ser(TX_WITH_WITNESS(vectors[2].mtx))), NO_WITNESS_HEX);
    BOOST_CHECK(vectors[0].mtx.vin[1].scriptSig.empty());
    BOOST_CHECK(vectors[1].mtx.vin[0].scriptSig.empty());

    for (const Vector& v : vectors) {
        const CTransaction tx{v.mtx};
        BOOST_CHECK_EQUAL(tx.HasWitness(), v.base_size != v.total_size);
        BOOST_CHECK_EQUAL(v.mtx.HasWitness(), tx.HasWitness());

        // version and type, marker and flag, inputs, outputs, a witness for each input, lock time
        DataStream expected;
        expected << int32_t{3};
        if (tx.HasWitness()) expected << uint8_t{0} << uint8_t{1};
        expected << tx.vin << tx.vout;
        if (tx.HasWitness()) {
            for (const CTxIn& in : tx.vin)
                expected << in.scriptWitness.stack;
        }
        expected << tx.nLockTime;
        const valtype extended{Bytes(expected)};
        BOOST_CHECK(Ser(TX_WITH_WITNESS(tx)) == extended);
        BOOST_CHECK(Ser(TX_WITH_WITNESS(v.mtx)) == extended);

        // A stream that names no form, and the txid, use the form without witnesses
        DataStream expected_base;
        expected_base << int32_t{3} << tx.vin << tx.vout << tx.nLockTime;
        const valtype base{Bytes(expected_base)};
        BOOST_CHECK(Ser(TX_NO_WITNESS(tx)) == base);
        BOOST_CHECK(Ser(tx) == base);
        BOOST_CHECK(Ser(v.mtx) == base);
        BOOST_CHECK(tx.GetHash().ToUint256() == Hash(base));
        BOOST_CHECK(v.mtx.GetHash() == tx.GetHash());
        // The wtxid is the hash of the transaction as serialized with its witnesses
        BOOST_CHECK(tx.GetWitnessHash().ToUint256() == Hash(extended));

        // A stream takes the form from the nearest transaction parameters around it, whatever else it carries
        const OtherParams other;
        const auto through{[&tx](const auto&... params) {
            DataStream ss;
            ParamsStream{ss, params...} << tx;
            return Bytes(ss);
        }};
        BOOST_CHECK(through(other, TX_WITH_WITNESS) == extended);
        BOOST_CHECK(through(TX_WITH_WITNESS, other) == extended);
        BOOST_CHECK(through(TX_WITH_WITNESS, TX_NO_WITNESS) == extended);
        BOOST_CHECK(through(TX_NO_WITNESS, TX_WITH_WITNESS) == base);
        BOOST_CHECK(through(other) == base);

        BOOST_CHECK_EQUAL(tx.GetHash().ToString(), v.txid);
        BOOST_CHECK_EQUAL(tx.GetWitnessHash().ToString(), v.wtxid);
        BOOST_CHECK_EQUAL(base.size(), v.base_size);
        BOOST_CHECK_EQUAL(extended.size(), v.total_size);
        BOOST_CHECK_EQUAL(tx.GetTotalSize(), v.total_size);
        BOOST_CHECK_EQUAL(GetTransactionWeight(tx), v.weight);
        BOOST_CHECK_EQUAL(VirtualSize(tx), v.vsize);

        {
            DataStream ss{extended};
            const CTransaction read{deserialize, TX_WITH_WITNESS, ss};
            BOOST_CHECK(ss.empty());
            BOOST_CHECK(read.GetHash() == tx.GetHash());
            BOOST_CHECK(read.GetWitnessHash() == tx.GetWitnessHash());
            BOOST_REQUIRE_EQUAL(read.vin.size(), tx.vin.size());
            for (size_t i = 0; i < tx.vin.size(); ++i) {
                BOOST_CHECK(read.vin[i].scriptWitness.stack == tx.vin[i].scriptWitness.stack);
            }
        }
        // The form without witnesses is read the same by both readers; the copy without witnesses
        // has the txid of the transaction, and its wtxid is that txid
        for (const TransactionSerParams& params : {TX_WITH_WITNESS, TX_NO_WITNESS}) {
            DataStream ss{base};
            const CTransaction read{deserialize, params, ss};
            BOOST_CHECK(ss.empty());
            BOOST_CHECK(read.GetHash() == tx.GetHash());
            BOOST_CHECK(read.GetWitnessHash().ToUint256() == tx.GetHash().ToUint256());
            BOOST_CHECK(!read.HasWitness());
        }
        if (!tx.HasWitness()) continue;
        // A reader that was not asked for witnesses does not read the extended form as this transaction
        for (const bool named : {true, false}) {
            CMutableTransaction read;
            bool same{false};
            try {
                same = (named ? ReadsWhole(extended, TX_NO_WITNESS(read)) : ReadsWhole(extended, read)) &&
                       read.GetHash() == tx.GetHash();
            } catch (const std::ios_base::failure&) {
            }
            BOOST_CHECK(!same);
        }
    }

    // A special transaction keeps its payload behind the lock time
    CMutableTransaction special{LegacyAndWitnessInput()};
    special.nType = TRANSACTION_PROVIDER_UPDATE_SERVICE;
    special.vExtraPayload = {9, 8, 7, 6};
    DataStream expected;
    expected << int32_t{3 | (2 << 16)} << uint8_t{0} << uint8_t{1} << special.vin << special.vout;
    for (const CTxIn& in : special.vin)
        expected << in.scriptWitness.stack;
    expected << special.nLockTime << special.vExtraPayload;
    const valtype bytes{Bytes(expected)};
    BOOST_CHECK(Ser(TX_WITH_WITNESS(special)) == bytes);
    BOOST_CHECK(CTransaction{special}.GetWitnessHash().ToUint256() == Hash(bytes));
    CMutableTransaction read;
    BOOST_CHECK(ReadsWhole(bytes, TX_WITH_WITNESS(read)));
    BOOST_CHECK(read.vExtraPayload == special.vExtraPayload);
    BOOST_REQUIRE_EQUAL(read.vin.size(), special.vin.size());
    BOOST_CHECK(read.vin[1].scriptWitness.stack == special.vin[1].scriptWitness.stack);
    BOOST_CHECK(read.GetHash() == special.GetHash());
    // An object that is read into keeps nothing of the transaction it held
    const CMutableTransaction plain{LegacyAndWitnessInput()};
    BOOST_CHECK(ReadsWhole(Ser(TX_WITH_WITNESS(plain)), TX_WITH_WITNESS(read)));
    BOOST_CHECK(read.vExtraPayload.empty());
    BOOST_CHECK(read.GetHash() == plain.GetHash());
}

BOOST_AUTO_TEST_CASE(witness_hash)
{
    // Another witness, or none, changes the wtxid and not the txid
    const CTransaction tx{LegacyAndWitnessInput()};
    CMutableTransaction other{LegacyAndWitnessInput()};
    other.vin[1].scriptWitness.stack[0][0] ^= 1;
    BOOST_CHECK(CTransaction{other}.GetHash() == tx.GetHash());
    BOOST_CHECK(CTransaction{other}.GetWitnessHash() != tx.GetWitnessHash());
    other.vin[1].scriptWitness.SetNull();
    BOOST_CHECK(CTransaction{other}.GetHash() == tx.GetHash());
    BOOST_CHECK(CTransaction{other}.GetWitnessHash().ToUint256() == tx.GetHash().ToUint256());
    // A witness of one empty item is a witness
    other.vin[1].scriptWitness.stack = {valtype{}};
    BOOST_CHECK(CTransaction{other}.HasWitness());
    BOOST_CHECK(CTransaction{other}.GetWitnessHash().ToUint256() != tx.GetHash().ToUint256());

    // An asset unlock is never serialized with witnesses. Its wtxid is the hash of the whole
    // transaction, which for payload version 2 or later is not its txid: the instance hash
    CMutableTransaction unlock;
    unlock.nVersion = 3;
    unlock.nType = TRANSACTION_ASSET_UNLOCK;
    unlock.vout.emplace_back(COIN, P2PKH);
    for (const uint8_t payload_version : {uint8_t{1}, uint8_t{2}}) {
        unlock.vExtraPayload = valtype(ASSET_UNLOCK_PAYLOAD_SIZE, 7);
        unlock.vExtraPayload[0] = payload_version;
        const CTransaction unlock_tx{unlock};
        const uint256 whole{Hash(Ser(TX_NO_WITNESS(unlock_tx)))};
        BOOST_CHECK(unlock_tx.GetWitnessHash().ToUint256() == whole);
        BOOST_CHECK_EQUAL(unlock_tx.GetHash().ToUint256() == whole, payload_version == 1);
        // A witness that such a transaction holds is not serialized, nor hashed
        CMutableTransaction with_witness{unlock};
        with_witness.vin.emplace_back(COutPoint{Txid::FromUint256(uint256::ONE), 0});
        const CTransaction without_tx{with_witness};
        with_witness.vin[0].scriptWitness.stack = {valtype{1}};
        const CTransaction with_tx{with_witness};
        BOOST_CHECK(with_tx.HasWitness());
        BOOST_CHECK(with_tx.GetWitnessHash() == without_tx.GetWitnessHash());
        BOOST_CHECK(with_tx.GetHash() == without_tx.GetHash());
    }
}

BOOST_AUTO_TEST_CASE(malformed_extended_serializations_are_refused)
{
    const CMutableTransaction tx{LegacyAndWitnessInput()};
    const auto read{[](const DataStream& bytes) {
        CMutableTransaction out;
        return ReadsWhole(Bytes(bytes), TX_WITH_WITNESS(out));
    }};

    for (const uint8_t flag : {uint8_t{2}, uint8_t{3}, uint8_t{0x80}}) {
        DataStream ss;
        ss << int32_t{3} << uint8_t{0} << flag << tx.vin << tx.vout;
        for (const CTxIn& in : tx.vin)
            ss << in.scriptWitness.stack;
        ss << tx.nLockTime;
        BOOST_CHECK_THROW(read(ss), std::ios_base::failure);
    }
    {
        // The extended form with no witness in it
        DataStream ss;
        ss << int32_t{3} << uint8_t{0} << uint8_t{1} << tx.vin << tx.vout;
        for (size_t i = 0; i < tx.vin.size(); ++i)
            ss << std::vector<valtype>{};
        ss << tx.nLockTime;
        BOOST_CHECK_THROW(read(ss), std::ios_base::failure);
    }
    {
        // Fewer witnesses than inputs
        DataStream ss;
        ss << int32_t{3} << uint8_t{0} << uint8_t{1} << tx.vin << tx.vout << tx.vin[1].scriptWitness.stack << tx.nLockTime;
        BOOST_CHECK_THROW(read(ss), std::ios_base::failure);
    }
    {
        DataStream ss;
        ss << int32_t{3} << uint8_t{0} << uint8_t{1} << tx.vin << tx.vout << std::vector<valtype>{}
           << std::vector<valtype>(MAX_WITNESS_ITEMS) << tx.nLockTime;
        BOOST_CHECK(read(ss));
    }
    {
        // One item more is refused at the count: the items are not looked at, and here they are not even there
        DataStream ss;
        ss << int32_t{3} << uint8_t{0} << uint8_t{1} << tx.vin << tx.vout << std::vector<valtype>{}
           << COMPACTSIZE(uint64_t{MAX_WITNESS_ITEMS} + 1);
        BOOST_CHECK_EXCEPTION(read(ss), std::ios_base::failure, HasReason("Vector length limit exceeded"));
    }
    {
        // A reader with a bound on witness bytes stops at the count of the witness that passes it:
        // no item of the second witness is read, and nothing comes off the bound for it
        CMutableTransaction wide;
        wide.vin.resize(3);
        for (CTxIn& in : wide.vin)
            in.scriptWitness.stack.resize(MAX_WITNESS_ITEMS);
        wide.vout.emplace_back(1, P2PKH);
        const uint64_t witness_size{::GetSerializeSize(wide.vin[0].scriptWitness.stack)};
        BOOST_CHECK_EQUAL(witness_size, GetSizeOfCompactSize(MAX_WITNESS_ITEMS) + MAX_WITNESS_ITEMS);
        uint64_t budget{2 * witness_size - 1};
        const TransactionSerParams bounded{.allow_witness = true, .witness_budget = &budget};
        DataStream ss;
        ss << TX_WITH_WITNESS(wide);
        CMutableTransaction out;
        BOOST_CHECK_EXCEPTION(ss >> bounded(out), std::ios_base::failure, HasReason("Witness size limit exceeded"));
        BOOST_CHECK_EQUAL(ss.size(), MAX_WITNESS_ITEMS + witness_size + sizeof(wide.nLockTime));
        BOOST_CHECK_EQUAL(budget, witness_size - 1);
        BOOST_REQUIRE_EQUAL(out.vin.size(), wide.vin.size());
        BOOST_CHECK(out.vin[1].scriptWitness.IsNull());
    }
    {
        // What an item declares as its length comes off the bound before its bytes are read: an
        // item that declares more than is left is refused although its bytes are not there, and
        // with one byte more the read fails where the bytes end. The byte of an item's length
        // comes off with the count, also for an item without bytes.
        const auto refused = [&](uint64_t first, uint64_t second, uint64_t budget) {
            DataStream ss;
            ss << int32_t{3} << uint8_t{0} << uint8_t{1} << tx.vin << tx.vout << COMPACTSIZE(uint64_t{2})
               << valtype(first) << COMPACTSIZE(second);
            const TransactionSerParams bounded{.allow_witness = true, .witness_budget = &budget};
            CMutableTransaction out;
            try {
                ss >> bounded(out);
            } catch (const std::ios_base::failure& e) {
                const bool by_bound{HasReason("Witness size limit exceeded")(e)};
                BOOST_CHECK(by_bound || HasReason("end of data")(e));
                return std::make_pair(by_bound, budget);
            }
            BOOST_ERROR("read a transaction that is not whole");
            return std::make_pair(false, budget);
        };
        // one byte for the count, 11 for the first item, 3 + 300 for the second
        BOOST_CHECK(refused(10, 300, 314) == std::make_pair(true, uint64_t{301}));
        BOOST_CHECK(refused(10, 300, 315) == std::make_pair(false, uint64_t{0}));
        BOOST_CHECK(refused(10, 0, 12) == std::make_pair(true, uint64_t{9}));
        BOOST_CHECK(refused(10, 0, 13) == std::make_pair(false, uint64_t{0}));
        // However much an item declares and however little is left: one of as many bytes as are
        // made room for at a time, or of the largest size there is, is refused at its length
        BOOST_CHECK(refused(10, 5'000'000, 20) == std::make_pair(true, uint64_t{7}));
        BOOST_CHECK(refused(0, MAX_SIZE, 4) == std::make_pair(true, uint64_t{1}));
    }
}

BOOST_AUTO_TEST_CASE(types_without_spending_inputs_are_never_extended)
{
    // An asset unlock with one output begins, after its version and type, with the marker and the flag
    CMutableTransaction unlock;
    unlock.nVersion = 3;
    unlock.nType = TRANSACTION_ASSET_UNLOCK;
    unlock.vout.emplace_back(COIN, P2PKH);
    unlock.vExtraPayload = valtype(ASSET_UNLOCK_PAYLOAD_SIZE, 1);
    const valtype bytes{Ser(unlock)};
    BOOST_CHECK(bytes[4] == 0 && bytes[5] == 1);
    BOOST_CHECK(Ser(TX_WITH_WITNESS(unlock)) == bytes);

    for (const uint16_t type : {uint16_t{TRANSACTION_COINBASE}, uint16_t{TRANSACTION_QUORUM_COMMITMENT},
                                uint16_t{TRANSACTION_MNHF_SIGNAL}, uint16_t{TRANSACTION_ASSET_UNLOCK}}) {
        // The version is not asked: a transaction of these types may have no inputs at any version
        for (const int16_t version : {int16_t{1}, int16_t{2}, int16_t{3}}) {
            CMutableTransaction tx{unlock};
            tx.nType = type;
            tx.nVersion = version;
            const valtype without_inputs{Ser(tx)};
            CMutableTransaction read;
            BOOST_CHECK(ReadsWhole(without_inputs, TX_WITH_WITNESS(read)));
            BOOST_CHECK(read.vin.empty());
            BOOST_CHECK_EQUAL(read.vout.size(), 1U);
            BOOST_CHECK(read.GetHash() == tx.GetHash());

            tx.vin.emplace_back(COutPoint{Txid::FromUint256(uint256::ONE), 0});
            tx.vin[0].scriptWitness.stack = {valtype{1}};
            BOOST_CHECK(Ser(TX_WITH_WITNESS(tx)) == Ser(TX_NO_WITNESS(tx)));
        }
    }

    // Every other type without inputs is read as the extended form by a reader that reads witnesses
    CMutableTransaction normal{unlock};
    normal.nType = TRANSACTION_NORMAL;
    CMutableTransaction read;
    BOOST_CHECK(ReadsWhole(Ser(normal), TX_NO_WITNESS(read)));
    BOOST_CHECK(read.GetHash() == normal.GetHash());
    BOOST_CHECK_THROW(ReadsWhole(Ser(normal), TX_WITH_WITNESS(read)), std::ios_base::failure);
}

BOOST_AUTO_TEST_CASE(block_serialization_follows_the_form)
{
    CBlock block;
    CMutableTransaction coinbase;
    coinbase.vin.emplace_back(COutPoint{}, CScript{} << 1 << OP_0);
    coinbase.vout.emplace_back(COIN, P2PKH);
    block.vtx.push_back(MakeTransactionRef(coinbase));
    block.vtx.push_back(MakeTransactionRef(LegacyAndWitnessInput()));
    block.vtx.push_back(MakeTransactionRef(OneWitnessInput()));

    const valtype base{Ser(TX_NO_WITNESS(block))};
    const valtype extended{Ser(TX_WITH_WITNESS(block))};
    BOOST_CHECK(Ser(block) == base);
    BOOST_CHECK_EQUAL(extended.size() - base.size(), (917U - 275U) + (5923U - 85U));
    BOOST_CHECK_EQUAL(GetBlockWeight(block), static_cast<int64_t>((WITNESS_SCALE_FACTOR - 1) * base.size() + extended.size()));

    CBlock read;
    BOOST_CHECK(ReadsWhole(extended, TX_WITH_WITNESS(read)));
    BOOST_CHECK(Ser(TX_WITH_WITNESS(read)) == extended);
    BOOST_CHECK(read.vtx[1]->HasWitness() && read.vtx[2]->HasWitness());

    // A bound on witness bytes holds for the whole of what is read: the witnesses of both
    // transactions, without marker and flag, come off it, and one byte too few refuses the block
    const uint64_t witness_size{(917U - 275U - 2U) + (5923U - 85U - 2U)};
    uint64_t budget{witness_size + 10};
    const TransactionSerParams bounded{.allow_witness = true, .witness_budget = &budget};
    CBlock within;
    BOOST_CHECK(ReadsWhole(extended, bounded(within)));
    BOOST_CHECK(Ser(TX_WITH_WITNESS(within)) == extended);
    BOOST_CHECK_EQUAL(budget, 10U);
    budget = witness_size - 1;
    BOOST_CHECK_EXCEPTION(ReadsWhole(extended, bounded(within)), std::ios_base::failure,
                          HasReason("Witness size limit exceeded"));
    budget = 0;
    BOOST_CHECK(ReadsWhole(base, bounded(within)));

    CBlock stripped;
    BOOST_CHECK(ReadsWhole(base, TX_WITH_WITNESS(stripped)));
    BOOST_CHECK(Ser(TX_WITH_WITNESS(stripped)) == base);
    for (size_t i = 0; i < block.vtx.size(); ++i) {
        BOOST_CHECK(stripped.vtx[i]->GetHash() == block.vtx[i]->GetHash());
    }

    block.vtx.resize(1);
    BOOST_CHECK_EQUAL(GetBlockWeight(block), static_cast<int64_t>(WITNESS_SCALE_FACTOR * ::GetSerializeSize(block)));
}

BOOST_AUTO_TEST_CASE(witness_sigops_match_the_dip_vectors)
{
    struct Vector {
        std::vector<valtype> stack;
        size_t size;
        unsigned int opcodes;
        unsigned int sigops;
    };
    const auto leaf_after_zeros{[](size_t zeros, unsigned char opcode) {
        return std::vector<valtype>{valtype(zeros, 0), valtype{opcode}, valtype{0xd1}};
    }};
    const Vector vectors[]{
        {{}, 1, 0, 0},
        {{ParseHex("acacac")}, 5, 0, 0},
        {{ParseHex("acacad"), ParseHex("d1")}, 7, 3, 3},
        {{ParseHex("acacad"), ParseHex("c1")}, 7, 3, 3},
        {{ParseHex("acacad"), valtype{}}, 6, 3, 3},
        {{ParseHex("00"), ParseHex("ac4c05acac"), ParseHex("d1")}, 11, 1, 1},
        {{ParseHex("02acadac"), ParseHex("d1")}, 8, 1, 1},
        {{ParseHex("63ac67ad68"), ParseHex("d1")}, 9, 2, 2},
        {{ParseHex("aeafbabb"), ParseHex("d1")}, 8, 0, 0},
        {{ParseHex("bcbdbebf"), ParseHex("d1")}, 8, 4, 4},
        {{ParseHex("c0ac"), ParseHex("d1")}, 6, 1, 1},
        {leaf_after_zeros(1591, 0x51), 1599, 0, 0},
        {leaf_after_zeros(1592, 0x51), 1600, 0, 1},
        {leaf_after_zeros(3191, 0xac), 3199, 1, 2},
        {leaf_after_zeros(3192, 0xac), 3200, 1, 3},
        // the count by size needs no leaf
        {{valtype(396, 0xac)}, 400, 0, 0},
        {{valtype(1596, 0xac)}, 1600, 0, 1},
        // not in the DIP: the count is not bounded by the operations a script may execute
        {{valtype(300, 0xac), valtype{0xd1}}, 306, 300, 300},
    };
    for (const Vector& v : vectors) {
        CScriptWitness witness;
        witness.stack = v.stack;
        BOOST_CHECK_EQUAL(::GetSerializeSize(witness.stack), v.size);
        BOOST_CHECK_EQUAL(CountWitnessLeafSigChecks(witness), v.opcodes);
        BOOST_CHECK_EQUAL(GetWitnessSigOpCount(witness), v.sigops);
    }

    // Only the witnesses of inputs that spend an output OP_2 <32 bytes> count
    const valtype root(32, 7);
    const CScript merkle_root_output{CScript{} << OP_2 << root};
    BOOST_CHECK(merkle_root_output.IsPayToMerkleRoot());
    BOOST_CHECK(!(CScript{} << OP_1 << root).IsPayToMerkleRoot());
    BOOST_CHECK(!(CScript{} << OP_2 << valtype(31, 7)).IsPayToMerkleRoot());
    BOOST_CHECK(!(CScript{} << OP_2 << root << OP_0).IsPayToMerkleRoot());
    BOOST_CHECK(!P2PKH.IsPayToMerkleRoot());
    for (const size_t pos : {size_t{0}, size_t{1}}) {
        valtype other{merkle_root_output.begin(), merkle_root_output.end()};
        other[pos] ^= 1;
        BOOST_CHECK_EQUAL(other.size(), 34U);
        BOOST_CHECK(!CScript(other.begin(), other.end()).IsPayToMerkleRoot());
    }

    CCoinsView dummy;
    CCoinsViewCache coins{&dummy};
    CMutableTransaction tx;
    tx.vin.emplace_back(COutPoint{Txid::FromUint256(uint256::ONE), 0});
    tx.vin.emplace_back(COutPoint{Txid::FromUint256(uint256::ONE), 1});
    tx.vin.emplace_back(COutPoint{Txid::FromUint256(uint256::ONE), 2});
    coins.AddCoin(tx.vin[0].prevout, Coin{CTxOut{1, merkle_root_output}, 1, false}, false);
    coins.AddCoin(tx.vin[1].prevout, Coin{CTxOut{1, P2PKH}, 1, false}, false);
    coins.AddCoin(tx.vin[2].prevout, Coin{CTxOut{1, merkle_root_output}, 1, false}, false);
    tx.vin[0].scriptWitness.stack = leaf_after_zeros(3192, 0xac);
    tx.vin[1].scriptWitness.stack = leaf_after_zeros(3192, 0xac);
    tx.vin[2].scriptWitness.stack = {ParseHex("bcbdbebf"), ParseHex("d1")};
    BOOST_CHECK_EQUAL(GetWitnessSigOpCount(CTransaction{tx}, coins), 3U + 4U);
    // A coinbase counts nothing
    CMutableTransaction coinbase{tx};
    coinbase.vin.resize(1);
    coinbase.vin[0].prevout.SetNull();
    BOOST_CHECK_EQUAL(GetWitnessSigOpCount(CTransaction{coinbase}, coins), 0U);
}

BOOST_AUTO_TEST_CASE(transaction_witness_limits)
{
    const auto check{[](const CMutableTransaction& tx) {
        TxValidationState state;
        const bool ok{CheckTransactionWitness(CTransaction{tx}, state)};
        BOOST_CHECK_EQUAL(ok, state.IsValid());
        return state;
    }};
    const auto fails{[&check](const CMutableTransaction& tx, const std::string& reason) {
        const TxValidationState state{check(tx)};
        BOOST_CHECK_MESSAGE(state.GetResult() == TxValidationResult::TX_CONSENSUS && state.GetRejectReason() == reason,
                            "expected " << reason << ", got " << state.ToString());
    }};

    BOOST_CHECK(check(NoWitness()).IsValid());
    {
        // The weight limit holds a transaction without a witness to 100,000 bytes
        CMutableTransaction large{NoWitness()};
        large.vout.emplace_back(0, CScript{});
        const size_t base{::GetSerializeSize(TX_NO_WITNESS(large))};
        // OP_RETURN, OP_PUSHDATA4 and its length, and four more bytes for the length of the script
        large.vout.back().scriptPubKey = CScript() << OP_RETURN << valtype(100'000 - base - 10, 0);
        BOOST_CHECK_EQUAL(::GetSerializeSize(TX_NO_WITNESS(large)), 100'000U);
        BOOST_CHECK(check(large).IsValid());
        large.vout.back().scriptPubKey << OP_0;
        fails(large, "bad-txns-overweight");
    }
    const CMutableTransaction with_witness{LegacyAndWitnessInput()};
    BOOST_CHECK(check(with_witness).IsValid());

    // The limits of a witness: 100 items, 16,225 bytes an item, 100,000 bytes serialized. A
    // transaction read from bytes cannot have more than 100 items; one built in memory can.
    const auto with_stack{[&](const std::vector<valtype>& stack) {
        CMutableTransaction tx{with_witness};
        tx.vin[1].scriptWitness.stack = stack;
        return tx;
    }};
    BOOST_CHECK(check(with_stack(std::vector<valtype>(MAX_WITNESS_ITEMS, valtype{1}))).IsValid());
    fails(with_stack(std::vector<valtype>(MAX_WITNESS_ITEMS + 1, valtype{1})), "bad-witness-size");
    BOOST_CHECK(check(with_stack({valtype(MAX_WITNESS_ITEM_SIZE, 1), valtype{2}})).IsValid());
    fails(with_stack({valtype(MAX_WITNESS_ITEM_SIZE + 1, 1), valtype{2}}), "bad-witness-size");
    {
        // on any input
        CMutableTransaction first{with_stack({valtype(MAX_WITNESS_ITEM_SIZE + 1, 1)})};
        std::swap(first.vin[0].scriptWitness, first.vin[1].scriptWitness);
        BOOST_CHECK(first.vin[1].scriptWitness.IsNull());
        fails(first, "bad-witness-size");
    }

    // A witness of seven items, six of them of 16,225 bytes, whose serialization has the given size
    const auto witness_of_size{[](size_t size) {
        std::vector<valtype> stack(6, valtype(MAX_WITNESS_ITEM_SIZE, 1));
        stack.emplace_back(size - (1 + 6 * (3 + MAX_WITNESS_ITEM_SIZE)) - 3, 1);
        BOOST_CHECK_EQUAL(::GetSerializeSize(stack), size);
        return stack;
    }};
    BOOST_CHECK(check(with_stack(witness_of_size(MAX_WITNESS_SIZE))).IsValid());
    fails(with_stack(witness_of_size(MAX_WITNESS_SIZE + 1)), "bad-witness-size");

    // Weight: witnesses that bring a transaction to the limit, and to one more. The marker and the
    // flag weigh one each.
    BOOST_CHECK_EQUAL(MAX_TX_WEIGHT, 1'600'000U);
    CMutableTransaction heavy;
    heavy.vout.emplace_back(1, P2PKH);
    const size_t inputs{MAX_TX_WEIGHT / MAX_WITNESS_SIZE};
    for (uint32_t i = 0; i < inputs; ++i) heavy.vin.emplace_back(COutPoint{Txid::FromUint256(uint256::ONE), i});
    const size_t witness_bytes{MAX_TX_WEIGHT - WITNESS_SCALE_FACTOR * ::GetSerializeSize(TX_NO_WITNESS(heavy)) - 2};
    for (size_t i = 0; i < inputs; ++i) {
        heavy.vin[i].scriptWitness.stack = witness_of_size(witness_bytes / inputs + (i < witness_bytes % inputs ? 1 : 0));
    }
    BOOST_CHECK_EQUAL(GetTransactionWeight(CTransaction{heavy}), MAX_TX_WEIGHT);
    BOOST_CHECK(check(heavy).IsValid());
    heavy.vin.back().scriptWitness.stack = witness_of_size(witness_bytes / inputs + 1);
    BOOST_CHECK_EQUAL(GetTransactionWeight(CTransaction{heavy}), MAX_TX_WEIGHT + 1);
    fails(heavy, "bad-txns-overweight");
    // A witness over its limit is the reason given where both are broken
    heavy.vin[0].scriptWitness.stack = witness_of_size(MAX_WITNESS_SIZE + 1);
    fails(heavy, "bad-witness-size");
}

BOOST_AUTO_TEST_CASE(witness_merkle_root_matches_the_dip_vectors)
{
    CMutableTransaction coinbase;
    coinbase.vin.emplace_back(COutPoint{}, CScript{} << 1 << OP_0);
    coinbase.vout.emplace_back(COIN, P2PKH);
    CBlock block;
    block.vtx.push_back(MakeTransactionRef(coinbase));

    const CTransactionRef txs[]{MakeTransactionRef(LegacyAndWitnessInput()), MakeTransactionRef(OneWitnessInput()),
                                MakeTransactionRef(NoWitness())};
    const std::string roots[]{
        "0000000000000000000000000000000000000000000000000000000000000000",
        "d4fda21bf2f1bd3a8085c0f6984e792452e0958baa5a7a19afce07effc4f5d3f",
        "2c75d21e10fc86f6a319032813c7fca7a6ef770d75550129611de4003cae3e87",
        "edded3c80db19305bc3d8f67fb565b904d9a88b337ab12a212f7859da1fdf232",
    };
    for (size_t i = 0; i < std::size(roots); ++i) {
        if (i > 0) block.vtx.push_back(txs[i - 1]);
        bool mutated{true};
        BOOST_CHECK_EQUAL(BlockWitnessMerkleRoot(block, &mutated).ToString(), roots[i]);
        BOOST_CHECK(!mutated);
    }
    // The coinbase is a leaf of zero, whatever it is
    coinbase.vout[0].nValue += 1;
    block.vtx[0] = MakeTransactionRef(coinbase);
    BOOST_CHECK_EQUAL(BlockWitnessMerkleRoot(block).ToString(), roots[3]);

    // A block without witnesses: the tree of txids with a leaf of zero for the coinbase
    CBlock plain;
    plain.vtx = {block.vtx[0], txs[2], txs[2]};
    BOOST_CHECK(BlockWitnessMerkleRoot(plain) ==
                ComputeMerkleRoot({uint256{}, txs[2]->GetHash().ToUint256(), txs[2]->GetHash().ToUint256()}));
    // A repeated transaction repeats its leaf in both trees
    bool mutated{false};
    BlockWitnessMerkleRoot(plain, &mutated);
    BOOST_CHECK(!mutated);
    plain.vtx.push_back(txs[2]);
    BlockWitnessMerkleRoot(plain, &mutated);
    BOOST_CHECK(mutated);
    mutated = false;
    BlockMerkleRoot(plain, &mutated);
    BOOST_CHECK(mutated);

    // A block without transactions has a null root, as BlockMerkleRoot gives it
    BOOST_CHECK(BlockWitnessMerkleRoot(CBlock{}).IsNull());
}

//! DIP vector 7: the witnesses of a block of a coinbase and vectors 1 to 3 as entries apart from the
//! block, the answer that carries them, and the check of the set
BOOST_AUTO_TEST_CASE(witness_set_matches_the_dip_vectors)
{
    CMutableTransaction coinbase;
    coinbase.nVersion = 3;
    coinbase.nType = TRANSACTION_COINBASE;
    coinbase.vin.emplace_back(COutPoint{}, CScript{} << 1 << OP_0);
    coinbase.vout.emplace_back(COIN, P2PKH);
    CBlock with_witnesses;
    with_witnesses.vtx.push_back(MakeTransactionRef(coinbase));
    for (const CMutableTransaction& tx : {LegacyAndWitnessInput(), OneWitnessInput(), NoWitness()}) {
        with_witnesses.vtx.push_back(MakeTransactionRef(tx));
    }
    CCbTx cbtx;
    cbtx.nVersion = CCbTx::Version::BLOCK_SIZE_STATE;
    cbtx.merkleRootWitnesses = BlockWitnessMerkleRoot(with_witnesses);
    BOOST_CHECK_EQUAL(cbtx.merkleRootWitnesses.ToString(), "edded3c80db19305bc3d8f67fb565b904d9a88b337ab12a212f7859da1fdf232");
    SetTxPayload(coinbase, cbtx);
    with_witnesses.vtx[0] = MakeTransactionRef(coinbase);
    with_witnesses.hashMerkleRoot = BlockMerkleRoot(with_witnesses);

    // The block as it is sent and stored, and the entries of its witnesses
    CBlock block{with_witnesses};
    std::vector<TxWitnessEntry> entries;
    for (CTransactionRef& tx : block.vtx) {
        TxWitnessEntry& entry{entries.emplace_back()};
        CMutableTransaction stripped{*tx};
        if (tx->HasWitness()) {
            for (CTxIn& in : stripped.vin) {
                entry.witnesses.push_back(in.scriptWitness);
                in.scriptWitness.SetNull();
            }
        }
        tx = MakeTransactionRef(stripped);
    }
    BOOST_CHECK(block.GetHash() == with_witnesses.GetHash());
    const std::vector<size_t> sizes{1, 641, 5837, 1};
    for (size_t i{0}; i < entries.size(); ++i) {
        BOOST_CHECK_EQUAL(::GetSerializeSize(entries[i]), sizes[i]);
    }
    BOOST_CHECK_EQUAL(HexStr(Ser(entries[1])).substr(0, 4), "0200");

    const auto answer{[&](const std::vector<TxWitnessEntry>& answer_entries, uint32_t first = 0) {
        DataStream ss;
        ss << Sha("block") << first << answer_entries;
        return Bytes(ss);
    }};
    const auto sha256{[](const valtype& bytes) {
        uint256 out;
        CSHA256().Write(bytes.data(), bytes.size()).Finalize(out.begin());
        return HexStr(out);
    }};
    // The set read from an answer, attached to the block, and checked
    const auto check{[&](const valtype& bytes) {
        DataStream ss{bytes};
        uint256 hash;
        uint32_t first;
        std::vector<TxWitnessEntry> read;
        ss >> hash >> first >> read;
        BOOST_REQUIRE(ss.empty());
        CBlock attached{block};
        BOOST_REQUIRE(AttachWitnesses(attached, read));
        BlockValidationState state;
        const bool valid{CheckBlockWitnesses(attached, state)};
        BOOST_CHECK_EQUAL(valid, state.IsValid());
        return std::make_pair(attached, state);
    }};

    const valtype whole{answer(entries)};
    BOOST_CHECK_EQUAL(whole.size(), 6517U);
    BOOST_CHECK_EQUAL(sha256(whole), "8f9505827d9cd004632a685f84ba15663b53f3f334a9d3f04dec5e13a993edb4");
    // the answer for transaction 2 alone, and that of a peer that does not have the witnesses
    BOOST_CHECK_EQUAL(answer({entries[2]}, 2).size(), 5874U);
    BOOST_CHECK_EQUAL(sha256(answer({entries[2]}, 2)), "f58b40aeb1766600a246ae6bce5c6a2c042907de2930ec79a70b7ce3917622f3");
    BOOST_CHECK_EQUAL(answer({}).size(), 37U);
    BOOST_CHECK_EQUAL(sha256(answer({})), "59dec5a04102e5a5d1423a0f20cd419208d4a09857cec37146dc7dde9efb61ad");
    const auto [attached, state]{check(whole)};
    BOOST_CHECK(state.IsValid());
    for (size_t i{1}; i < attached.vtx.size(); ++i) {
        BOOST_CHECK(attached.vtx[i]->GetWitnessHash() == with_witnesses.vtx[i]->GetWitnessHash());
    }

    // Another witness: it decodes, and the set is not the block's
    std::vector<TxWitnessEntry> other{entries};
    other[2].witnesses[0].stack[0].back() = 0x12;
    const valtype other_answer{answer(other)};
    BOOST_CHECK_EQUAL(sha256(other_answer), "ada3cacae3dd93d725eb7940b62283c3830f7a8d39068e296029b9adcd98f4e4");
    const auto [other_attached, other_state]{check(other_answer)};
    BOOST_CHECK_EQUAL(other_attached.vtx[2]->GetWitnessHash().ToString(), "f7309574c14bfaf35ecc5db3d448efac6dceafc3b46791a2235fde2fabe3736f");
    BOOST_CHECK_EQUAL(BlockWitnessMerkleRoot(other_attached).ToString(), "cd1c06fa40ce93a372ffdd7a4684d407f0e0a9e6d7ffd327ad8e95da093b880e");
    BOOST_CHECK(other_state.GetResult() == BlockValidationResult::BLOCK_MUTATED);
    BOOST_CHECK_EQUAL(other_state.GetRejectReason(), "bad-witness-merkle-match");

    // An entry of one empty witness does not decode
    std::vector<TxWitnessEntry> empty_witness{entries};
    empty_witness[3].witnesses.resize(1);
    const valtype empty_answer{answer(empty_witness)};
    BOOST_CHECK_EQUAL(sha256(empty_answer), "3a65c7f4fe311e4582c0b29b894c69898c6839e6fa7de9eaafba57c7228bc172");
    {
        DataStream ss{empty_answer};
        uint256 hash;
        uint32_t first;
        std::vector<TxWitnessEntry> read;
        BOOST_CHECK_EXCEPTION(ss >> hash >> first >> read, std::ios_base::failure, HasReason("Superfluous witness record"));
    }

    // A reader under a bound on witness bytes is charged the serialized size of the entries it takes,
    // an entry 0x00 its byte, and a count that the bound cannot hold is refused before it reads on
    const auto read_under{[](const valtype& bytes, uint64_t& budget) {
        DataStream ss{bytes};
        const TransactionSerParams bounded{.allow_witness = true, .witness_budget = &budget};
        std::vector<TxWitnessEntry> read;
        ss >> bounded(read);
        return read.size();
    }};
    uint64_t entries_size{0};
    for (const TxWitnessEntry& entry : entries) entries_size += ::GetSerializeSize(entry);
    BOOST_CHECK_EQUAL(entries_size, 1U + 641 + 5837 + 1);
    uint64_t budget{entries_size};
    BOOST_CHECK_EQUAL(read_under(Ser(entries), budget), entries.size());
    BOOST_CHECK_EQUAL(budget, 0U);
    budget = entries_size - 1;
    BOOST_CHECK_EXCEPTION(read_under(Ser(entries), budget), std::ios_base::failure, HasReason("Witness size limit exceeded"));
    const std::vector<TxWitnessEntry> empty_entries(10);
    budget = 10;
    BOOST_CHECK_EQUAL(read_under(Ser(empty_entries), budget), 10U);
    budget = 9;
    BOOST_CHECK_EXCEPTION(read_under(Ser(empty_entries), budget), std::ios_base::failure, HasReason("Witness size limit exceeded"));
    // one entry that counts 253 witnesses and has none: refused at its count, not at the end of the data
    budget = 255;
    BOOST_CHECK_EXCEPTION(read_under(ParseHex("01fdfd00"), budget), std::ios_base::failure, HasReason("Witness size limit exceeded"));
    BOOST_CHECK_EQUAL(budget, 255U);

    // Entries that do not fit the block's transactions, which leave it as it is
    const auto fits{[&](std::vector<TxWitnessEntry> changed) {
        CBlock copy{block};
        const bool fit{AttachWitnesses(copy, changed)};
        BOOST_CHECK(fit || copy.vtx == block.vtx);
        return fit;
    }};
    BOOST_CHECK(fits(entries));
    BOOST_CHECK(!fits({entries.begin(), entries.end() - 1}));
    std::vector<TxWitnessEntry> more{entries};
    more.emplace_back();
    BOOST_CHECK(!fits(more));
    std::vector<TxWitnessEntry> one_short{entries};
    one_short[1].witnesses.erase(one_short[1].witnesses.begin());
    BOOST_CHECK(!fits(one_short));
    std::vector<TxWitnessEntry> one_more{entries};
    one_more[2].witnesses.emplace_back();
    BOOST_CHECK(!fits(one_more));
    std::vector<TxWitnessEntry> on_coinbase{entries};
    on_coinbase[0] = entries[2];
    BOOST_CHECK(!fits(on_coinbase));
    std::vector<TxWitnessEntry> all_empty{entries};
    for (CScriptWitness& witness : all_empty[1].witnesses) witness.SetNull();
    BOOST_CHECK(!fits(all_empty));
    // nor for a quorum commitment, an EHF signal or an asset unlock, as for the coinbase
    for (const uint16_t type : {TRANSACTION_QUORUM_COMMITMENT, TRANSACTION_MNHF_SIGNAL, TRANSACTION_ASSET_UNLOCK}) {
        CBlock special{block};
        CMutableTransaction tx{*special.vtx[3]};
        tx.nType = type;
        special.vtx[3] = MakeTransactionRef(tx);
        std::vector<TxWitnessEntry> on_special{entries};
        on_special[3] = entries[2];
        BOOST_CHECK(!AttachWitnesses(special, on_special));
        tx.nType = TRANSACTION_NORMAL;
        special.vtx[3] = MakeTransactionRef(tx);
        BOOST_CHECK(AttachWitnesses(special, on_special));
    }

    // A set of entries 0x00 is the set of a block without witnesses: here it gives the transactions
    // the txids as wtxids, which is not this block's root
    const std::vector<TxWitnessEntry> none(entries.size());
    const auto [none_attached, none_state]{check(answer(none))};
    BOOST_CHECK_EQUAL(none_state.GetRejectReason(), "bad-witness-merkle-match");
    // nor is a block whose payload has no root a set at all, even one whose root is zero
    CMutableTransaction old_coinbase{*with_witnesses.vtx[0]};
    cbtx.nVersion = CCbTx::Version::MERKLE_ROOT_ASSETUNLOCKS;
    SetTxPayload(old_coinbase, cbtx);
    CBlock without_root;
    without_root.vtx.push_back(MakeTransactionRef(old_coinbase));
    BOOST_CHECK(BlockWitnessMerkleRoot(without_root).IsNull());
    BlockValidationState no_root;
    BOOST_CHECK(!CheckBlockWitnesses(without_root, no_root));
    BOOST_CHECK_EQUAL(no_root.GetRejectReason(), "bad-witness-merkle-match");

    // Once the root passes, the limits of a transaction and its witnesses are rules of the block
    CBlock heavy{with_witnesses};
    CMutableTransaction over{*heavy.vtx[2]};
    over.vin[0].scriptWitness.stack[0].assign(MAX_WITNESS_ITEM_SIZE + 1, 0x11);
    heavy.vtx[2] = MakeTransactionRef(over);
    // Not before: a set that is not the block's says nothing about the block, whatever is in it
    BlockValidationState uncommitted;
    BOOST_CHECK(!CheckBlockWitnesses(heavy, uncommitted));
    BOOST_CHECK(uncommitted.GetResult() == BlockValidationResult::BLOCK_MUTATED);
    BOOST_CHECK_EQUAL(uncommitted.GetRejectReason(), "bad-witness-merkle-match");
    CMutableTransaction heavy_coinbase{*heavy.vtx[0]};
    cbtx.nVersion = CCbTx::Version::BLOCK_SIZE_STATE;
    cbtx.merkleRootWitnesses = BlockWitnessMerkleRoot(heavy);
    SetTxPayload(heavy_coinbase, cbtx);
    heavy.vtx[0] = MakeTransactionRef(heavy_coinbase);
    BlockValidationState limit;
    BOOST_CHECK(!CheckBlockWitnesses(heavy, limit));
    BOOST_CHECK(limit.GetResult() == BlockValidationResult::BLOCK_CONSENSUS);
    BOOST_CHECK_EQUAL(limit.GetRejectReason(), "bad-witness-size");
}

//! With SCRIPT_VERIFY_WITNESS a witness fails the script of its input once the script has passed, and is
//! ignored without the flag; only an output OP_2 <32 bytes> under SCRIPT_VERIFY_PQ_OUTPUTS is spent through one
BOOST_AUTO_TEST_CASE(witness_on_an_input_whose_output_takes_none)
{
    CScriptWitness witness;
    witness.stack = {valtype{0x01}};
    const CScriptWitness empty;
    const auto verify{[](const CScript& script_pubkey, const CScriptWitness* w, unsigned int flags) {
        ScriptError error;
        VerifyScript(CScript{}, script_pubkey, w, flags, BaseSignatureChecker{}, &error);
        return error;
    }};
    const CScript passes{CScript{} << OP_TRUE};
    const CScript fails{CScript{} << OP_FALSE};
    constexpr unsigned int WITNESS{SCRIPT_VERIFY_P2SH | SCRIPT_VERIFY_WITNESS};
    BOOST_CHECK_EQUAL(verify(passes, &witness, WITNESS), SCRIPT_ERR_WITNESS_UNEXPECTED);
    BOOST_CHECK_EQUAL(verify(passes, &witness, SCRIPT_VERIFY_P2SH), SCRIPT_ERR_OK);
    BOOST_CHECK_EQUAL(verify(passes, &empty, WITNESS), SCRIPT_ERR_OK);
    BOOST_CHECK_EQUAL(verify(passes, nullptr, WITNESS), SCRIPT_ERR_OK);
    // The script's own failure is the one reported
    BOOST_CHECK_EQUAL(verify(fails, &witness, WITNESS), SCRIPT_ERR_EVAL_FALSE);
    BOOST_CHECK_EQUAL(ScriptErrorString(SCRIPT_ERR_WITNESS_UNEXPECTED), "Witness provided for non-witness script");
    // A failure of the flag is a consensus failure, not one of policy alone
    BOOST_CHECK(MANDATORY_SCRIPT_VERIFY_FLAGS & SCRIPT_VERIFY_WITNESS);

    // A post-quantum output is spent through its witness under SCRIPT_VERIFY_PQ_OUTPUTS, which the flag
    // leaves alone, valid or not; without it the output is a legacy script, and the witness fails
    const valtype leaf{OP_TRUE};
    const CScript pq_output{CScript{} << OP_2 << ToByteVector(ComputeTapleafHash(PQ_LEAF_VERSION, leaf))};
    CScriptWitness spend;
    spend.stack = {leaf, valtype{PQ_LEAF_VERSION | 1}};
    CScriptWitness wrong_root{spend};
    wrong_root.stack[0] = {OP_2};
    constexpr unsigned int PQ_OUTPUTS{WITNESS | SCRIPT_VERIFY_PQ_OUTPUTS};
    BOOST_CHECK_EQUAL(verify(pq_output, &spend, PQ_OUTPUTS), SCRIPT_ERR_OK);
    BOOST_CHECK_EQUAL(verify(pq_output, &wrong_root, PQ_OUTPUTS), SCRIPT_ERR_PQ_WRONG_ROOT);
    BOOST_CHECK_EQUAL(verify(pq_output, nullptr, PQ_OUTPUTS), SCRIPT_ERR_PQ_WITNESS_REQUIRED);
    BOOST_CHECK_EQUAL(verify(pq_output, &spend, WITNESS), SCRIPT_ERR_WITNESS_UNEXPECTED);
    BOOST_CHECK_EQUAL(verify(passes, &spend, PQ_OUTPUTS), SCRIPT_ERR_WITNESS_UNEXPECTED);
    BOOST_CHECK_EQUAL(verify(CScript{} << OP_2 << valtype(31, 7), &spend, PQ_OUTPUTS), SCRIPT_ERR_WITNESS_UNEXPECTED);
}

//! A caller's hex is read in both forms, the one whose scripts are scripts where both read, and the extended one where
//! both or neither are; a transaction is written with its witnesses and decoded with its wtxid, sizes and witnesses
BOOST_AUTO_TEST_CASE(a_transaction_in_hex)
{
    const CMutableTransaction with_witness{OneWitnessInput()};
    CMutableTransaction stripped{with_witness};
    stripped.vin[0].scriptWitness.SetNull();
    const std::string whole_hex{HexStr(Ser(TX_WITH_WITNESS(with_witness)))};
    const std::string stripped_hex{HexStr(Ser(TX_NO_WITNESS(with_witness)))};
    BOOST_REQUIRE(whole_hex != stripped_hex);
    BOOST_CHECK_EQUAL(EncodeHexTx(CTransaction{with_witness}), whole_hex);
    BOOST_CHECK_EQUAL(EncodeHexTx(CTransaction{stripped}), stripped_hex);

    CMutableTransaction read;
    BOOST_REQUIRE(DecodeHexTx(read, whole_hex));
    BOOST_CHECK(read.vin[0].scriptWitness.stack == with_witness.vin[0].scriptWitness.stack);
    BOOST_REQUIRE(DecodeHexTx(read, stripped_hex));
    BOOST_CHECK(read.vin[0].scriptWitness.IsNull());
    BOOST_CHECK(!DecodeHexTx(read, whole_hex + "00"));

    // no more witness bytes than a transaction may have
    for (const auto& [items, reads] : {std::pair{98, true}, std::pair{99, false}}) {
        CMutableTransaction large{with_witness};
        large.vin[0].scriptWitness.stack.assign(items, valtype(MAX_WITNESS_ITEM_SIZE, 0x11));
        BOOST_CHECK_EQUAL(DecodeHexTx(read, HexStr(Ser(TX_WITH_WITNESS(large)))), reads);
    }

    // Bytes that are both the extended form of a transaction with one input and the base form of one without inputs,
    // whose one output has what follows as its script
    const auto both_forms{[](const CScript& script_pub_key, uint32_t sequence) {
        CMutableTransaction tx;
        tx.vin.emplace_back(COutPoint{Txid{}, 0}, CScript{}, sequence);
        tx.vin[0].scriptWitness.stack = {valtype{}};
        tx.vout.emplace_back(1, script_pub_key);
        valtype bytes{Ser(TX_WITH_WITNESS(tx))};
        // the eighth byte of the outpoint's hash, after version and type, the two counts and the amount, is the
        // length of that script, which ends before the lock time
        constexpr size_t LENGTH_POS{4 + 2 + 8};
        bytes[LENGTH_POS] = static_cast<unsigned char>(bytes.size() - LENGTH_POS - 1 - sizeof(tx.nLockTime));
        return HexStr(bytes);
    }};
    const CScript no_script{CScript{} << OP_INVALIDOPCODE};
    for (const auto& [hex, inputs] : {std::pair{both_forms(P2PKH, 0), 1U}, std::pair{both_forms(no_script, 0), 0U},
                                      std::pair{both_forms(no_script, CTxIn::SEQUENCE_FINAL), 1U}}) {
        BOOST_REQUIRE(DecodeHexTx(read, hex));
        BOOST_CHECK_EQUAL(read.vin.size(), inputs);
    }

    for (const auto& tx : {with_witness, stripped}) {
        UniValue shown{UniValue::VOBJ};
        TxToUniv(CTransaction{tx}, /*block_hash=*/uint256{}, shown);
        BOOST_CHECK_EQUAL(shown["hash"].get_str(), CTransaction{tx}.GetWitnessHash().GetHex());
        BOOST_CHECK_EQUAL(shown["size"].getInt<int64_t>(), static_cast<int64_t>(::GetSerializeSize(TX_WITH_WITNESS(tx))));
        BOOST_CHECK_EQUAL(shown["weight"].getInt<int64_t>(), GetTransactionWeight(CTransaction{tx}));
        BOOST_CHECK_EQUAL(shown["vsize"].getInt<int64_t>(), VirtualSize(CTransaction{tx}));
        BOOST_CHECK_EQUAL(shown["vin"][0].exists("txinwitness"), !tx.vin[0].scriptWitness.IsNull());
        BOOST_CHECK_EQUAL(shown["hex"].get_str(), EncodeHexTx(CTransaction{tx}));
    }
    UniValue shown{UniValue::VOBJ};
    TxToUniv(CTransaction{with_witness}, /*block_hash=*/uint256{}, shown);
    BOOST_CHECK_EQUAL(shown["vin"][0]["txinwitness"][0].get_str(), HexStr(with_witness.vin[0].scriptWitness.stack[0]));
}

//! Signing signs an input without a witness and leaves one with a witness as it is, reporting its script's failure
BOOST_AUTO_TEST_CASE(signing_leaves_an_input_with_a_witness)
{
    CKey key;
    key.MakeNewKey(true);
    FillableSigningProvider keystore;
    BOOST_REQUIRE(keystore.AddKey(key));
    const CScript script{GetScriptForDestination(PKHash(key.GetPubKey()))};
    std::map<COutPoint, Coin> coins;
    CMutableTransaction tx;
    for (uint32_t n{0}; n < 2; ++n) {
        const COutPoint prevout{Txid::FromUint256(uint256::ONE), n};
        coins.emplace(prevout, Coin{CTxOut{COIN, script}, /*nHeightIn=*/1, /*fCoinBaseIn=*/false});
        tx.vin.emplace_back(prevout);
    }
    tx.vin[1].scriptWitness.stack = {valtype{0x01}};
    // A post-quantum output is judged by its rule: its spend passes, and one of another leaf fails for its root
    const valtype leaf{OP_TRUE};
    const CScript pq_output{CScript{} << OP_2 << ToByteVector(ComputeTapleafHash(PQ_LEAF_VERSION, leaf))};
    for (uint32_t n{2}; n < 4; ++n) {
        const COutPoint prevout{Txid::FromUint256(uint256::ONE), n};
        coins.emplace(prevout, Coin{CTxOut{COIN, pq_output}, /*nHeightIn=*/1, /*fCoinBaseIn=*/false});
        tx.vin.emplace_back(prevout);
    }
    tx.vin[2].scriptWitness.stack = {leaf, valtype{PQ_LEAF_VERSION | 1}};
    tx.vin[3].scriptWitness.stack = {valtype{OP_2}, valtype{PQ_LEAF_VERSION | 1}};
    tx.vout.emplace_back(COIN, P2PKH);
    std::map<int, bilingual_str> input_errors;
    BOOST_CHECK(!SignTransaction(tx, &keystore, coins, SIGHASH_ALL, input_errors));
    BOOST_CHECK(!tx.vin[0].scriptSig.empty());
    BOOST_CHECK(tx.vin[1].scriptSig.empty());
    BOOST_CHECK(tx.vin[1].scriptWitness.stack == std::vector<valtype>{valtype{0x01}});
    BOOST_CHECK(!input_errors.contains(0));
    BOOST_CHECK_EQUAL(input_errors.at(1).original, ScriptErrorString(SCRIPT_ERR_WITNESS_UNEXPECTED));
    BOOST_CHECK(!input_errors.contains(2));
    BOOST_CHECK_EQUAL(input_errors.at(3).original, ScriptErrorString(SCRIPT_ERR_PQ_WRONG_ROOT));
}

//! A PSBT carries the final witness of an input and the output it spends through a witness, within the limits of a
//! witness in a transaction; two PSBTs with different final witnesses for an input do not combine
BOOST_AUTO_TEST_CASE(a_psbt_with_a_final_witness)
{
    CMutableTransaction unsigned_tx;
    for (uint32_t n{0}; n < 2; ++n) unsigned_tx.vin.emplace_back(COutPoint{Txid::FromUint256(uint256::ONE), n});
    unsigned_tx.vout.emplace_back(COIN, P2PKH);
    const CScript witness_program{CScript{} << OP_2 << valtype(32, 0x07)};
    const auto with{[&](const std::vector<valtype>& stack) {
        PartiallySignedTransaction psbt{unsigned_tx};
        psbt.inputs[0].witness_utxo = CTxOut{COIN, witness_program};
        psbt.inputs[0].final_script_witness.stack = stack;
        return psbt;
    }};
    const auto round_trip{[](const PartiallySignedTransaction& psbt) {
        DataStream ss;
        ss << psbt;
        PartiallySignedTransaction read;
        std::string error;
        const bool ok{DecodeRawPSBT(read, MakeByteSpan(ss), error)};
        return std::pair{ok, read};
    }};

    const auto [ok, read]{round_trip(with({valtype{0x01}, valtype(40, 0x02)}))};
    BOOST_REQUIRE(ok);
    BOOST_CHECK(read.inputs[0].final_script_witness.stack == (std::vector<valtype>{valtype{0x01}, valtype(40, 0x02)}));
    BOOST_CHECK(read.inputs[0].witness_utxo == (CTxOut{COIN, witness_program}));
    BOOST_CHECK(PSBTInputSigned(read.inputs[0]));
    // a witness that fails its script is not final, and the input keeps it
    CMutableTransaction extracted;
    PartiallySignedTransaction finalized{read};
    BOOST_CHECK(!FinalizeAndExtractPSBT(finalized, extracted));
    BOOST_CHECK(finalized.inputs[0].final_script_witness.stack == read.inputs[0].final_script_witness.stack);
    // nor does a signer that holds the key of the output it spends give it a scriptSig
    CKey key;
    key.MakeNewKey(true);
    FillableSigningProvider keystore;
    BOOST_REQUIRE(keystore.AddKey(key));
    CMutableTransaction spent;
    spent.vin.emplace_back(COutPoint{Txid::FromUint256(uint256::ONE), 0});
    spent.vout.emplace_back(COIN, GetScriptForDestination(PKHash(key.GetPubKey())));
    CMutableTransaction spending;
    spending.vin.emplace_back(COutPoint{spent.GetHash(), 0});
    spending.vout.emplace_back(COIN, P2PKH);
    PartiallySignedTransaction key_held{spending};
    key_held.inputs[0].non_witness_utxo = MakeTransactionRef(spent);
    key_held.inputs[0].final_script_witness.stack = {valtype{0x01}};
    const PrecomputedTransactionData txdata{PrecomputePSBTData(key_held)};
    BOOST_CHECK(!SignPSBTInput(keystore, key_held, 0, &txdata, SIGHASH_ALL, /*out_sigdata=*/nullptr, /*finalize=*/true));
    BOOST_CHECK(key_held.inputs[0].final_script_sig.empty());

    // an output given as spent through a witness that is not is not used
    CTxOut utxo;
    BOOST_CHECK(read.GetInputUTXO(utxo, 0) && utxo == (CTxOut{COIN, witness_program}));
    PartiallySignedTransaction not_used{read};
    not_used.inputs[0].witness_utxo = CTxOut{COIN, P2PKH};
    BOOST_CHECK(!not_used.GetInputUTXO(utxo, 0));

    // not read: a final scriptSig with a final witness; more witness bytes over the inputs than a transaction may have
    PartiallySignedTransaction refused{with({valtype{0x01}})};
    refused.inputs[0].final_script_sig = CScript{} << OP_1;
    BOOST_CHECK(!round_trip(refused).first);
    const std::vector<valtype> half(50, valtype(MAX_WITNESS_ITEM_SIZE, 0x11));
    refused = with(half);
    refused.inputs[1].final_script_witness.stack = half;
    BOOST_CHECK(!round_trip(refused).first);
    refused.inputs[1].final_script_witness.stack.resize(48);
    BOOST_CHECK(round_trip(refused).first);

    PartiallySignedTransaction combined;
    PartiallySignedTransaction bare{unsigned_tx};
    BOOST_CHECK(CombinePSBTs(combined, {bare, with({valtype{0x01}})}) == TransactionError::OK);
    BOOST_CHECK(combined.inputs[0].final_script_witness.stack == std::vector<valtype>{valtype{0x01}});
    BOOST_CHECK(CombinePSBTs(combined, {with({valtype{0x01}}), with({valtype{0x01}})}) == TransactionError::OK);
    BOOST_CHECK(CombinePSBTs(combined, {with({valtype{0x01}}), with({valtype{0x02}})}) == TransactionError::INVALID_PSBT);
    PartiallySignedTransaction script_signed{unsigned_tx};
    script_signed.inputs[0].final_script_sig = CScript{} << OP_1;
    BOOST_CHECK(CombinePSBTs(combined, {with({valtype{0x01}}), script_signed}) == TransactionError::INVALID_PSBT);
    BOOST_CHECK(CombinePSBTs(combined, {script_signed, with({valtype{0x01}})}) == TransactionError::INVALID_PSBT);
    PartiallySignedTransaction other_half{unsigned_tx};
    other_half.inputs[1].final_script_witness.stack = half;
    BOOST_CHECK(CombinePSBTs(combined, {with(half), other_half}) == TransactionError::INVALID_PSBT);
}

BOOST_AUTO_TEST_SUITE_END()
