// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <addresstype.h>
#include <chainparams.h>
#include <coins.h>
#include <consensus/amount.h>
#include <consensus/consensus.h>
#include <consensus/tx_check.h>
#include <consensus/tx_verify.h>
#include <consensus/validation.h>
#include <core_io.h>
#include <crypto/sha256.h>
#include <hash.h>
#include <key.h>
#include <node/psbt.h>
#include <primitives/block.h>
#include <primitives/transaction.h>
#include <psbt.h>
#include <rpc/server.h>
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
#include <util/chaintype.h>
#include <util/error.h>
#include <util/strencodings.h>
#include <util/translation.h>

#include <boost/test/unit_test.hpp>

#include <cstddef>
#include <cstdint>
#include <ios>
#include <map>
#include <string>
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

void SetWitness(CTxIn& in, const std::vector<valtype>& stack)
{
    in.scriptWitness.stack = stack;
    in.scriptSig = WitnessCommitmentScript(in.scriptWitness);
}

const CScript P2PKH{CScript{} << OP_DUP << OP_HASH160
                              << valtype{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19}
                              << OP_EQUALVERIFY << OP_CHECKSIG};

struct OtherParams {
};

//! Test vector 1 of the DIP in the extended form
const std::string LEGACY_AND_WITNESS_INPUT_HEX{
    "030000000001023e23e8160039594a33894f6564e1b1348bbd7a0088d42c4acb73eeaed59c009d000000006a473030303030"
    "3030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030"
    "3030303030303030303030303030303021020202020202020202020202020202020202020202020202020202020202020202"
    "feffffff2e7d2c03a9507ae265ecf5b5356885a53393a2029d241394997265a1a25aefc605000000226a2037680a43361395"
    "354956cf91385cdf9a5e441a5a9e953e19919cf32219b7d2cafeffffff0201000000000000001976a9140001020304050607"
    "08090a0b0c0d0e0f1011121388ac02000000000000002252204813494d137e1631bba301d5acab6e7bb7aa74ce1185d45656"
    "5ef51d737677b20003fd25024444444444444444444444444444444444444444444444444444444444444444444444444444"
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
    "4444444444444444444444333101555555555555555555555555555555555555555555555555555555555555555555555555"
    "555555555555555555555555ac21d16666666666666666666666666666666666666666666666666666666666666666000000"
    "00"};

//! Test vector 1 of the DIP
CMutableTransaction LegacyAndWitnessInput()
{
    CMutableTransaction tx;
    tx.nVersion = 3;
    tx.nType = TRANSACTION_NORMAL;
    tx.vin.emplace_back(COutPoint{Sha("b"), 0}, CScript{} << valtype(71, 0x30) << valtype(33, 0x02), 0xfffffffe);
    tx.vin.emplace_back(COutPoint{Sha("c"), 5}, CScript{}, 0xfffffffe);
    valtype leaf{0x31, 0x01};
    leaf.insert(leaf.end(), 48, 0x55);
    leaf.push_back(0xac);
    valtype control{0xd1};
    control.insert(control.end(), 32, 0x66);
    SetWitness(tx.vin[1], {valtype(549, 0x44), leaf, control});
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
    tx.vin.emplace_back(COutPoint{Sha("a"), 1}, CScript{}, 0xfffffffe);
    valtype leaf{0x21, 0x01};
    leaf.insert(leaf.end(), 48, 0x33);
    leaf.push_back(0xac);
    SetWitness(tx.vin[0], {valtype(5778, 0x11), leaf, valtype{0xd1}});
    tx.vout.emplace_back(12345678, P2PKH);
    tx.nLockTime = 777;
    return tx;
}

int64_t VirtualSize(const CTransaction& tx)
{
    return (GetTransactionWeight(tx) + WITNESS_SCALE_FACTOR - 1) / WITNESS_SCALE_FACTOR;
}

//! A chain that schedules the deployment that activates witnesses
struct RegTestBasicSetup : public BasicTestingSetup {
    RegTestBasicSetup() :
        BasicTestingSetup{ChainType::REGTEST}
    {
    }
};

UniValue Decoded(const CMutableTransaction& tx, TxWitnessView witness_view = TxWitnessView::SHOWN)
{
    UniValue shown{UniValue::VOBJ};
    TxToUniv(CTransaction{tx}, /*block_hash=*/uint256{}, shown, /*include_hex=*/true, witness_view);
    return shown;
}
} // namespace

BOOST_FIXTURE_TEST_SUITE(witness_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(transaction_without_witness_serializes_as_before)
{
    CMutableTransaction mtx;
    mtx.nVersion = 3;
    mtx.nType = TRANSACTION_PROVIDER_REGISTER;
    mtx.vin.emplace_back(COutPoint{uint256::ONE, 7}, CScript{} << valtype(72, 1) << valtype(33, 2));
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
    BOOST_CHECK(GetWitnessForm(tx) == WitnessForm::COMPLETE);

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
        unsigned int base_size;
        unsigned int total_size;
        int32_t weight;
        int64_t vsize;
        std::string extended_sha256;
    };
    const Vector vectors[]{
        {LegacyAndWitnessInput(), "6d7f81842497695d8059e2e155336a7a75345f54ba08e419f83220c1be06e4c5", 309, 951, 1878,
         470, "bf229d54b75f20af9ab9064d134cff13123e55167a7469f5db720d3917e10661"},
        {OneWitnessInput(), "40ec348dbfc7c9b44dc9d95301dfe6eb9ebe1897b01d4fa933c0f6d32ac267d7", 119, 5957, 6314, 1579,
         "a41ad18661130d0b1f4ad53b9225a2ac2582d7b2621ed91a3ed50bf6fcd8a738"},
    };
    BOOST_CHECK_EQUAL(HexStr(Ser(TX_WITH_WITNESS(vectors[0].mtx))), LEGACY_AND_WITNESS_INPUT_HEX);
    BOOST_CHECK_EQUAL(HexStr(vectors[0].mtx.vin[1].scriptSig),
                      "6a2037680a43361395354956cf91385cdf9a5e441a5a9e953e19919cf32219b7d2ca");

    for (const Vector& v : vectors) {
        const CTransaction tx{v.mtx};
        BOOST_CHECK(tx.HasWitness());
        BOOST_CHECK(v.mtx.HasWitness());

        // version and type, marker and flag, inputs, outputs, a witness for each input, lock time
        DataStream expected;
        expected << int32_t{3} << uint8_t{0} << uint8_t{1} << tx.vin << tx.vout;
        for (const CTxIn& in : tx.vin)
            expected << in.scriptWitness.stack;
        expected << tx.nLockTime;
        const valtype extended{Bytes(expected)};
        BOOST_CHECK(Ser(TX_WITH_WITNESS(tx)) == extended);
        BOOST_CHECK(Ser(TX_WITH_WITNESS(v.mtx)) == extended);
        uint256 extended_sha256;
        CSHA256().Write(extended.data(), extended.size()).Finalize(extended_sha256.begin());
        BOOST_CHECK_EQUAL(HexStr(extended_sha256), v.extended_sha256);

        // A stream that names no form, and the id, use the form without witnesses
        DataStream expected_base;
        expected_base << int32_t{3} << tx.vin << tx.vout << tx.nLockTime;
        const valtype base{Bytes(expected_base)};
        BOOST_CHECK(Ser(TX_NO_WITNESS(tx)) == base);
        BOOST_CHECK(Ser(tx) == base);
        BOOST_CHECK(Ser(v.mtx) == base);
        BOOST_CHECK(tx.GetHash().ToUint256() == Hash(base));
        BOOST_CHECK(v.mtx.GetHash() == tx.GetHash());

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
            BOOST_REQUIRE_EQUAL(read.vin.size(), tx.vin.size());
            for (size_t i = 0; i < tx.vin.size(); ++i) {
                BOOST_CHECK(read.vin[i].scriptWitness.stack == tx.vin[i].scriptWitness.stack);
            }
            BOOST_CHECK(GetWitnessForm(read) == WitnessForm::COMPLETE);
        }
        // The form without witnesses is read the same by both readers and has the id of the transaction
        for (const TransactionSerParams& params : {TX_WITH_WITNESS, TX_NO_WITNESS}) {
            DataStream ss{base};
            const CTransaction read{deserialize, params, ss};
            BOOST_CHECK(ss.empty());
            BOOST_CHECK(read.GetHash() == tx.GetHash());
            BOOST_CHECK(!read.HasWitness());
            BOOST_CHECK(GetWitnessForm(read) == WitnessForm::STRIPPED);
        }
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
           << std::vector<valtype>(MAX_STACK_SIZE) << tx.nLockTime;
        BOOST_CHECK(read(ss));
    }
    {
        // One item more is refused at the count: the items are not looked at, and here they are not even there
        DataStream ss;
        ss << int32_t{3} << uint8_t{0} << uint8_t{1} << tx.vin << tx.vout << std::vector<valtype>{}
           << COMPACTSIZE(uint64_t{MAX_STACK_SIZE} + 1);
        BOOST_CHECK_EXCEPTION(read(ss), std::ios_base::failure, HasReason("Vector length limit exceeded"));
    }
    {
        // A reader with a bound on witness bytes stops at the count of the witness that passes it:
        // no item of the second witness is read, and nothing comes off the bound for it
        CMutableTransaction wide;
        wide.vin.resize(3);
        for (CTxIn& in : wide.vin)
            in.scriptWitness.stack.resize(MAX_STACK_SIZE);
        wide.vout.emplace_back(1, P2PKH);
        const uint64_t witness_size{::GetSerializeSize(wide.vin[0].scriptWitness.stack)};
        BOOST_CHECK_EQUAL(witness_size, 3U + MAX_STACK_SIZE);
        uint64_t budget{2 * witness_size - 1};
        const TransactionSerParams bounded{.allow_witness = true, .witness_budget = &budget};
        DataStream ss;
        ss << TX_WITH_WITNESS(wide);
        CMutableTransaction out;
        BOOST_CHECK_EXCEPTION(ss >> bounded(out), std::ios_base::failure, HasReason("Witness size limit exceeded"));
        BOOST_CHECK_EQUAL(ss.size(), MAX_STACK_SIZE + witness_size + sizeof(wide.nLockTime));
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

            tx.vin.emplace_back(COutPoint{uint256::ONE, 0});
            SetWitness(tx.vin[0], {valtype{1}});
            BOOST_CHECK(Ser(TX_WITH_WITNESS(tx)) == Ser(TX_NO_WITNESS(tx)));
            BOOST_CHECK(GetWitnessForm(CTransaction{tx}) == WitnessForm::MALFORMED);
            tx.vin[0].scriptWitness.SetNull();
            BOOST_CHECK(GetWitnessForm(CTransaction{tx}) == WitnessForm::COMPLETE);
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
    BOOST_CHECK_EQUAL(extended.size() - base.size(), (951U - 309U) + (5957U - 119U));
    BOOST_CHECK_EQUAL(GetBlockWeight(block), static_cast<int64_t>(3 * base.size() + extended.size()));

    CBlock read;
    BOOST_CHECK(ReadsWhole(extended, TX_WITH_WITNESS(read)));
    BOOST_CHECK(Ser(TX_WITH_WITNESS(read)) == extended);
    BOOST_REQUIRE_EQUAL(read.vtx.size(), block.vtx.size());
    BOOST_CHECK(read.vtx[1]->HasWitness() && read.vtx[2]->HasWitness());

    // A bound on witness bytes holds for the whole of what is read: the witnesses of both
    // transactions, without marker and flag, come off it, and one byte too few refuses the block
    const uint64_t witness_size{(951U - 309U - 2U) + (5957U - 119U - 2U)};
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
    BOOST_REQUIRE_EQUAL(stripped.vtx.size(), block.vtx.size());
    for (size_t i = 0; i < block.vtx.size(); ++i) {
        BOOST_CHECK(stripped.vtx[i]->GetHash() == block.vtx[i]->GetHash());
    }

    block.vtx.resize(1);
    BOOST_CHECK_EQUAL(GetBlockWeight(block), static_cast<int64_t>(WITNESS_SCALE_FACTOR * ::GetSerializeSize(block)));
}

BOOST_AUTO_TEST_CASE(witness_commitment)
{
    CScriptWitness witness;
    witness.stack = {valtype{1, 2, 3}, valtype{}, valtype(300, 7)};

    // SHA256(SHA256(tag) || SHA256(tag) || witness), the witness as a transaction serializes it
    const uint256 tag{Sha("Dash/witness")};
    const valtype ser{Ser(witness.stack)};
    BOOST_CHECK_EQUAL(ser.size(), 1U + (1 + 3) + 1 + (3 + 300));
    uint256 expected;
    CSHA256().Write(tag.begin(), 32).Write(tag.begin(), 32).Write(ser.data(), ser.size()).Finalize(expected.begin());
    BOOST_CHECK(ComputeWitnessHash(witness) == expected);
    BOOST_CHECK(ComputeWitnessHash(CScriptWitness{}) != expected);

    const CScript commitment{WitnessCommitmentScript(witness)};
    valtype bytes{0x6a, 0x20};
    bytes.insert(bytes.end(), expected.begin(), expected.end());
    BOOST_CHECK(valtype(commitment.begin(), commitment.end()) == bytes);
    BOOST_CHECK(commitment.IsWitnessCommitment());

    const valtype hash{expected.begin(), expected.end()};
    BOOST_CHECK(!(CScript{} << hash).IsWitnessCommitment());
    BOOST_CHECK(!(CScript{} << OP_RETURN << valtype(31, 1)).IsWitnessCommitment());
    BOOST_CHECK(!(CScript{} << OP_RETURN << valtype(33, 1)).IsWitnessCommitment());
    BOOST_CHECK(!(CScript{} << OP_RETURN << hash << OP_0).IsWitnessCommitment());
    BOOST_CHECK(!(CScript{} << OP_0 << OP_RETURN << hash).IsWitnessCommitment());
    valtype pushdata{0x6a, 0x4c, 0x20};
    pushdata.insert(pushdata.end(), hash.begin(), hash.end());
    BOOST_CHECK(!CScript(pushdata.begin(), pushdata.end()).IsWitnessCommitment());
    BOOST_CHECK(!CScript{}.IsWitnessCommitment());
    for (const size_t pos : {size_t{0}, size_t{1}}) {
        valtype wrong_prefix{bytes};
        wrong_prefix[pos] ^= 1;
        BOOST_CHECK_EQUAL(wrong_prefix.size(), WITNESS_COMMITMENT_SIZE);
        BOOST_CHECK(!CScript(wrong_prefix.begin(), wrong_prefix.end()).IsWitnessCommitment());
    }
}

BOOST_AUTO_TEST_CASE(witness_form)
{
    const auto form{[](const CMutableTransaction& tx) { return GetWitnessForm(CTransaction{tx}); }};
    const std::vector<valtype> stack{valtype{1}, valtype{2, 3}};

    CMutableTransaction tx;
    tx.vin.emplace_back(COutPoint{uint256::ONE, 0}, CScript{} << valtype(72, 1));
    tx.vin.emplace_back(COutPoint{uint256::ONE, 1});
    tx.vin.emplace_back(COutPoint{uint256::ONE, 2});
    tx.vout.emplace_back(1, P2PKH);
    BOOST_CHECK(form(tx) == WitnessForm::COMPLETE);

    SetWitness(tx.vin[1], stack);
    SetWitness(tx.vin[2], {valtype{4}});
    BOOST_CHECK(form(tx) == WitnessForm::COMPLETE);

    {
        CMutableTransaction stripped{tx};
        stripped.vin[1].scriptWitness.SetNull();
        BOOST_CHECK(form(stripped) == WitnessForm::STRIPPED);
        stripped.vin[2].scriptWitness.SetNull();
        BOOST_CHECK(form(stripped) == WitnessForm::STRIPPED);
        BOOST_CHECK(stripped.GetHash() == tx.GetHash());
    }
    {
        CMutableTransaction other_witness{tx};
        other_witness.vin[1].scriptWitness.stack[0][0] ^= 1;
        BOOST_CHECK(form(other_witness) == WitnessForm::MALFORMED);
        BOOST_CHECK(other_witness.GetHash() == tx.GetHash());
        // also where another input's witness is missing, after it or before it
        other_witness.vin[2].scriptWitness.SetNull();
        BOOST_CHECK(form(other_witness) == WitnessForm::MALFORMED);
        std::swap(other_witness.vin[1], other_witness.vin[2]);
        BOOST_CHECK(form(other_witness) == WitnessForm::MALFORMED);
    }
    {
        CMutableTransaction swapped{tx};
        std::swap(swapped.vin[1].scriptWitness, swapped.vin[2].scriptWitness);
        BOOST_CHECK(form(swapped) == WitnessForm::MALFORMED);
    }
    {
        // A copy that is malformed at one input stays so whatever its later inputs are: complete,
        // without their witness, or malformed too
        CMutableTransaction first{tx};
        first.vin[0].scriptWitness.stack = stack;
        BOOST_CHECK(form(first) == WitnessForm::MALFORMED);
        first.vin[1].scriptWitness.SetNull();
        BOOST_CHECK(form(first) == WitnessForm::MALFORMED);
        first.vin[2].scriptWitness.stack = stack;
        BOOST_CHECK(form(first) == WitnessForm::MALFORMED);
        // and a copy is not complete for the inputs after one that lacks its witness
        CMutableTransaction last{tx};
        last.vin[1].scriptWitness.SetNull();
        last.vin[2].scriptWitness.stack = stack;
        BOOST_CHECK(form(last) == WitnessForm::MALFORMED);
    }
    {
        CMutableTransaction uncommitted{tx};
        uncommitted.vin[0].scriptWitness.stack = stack;
        BOOST_CHECK(form(uncommitted) == WitnessForm::MALFORMED);
        BOOST_CHECK(uncommitted.GetHash() == tx.GetHash());
    }
    {
        // No witness is a witness left out, so a commitment to a witness without items is met by no copy
        CMutableTransaction empty{tx};
        SetWitness(empty.vin[1], {});
        BOOST_CHECK(form(empty) == WitnessForm::EMPTY_COMMITMENT);
        empty.vin[2].scriptWitness.SetNull();
        BOOST_CHECK(form(empty) == WitnessForm::EMPTY_COMMITMENT);
        // That is said of the transaction, whatever else is wrong with the copy: a witness on
        // the input, or on an input before it that commits to none or to another
        empty.vin[1].scriptWitness.stack = stack;
        BOOST_CHECK(form(empty) == WitnessForm::EMPTY_COMMITMENT);
        empty.vin[0].scriptWitness.stack = stack;
        BOOST_CHECK(form(empty) == WitnessForm::EMPTY_COMMITMENT);
        std::swap(empty.vin[1], empty.vin[2]);
        empty.vin[1].scriptWitness.stack = stack;
        BOOST_CHECK(form(empty) == WitnessForm::EMPTY_COMMITMENT);
        empty = tx;
        empty.vin[2].scriptWitness.SetNull();
        // A witness of one empty item is a witness
        SetWitness(empty.vin[1], {valtype{}});
        BOOST_CHECK(form(empty) == WitnessForm::STRIPPED);
        SetWitness(empty.vin[2], {valtype{4}});
        BOOST_CHECK(form(empty) == WitnessForm::COMPLETE);
    }

    CMutableTransaction coinbase;
    coinbase.vin.emplace_back(COutPoint{}, WitnessCommitmentScript(CScriptWitness{}));
    coinbase.vout.emplace_back(1, P2PKH);
    BOOST_CHECK(form(coinbase) == WitnessForm::COMPLETE);
    coinbase.vin[0].scriptWitness.stack = stack;
    BOOST_CHECK(form(coinbase) == WitnessForm::MALFORMED);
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
        {leaf_after_zeros(391, 0x51), 399, 0, 0},
        {leaf_after_zeros(392, 0x51), 400, 0, 1},
        {leaf_after_zeros(791, 0xac), 799, 1, 2},
        {leaf_after_zeros(792, 0xac), 800, 1, 3},
        // the count by size needs no leaf
        {{valtype(396, 0xac)}, 400, 0, 1},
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
    tx.vin.emplace_back(COutPoint{uint256::ONE, 0});
    tx.vin.emplace_back(COutPoint{uint256::ONE, 1});
    tx.vin.emplace_back(COutPoint{uint256::ONE, 2});
    coins.AddCoin(tx.vin[0].prevout, Coin{CTxOut{1, merkle_root_output}, 1, false}, false);
    coins.AddCoin(tx.vin[1].prevout, Coin{CTxOut{1, P2PKH}, 1, false}, false);
    coins.AddCoin(tx.vin[2].prevout, Coin{CTxOut{1, merkle_root_output}, 1, false}, false);
    SetWitness(tx.vin[0], leaf_after_zeros(792, 0xac));
    SetWitness(tx.vin[1], leaf_after_zeros(792, 0xac));
    SetWitness(tx.vin[2], {ParseHex("bcbdbebf"), ParseHex("d1")});
    BOOST_CHECK_EQUAL(GetWitnessSigOpCount(CTransaction{tx}, coins), 3U + 4U);
}

BOOST_AUTO_TEST_CASE(transaction_witness_rules)
{
    const auto check{[](const CMutableTransaction& tx, bool witness_active) {
        TxValidationState state;
        const bool ok{CheckTransactionWitness(CTransaction{tx}, state, witness_active)};
        BOOST_CHECK_EQUAL(ok, state.IsValid());
        return state;
    }};
    const auto fails{[&check](const CMutableTransaction& tx, TxValidationResult result, const std::string& reason) {
        const TxValidationState state{check(tx, /*witness_active=*/true)};
        BOOST_CHECK_MESSAGE(state.GetResult() == result && state.GetRejectReason() == reason,
                            "expected " << reason << ", got " << state.ToString());
    }};

    CMutableTransaction legacy;
    legacy.vin.emplace_back(COutPoint{uint256::ONE, 0}, CScript{} << valtype(72, 1));
    legacy.vout.emplace_back(1, P2PKH);
    BOOST_CHECK(check(legacy, false).IsValid());
    BOOST_CHECK(check(legacy, true).IsValid());

    const CMutableTransaction with_witness{LegacyAndWitnessInput()};
    BOOST_CHECK(check(with_witness, true).IsValid());
    {
        // Before witnesses are active a witness is refused, as a copy and not by its id
        const TxValidationState state{check(with_witness, false)};
        BOOST_CHECK(state.GetResult() == TxValidationResult::TX_WITNESS_MUTATED);
        BOOST_CHECK_EQUAL(state.GetRejectReason(), "bad-witness-premature");
        // and what commits to one without having it is left to the scripts, as it always was
        CMutableTransaction stripped{with_witness};
        stripped.vin[1].scriptWitness.SetNull();
        BOOST_CHECK(check(stripped, false).IsValid());
        CMutableTransaction empty{with_witness};
        SetWitness(empty.vin[1], {});
        BOOST_CHECK(check(empty, false).IsValid());
    }
    {
        CMutableTransaction stripped{with_witness};
        stripped.vin[1].scriptWitness.SetNull();
        fails(stripped, TxValidationResult::TX_WITNESS_STRIPPED, "bad-witness-missing");
    }
    {
        CMutableTransaction other_witness{with_witness};
        other_witness.vin[1].scriptWitness.stack[0][0] ^= 1;
        fails(other_witness, TxValidationResult::TX_WITNESS_MUTATED, "bad-witness-commitment");
        CMutableTransaction uncommitted{with_witness};
        uncommitted.vin[0].scriptWitness.stack = {valtype{1}};
        fails(uncommitted, TxValidationResult::TX_WITNESS_MUTATED, "bad-witness-commitment");
    }
    {
        // A commitment to a witness without items is invalid by the id, with or without other witnesses
        CMutableTransaction empty{with_witness};
        empty.vin[0].scriptSig = WitnessCommitmentScript(CScriptWitness{});
        fails(empty, TxValidationResult::TX_CONSENSUS, "bad-txns-witness-commitment-empty");
        empty.vin[1].scriptWitness.SetNull();
        fails(empty, TxValidationResult::TX_CONSENSUS, "bad-txns-witness-commitment-empty");
    }

    // The limits of a witness: 1,000 items, 16,225 bytes an item, 100,000 bytes serialized
    const auto with_stack{[&](const std::vector<valtype>& stack) {
        CMutableTransaction tx{with_witness};
        SetWitness(tx.vin[1], stack);
        return tx;
    }};
    BOOST_CHECK(check(with_stack(std::vector<valtype>(1000, valtype{1})), true).IsValid());
    fails(with_stack(std::vector<valtype>(1001, valtype{1})), TxValidationResult::TX_CONSENSUS, "bad-witness-size");
    BOOST_CHECK(check(with_stack({valtype(16225, 1), valtype{2}}), true).IsValid());
    fails(with_stack({valtype(16226, 1), valtype{2}}), TxValidationResult::TX_CONSENSUS, "bad-witness-size");

    // A witness of seven items, six of them of 16,225 bytes, whose serialization has the given size
    const auto witness_of_size{[](size_t size) {
        std::vector<valtype> stack(6, valtype(16225, 1));
        stack.emplace_back(size - (1 + 6 * (3 + 16225)) - 3, 1);
        BOOST_CHECK_EQUAL(::GetSerializeSize(stack), size);
        return stack;
    }};
    {
        // The limits are those of the transaction's own witnesses: a copy with another witness, however large, or
        // without one, is a malformed or a stripped copy and says nothing of the id
        CMutableTransaction oversized{with_stack({valtype(16226, 1), valtype{2}})};
        oversized.vin[1].scriptSig = with_witness.vin[1].scriptSig;
        fails(oversized, TxValidationResult::TX_WITNESS_MUTATED, "bad-witness-commitment");
        oversized = with_stack({valtype(16226, 1), valtype{2}});
        oversized.vin[1].scriptWitness.SetNull();
        fails(oversized, TxValidationResult::TX_WITNESS_STRIPPED, "bad-witness-missing");
    }
    BOOST_CHECK(check(with_stack(witness_of_size(100000)), true).IsValid());
    fails(with_stack(witness_of_size(100001)), TxValidationResult::TX_CONSENSUS, "bad-witness-size");
    {
        // Weight: four inputs of 75 bytes each, one output, and witnesses that bring it to 400,000 and to one more
        CMutableTransaction heavy;
        heavy.vout.emplace_back(1, P2PKH);
        for (uint32_t i = 0; i < 4; ++i) {
            heavy.vin.emplace_back(COutPoint{uint256::ONE, i});
            SetWitness(heavy.vin.back(), witness_of_size(i < 2 ? 99655 : 99656));
        }
        BOOST_CHECK_EQUAL(GetTransactionWeight(CTransaction{heavy}), 400000);
        BOOST_CHECK(check(heavy, true).IsValid());
        SetWitness(heavy.vin[0], witness_of_size(99656));
        BOOST_CHECK_EQUAL(GetTransactionWeight(CTransaction{heavy}), 400001);
        fails(heavy, TxValidationResult::TX_CONSENSUS, "bad-txns-overweight");
        heavy.vin[3].scriptWitness.SetNull();
        fails(heavy, TxValidationResult::TX_WITNESS_STRIPPED, "bad-witness-missing");
    }

    // A coinbase has no witness
    CMutableTransaction coinbase;
    coinbase.vin.emplace_back(COutPoint{}, CScript{} << 1 << OP_0);
    coinbase.vout.emplace_back(1, P2PKH);
    BOOST_CHECK(check(coinbase, true).IsValid());
    coinbase.vin[0].scriptWitness.stack = {valtype{1}};
    fails(coinbase, TxValidationResult::TX_WITNESS_MUTATED, "bad-witness-commitment");
    // and its scriptSig is not read as a commitment
    coinbase.vin[0].scriptWitness.SetNull();
    coinbase.vin[0].scriptSig = WitnessCommitmentScript(CScriptWitness{});
    BOOST_CHECK(check(coinbase, true).IsValid());

    // Nor has a transaction of a type that is never in the extended serialization, whatever its inputs say
    for (const uint16_t type :
         {TRANSACTION_COINBASE, TRANSACTION_QUORUM_COMMITMENT, TRANSACTION_MNHF_SIGNAL, TRANSACTION_ASSET_UNLOCK}) {
        CMutableTransaction exempt{OneWitnessInput()};
        exempt.nType = type;
        fails(exempt, TxValidationResult::TX_WITNESS_MUTATED, "bad-witness-commitment");
        exempt.vin[0].scriptWitness.SetNull();
        BOOST_CHECK(check(exempt, true).IsValid());
    }
}

BOOST_AUTO_TEST_CASE(block_cost_limits)
{
    struct Case {
        uint64_t block_size;
        uint64_t max_weight;
        uint64_t max_witness_size;
    };
    for (const Case& c : {Case{1000000, 4000000, 2000000}, Case{2000000, 8000000, 4000000}, Case{2000001, 8000004, 4000000},
                          Case{8000000, 32000000, 4000000}, Case{uint64_t{1} << 31, uint64_t{1} << 33, 4000000}}) {
        const BlockCostLimits limits{BlockCostLimitsForSize(c.block_size)};
        BOOST_CHECK_EQUAL(limits.max_weight, c.max_weight);
        BOOST_CHECK_EQUAL(limits.max_witness_size, c.max_witness_size);
    }
    BOOST_CHECK_EQUAL(BlockCostLimitsForSize(MAX_DIP0001_BLOCK_SIZE).max_weight, 8000000U);
}

BOOST_AUTO_TEST_CASE(a_transaction_in_hex)
{
    const CMutableTransaction with_witness{OneWitnessInput()};
    CMutableTransaction stripped{with_witness};
    stripped.vin[0].scriptWitness.SetNull();
    const std::string whole_hex{HexStr(Ser(TX_WITH_WITNESS(with_witness)))};
    const std::string stripped_hex{HexStr(Ser(TX_NO_WITNESS(with_witness)))};
    BOOST_REQUIRE(whole_hex != stripped_hex);

    // A transaction is written as it is, or without its witnesses
    BOOST_CHECK_EQUAL(EncodeHexTx(CTransaction{with_witness}), whole_hex);
    BOOST_CHECK_EQUAL(EncodeHexTx(CTransaction{with_witness}, /*without_witness=*/true), stripped_hex);
    BOOST_CHECK_EQUAL(EncodeHexTx(CTransaction{stripped}), stripped_hex);

    // and read in the form that the reader names: the one without witnesses unless it says otherwise
    CMutableTransaction read;
    BOOST_CHECK(!DecodeHexTx(read, whole_hex));
    BOOST_CHECK(!DecodeHexTx(read, whole_hex, TX_NO_WITNESS));
    BOOST_REQUIRE(DecodeHexTx(read, whole_hex, TX_WITH_WITNESS));
    BOOST_CHECK(read.vin[0].scriptWitness.stack == with_witness.vin[0].scriptWitness.stack);
    BOOST_CHECK_EQUAL(EncodeHexTx(CTransaction{read}), whole_hex);
    for (const auto& params : {TX_NO_WITNESS, TX_WITH_WITNESS}) {
        CMutableTransaction copy;
        BOOST_REQUIRE(DecodeHexTx(copy, stripped_hex, params));
        BOOST_CHECK(copy.vin[0].scriptWitness.IsNull());
        BOOST_CHECK_EQUAL(EncodeHexTx(CTransaction{copy}), stripped_hex);
    }

    // with no more witness bytes than the reader allows
    const uint64_t witness_size{::GetSerializeSize(with_witness.vin[0].scriptWitness.stack)};
    for (const auto& [allowed, reads] : {std::pair{witness_size, true}, std::pair{witness_size - 1, false}}) {
        uint64_t budget{allowed};
        CMutableTransaction copy;
        BOOST_CHECK_EQUAL(DecodeHexTx(copy, whole_hex,
                                      TransactionSerParams{.allow_witness = true, .witness_budget = &budget}),
                          reads);
        if (reads) BOOST_CHECK_EQUAL(budget, 0U);
    }

    // A transaction without inputs and with one output begins as the form with witnesses does,
    // and is read as what it is
    CMutableTransaction no_inputs;
    no_inputs.vout.emplace_back(1, P2PKH);
    const std::string no_inputs_hex{EncodeHexTx(CTransaction{no_inputs})};
    BOOST_CHECK_EQUAL(no_inputs_hex.substr(8, 4), "0001");
    for (const auto& params : {TX_NO_WITNESS, TX_WITH_WITNESS}) {
        CMutableTransaction copy;
        BOOST_REQUIRE(DecodeHexTx(copy, no_inputs_hex, params));
        BOOST_CHECK(copy.vin.empty());
        BOOST_CHECK(copy.vout == no_inputs.vout);
    }
    BOOST_CHECK(!DecodeHexTx(read, whole_hex + "00", TX_WITH_WITNESS));
    BOOST_CHECK(!DecodeHexTx(read, "zz", TX_WITH_WITNESS));

    // Bytes that are both the form with witnesses of a transaction with one input and a
    // transaction without inputs, which has what follows the first bytes as the script of its one
    // output, are read as the one whose scripts are scripts, and as the first if both are or
    // neither is
    const auto both_forms{[](const CScript& script_pub_key, uint32_t sequence) {
        CMutableTransaction tx;
        tx.vin.emplace_back(COutPoint{uint256{}, 0}, CScript{}, sequence);
        SetWitness(tx.vin[0], {valtype{}});
        tx.vout.emplace_back(1, script_pub_key);
        valtype bytes{Ser(TX_WITH_WITNESS(tx))};
        // The eighth byte of the hash of the outpoint, after version and type, the two counts
        // and the amount, is the length of that script, which ends before the lock time
        constexpr size_t LENGTH_POS{4 + 2 + 8};
        bytes[LENGTH_POS] = static_cast<unsigned char>(bytes.size() - LENGTH_POS - 1 - sizeof(tx.nLockTime));
        return HexStr(bytes);
    }};
    const CScript no_script{CScript{} << OP_INVALIDOPCODE};
    for (const auto& [hex, inputs] : {std::pair{both_forms(P2PKH, 0), 1U}, std::pair{both_forms(no_script, 0), 0U},
                                      std::pair{both_forms(no_script, CTxIn::SEQUENCE_FINAL), 1U}}) {
        CMutableTransaction copy;
        BOOST_REQUIRE(DecodeHexTx(copy, hex, TX_WITH_WITNESS));
        BOOST_CHECK_EQUAL(copy.vin.size(), inputs);
        BOOST_CHECK_EQUAL(HexStr(Ser(inputs ? TX_WITH_WITNESS(copy) : TX_NO_WITNESS(copy))), hex);
        BOOST_REQUIRE(DecodeHexTx(copy, hex, TX_NO_WITNESS));
        BOOST_CHECK(copy.vin.empty());
    }

    // On a chain that does not schedule witnesses a decoded transaction has no field for them
    BOOST_CHECK(RPCTxWitnessView(Params().GetConsensus()) == TxWitnessView::NONE);
    const UniValue shown{Decoded(stripped, TxWitnessView::NONE)};
    BOOST_CHECK(!shown.exists("vsize"));
    BOOST_CHECK(!shown.exists("weight"));
    BOOST_CHECK(!shown["vin"][0].exists("witness_missing"));
    BOOST_CHECK_EQUAL(shown["hex"].get_str(), stripped_hex);
}

BOOST_FIXTURE_TEST_CASE(a_transaction_decoded_where_witnesses_are_scheduled, RegTestBasicSetup)
{
    const CMutableTransaction with_witness{OneWitnessInput()};
    const CTransaction tx{with_witness};
    const std::string whole_hex{EncodeHexTx(tx)};
    const std::string stripped_hex{EncodeHexTx(tx, /*without_witness=*/true)};

    // Its sizes and its witness are shown whichever form the hex has
    BOOST_CHECK(RPCTxWitnessView(Params().GetConsensus()) == TxWitnessView::SHOWN_HEX_WITHOUT);
    for (const TxWitnessView witness_view : {TxWitnessView::SHOWN, TxWitnessView::SHOWN_HEX_WITHOUT}) {
        const UniValue shown{Decoded(with_witness, witness_view)};
        BOOST_CHECK_EQUAL(shown["size"].getInt<int64_t>(), static_cast<int64_t>(whole_hex.size() / 2));
        BOOST_CHECK_EQUAL(shown["weight"].getInt<int64_t>(), GetTransactionWeight(tx));
        BOOST_CHECK_EQUAL(shown["weight"].getInt<int64_t>(),
                          static_cast<int64_t>(3 * stripped_hex.size() / 2 + whole_hex.size() / 2));
        BOOST_CHECK_EQUAL(shown["vsize"].getInt<int64_t>(), VirtualSize(tx));
        const UniValue& witness{shown["vin"][0]["txinwitness"]};
        BOOST_REQUIRE_EQUAL(witness.size(), with_witness.vin[0].scriptWitness.stack.size());
        for (size_t i{0}; i < witness.size(); ++i) {
            BOOST_CHECK_EQUAL(witness[i].get_str(), HexStr(with_witness.vin[0].scriptWitness.stack[i]));
        }
        BOOST_CHECK(!shown["vin"][0].exists("witness_missing"));
        BOOST_CHECK_EQUAL(shown["hex"].get_str(), witness_view == TxWitnessView::SHOWN_HEX_WITHOUT ? stripped_hex : whole_hex);
    }

    // A copy without the witness that its input commits to is shown as one
    CMutableTransaction stripped{with_witness};
    stripped.vin[0].scriptWitness.SetNull();
    UniValue shown{Decoded(stripped)};
    BOOST_CHECK(shown["vin"][0]["witness_missing"].get_bool());
    BOOST_CHECK(!shown["vin"][0].exists("txinwitness"));
    BOOST_CHECK_EQUAL(shown["vsize"].getInt<int64_t>(), shown["size"].getInt<int64_t>());
    BOOST_CHECK_EQUAL(shown["weight"].getInt<int64_t>(), 4 * shown["size"].getInt<int64_t>());

    // and an input that commits to nothing has neither field
    stripped.vin[0].scriptSig = CScript{} << valtype(71, 0x30) << valtype(33, 0x02);
    shown = Decoded(stripped);
    BOOST_CHECK(!shown["vin"][0].exists("witness_missing"));
    BOOST_CHECK(!shown["vin"][0].exists("txinwitness"));

    // A transaction of a type that has no witnesses lacks none, and a witness is shown where
    // there is one, also in a coinbase
    stripped = with_witness;
    stripped.vin[0].scriptWitness.SetNull();
    stripped.nVersion = 3;
    stripped.nType = TRANSACTION_ASSET_UNLOCK;
    BOOST_CHECK(!Decoded(stripped)["vin"][0].exists("witness_missing"));
    CMutableTransaction coinbase;
    coinbase.vin.emplace_back(COutPoint{}, CScript{} << 1 << OP_0);
    coinbase.vin[0].scriptWitness.stack = {valtype{7}};
    coinbase.vout.emplace_back(1, P2PKH);
    shown = Decoded(coinbase);
    BOOST_REQUIRE(shown["vin"][0].exists("coinbase"));
    BOOST_CHECK_EQUAL(shown["vin"][0]["txinwitness"][0].get_str(), "07");
    coinbase.vin[0].scriptWitness.SetNull();
    coinbase.vin[0].scriptSig = stripped.vin[0].scriptSig;
    BOOST_CHECK(!Decoded(coinbase)["vin"][0].exists("witness_missing"));
}

BOOST_AUTO_TEST_CASE(signing_leaves_an_input_with_a_witness_alone)
{
    const CKey key{GenerateRandomKey()};
    FillableSigningProvider keystore;
    BOOST_REQUIRE(keystore.AddKey(key));
    const CScript spent_script{GetScriptForDestination(PKHash{key.GetPubKey()})};

    CMutableTransaction tx;
    tx.vin.emplace_back(COutPoint{Sha("ordinary"), 0});
    tx.vin.emplace_back(COutPoint{Sha("witness"), 0});
    tx.vin.emplace_back(COutPoint{Sha("stripped"), 0});
    SetWitness(tx.vin[1], {valtype{1, 2}});
    SetWitness(tx.vin[2], {valtype{3}});
    tx.vin[2].scriptWitness.SetNull();
    tx.vout.emplace_back(1, P2PKH);
    std::map<COutPoint, Coin> coins;
    for (const CTxIn& txin : tx.vin) {
        coins.emplace(txin.prevout, Coin{CTxOut{COIN, spent_script}, /*nHeightIn=*/1, /*fCoinBaseIn=*/false});
    }

    CMutableTransaction signed_tx{tx};
    std::map<int, bilingual_str> errors;
    BOOST_CHECK(!SignTransaction(signed_tx, &keystore, coins, SIGHASH_ALL, errors));
    BOOST_CHECK(!signed_tx.vin[0].scriptSig.empty());
    BOOST_CHECK_EQUAL(errors.count(0), 0U);
    BOOST_CHECK_EQUAL(errors.size(), 2U);
    for (const int i : {1, 2}) {
        BOOST_CHECK(errors.count(i));
        BOOST_CHECK(signed_tx.vin[i].scriptSig == tx.vin[i].scriptSig);
        BOOST_CHECK(signed_tx.vin[i].scriptWitness.stack == tx.vin[i].scriptWitness.stack);
    }

    // A witness on an input whose scriptSig commits to none is reported, although the scriptSig
    // is a signature that verifies, and is left where it is
    const CScript signature{signed_tx.vin[0].scriptSig};
    signed_tx.vin[0].scriptWitness.stack = {valtype{9}};
    errors.clear();
    BOOST_CHECK(!SignTransaction(signed_tx, &keystore, coins, SIGHASH_ALL, errors));
    BOOST_CHECK(errors.count(0));
    BOOST_CHECK(signed_tx.vin[0].scriptSig == signature);
    BOOST_CHECK(signed_tx.vin[0].scriptWitness.stack == std::vector<valtype>{valtype{9}});
}

BOOST_AUTO_TEST_CASE(psbt_carries_a_final_witness)
{
    const CMutableTransaction spent{OneWitnessInput()};
    CMutableTransaction stripped_spent{spent};
    stripped_spent.vin[0].scriptWitness.SetNull();

    // A spent transaction given with its witnesses is read, and kept and written without them
    const auto utxo_record{[](const valtype& tx_bytes) {
        DataStream ss;
        ss << valtype{PSBT_IN_NON_WITNESS_UTXO} << tx_bytes << PSBT_SEPARATOR;
        return ss;
    }};
    PSBTInput utxo_input;
    DataStream with_witness{utxo_record(Ser(TX_WITH_WITNESS(spent)))};
    with_witness >> utxo_input;
    BOOST_REQUIRE(utxo_input.non_witness_utxo);
    BOOST_CHECK(utxo_input.non_witness_utxo->GetHash() == spent.GetHash());
    BOOST_CHECK(!utxo_input.non_witness_utxo->HasWitness());
    BOOST_CHECK(utxo_input.non_witness_utxo->vout == spent.vout);
    BOOST_CHECK(Ser(utxo_input) == Bytes(utxo_record(Ser(TX_NO_WITNESS(stripped_spent)))));

    // and one without inputs and with one output, which begins as the form with witnesses does
    CMutableTransaction no_inputs;
    no_inputs.vout.emplace_back(1, P2PKH);
    DataStream without_inputs{utxo_record(Ser(TX_NO_WITNESS(no_inputs)))};
    PSBTInput no_inputs_input;
    without_inputs >> no_inputs_input;
    BOOST_CHECK(no_inputs_input.non_witness_utxo->GetHash() == no_inputs.GetHash());

    // but not one with more witness bytes than a transaction may have
    CMutableTransaction too_large{spent};
    SetWitness(too_large.vin[0], {valtype(MAX_TX_WEIGHT, 0x11)});
    DataStream over_bound{utxo_record(Ser(TX_WITH_WITNESS(too_large)))};
    PSBTInput refused;
    BOOST_CHECK_THROW(over_bound >> refused, std::ios_base::failure);

    CMutableTransaction unsigned_tx;
    unsigned_tx.vin.emplace_back(COutPoint{spent.GetHash(), 0});
    unsigned_tx.vout.emplace_back(1, P2PKH);
    CScriptWitness witness;
    witness.stack = {valtype{1, 2}, valtype(80, 3)};

    PartiallySignedTransaction finalized{unsigned_tx};
    finalized.inputs[0].non_witness_utxo = MakeTransactionRef(stripped_spent);
    finalized.inputs[0].final_script_sig = WitnessCommitmentScript(witness);
    finalized.inputs[0].final_script_witness = witness;
    BOOST_CHECK(PSBTInputSigned(finalized.inputs[0]));

    PartiallySignedTransaction read;
    BOOST_REQUIRE(ReadsWhole(Ser(finalized), read));
    BOOST_CHECK(read.inputs[0].final_script_witness.stack == witness.stack);
    BOOST_CHECK(read.inputs[0].final_script_sig == finalized.inputs[0].final_script_sig);
    BOOST_CHECK(read.tx->vin[0].scriptSig.empty());

    PartiallySignedTransaction merged{unsigned_tx};
    BOOST_REQUIRE(merged.Merge(read));
    BOOST_CHECK(merged.inputs[0].final_script_witness.stack == witness.stack);

    CMutableTransaction extracted;
    BOOST_REQUIRE(FinalizeAndExtractPSBT(merged, extracted));
    BOOST_CHECK(extracted.vin[0].scriptSig == WitnessCommitmentScript(witness));
    BOOST_CHECK(extracted.vin[0].scriptWitness.stack == witness.stack);
    BOOST_CHECK(GetWitnessForm(CTransaction{extracted}) == WitnessForm::COMPLETE);

    // An input with a final witness and no final scriptSig is finished: its scriptSig is the
    // commitment to that witness, and it is signed only then
    PartiallySignedTransaction witness_only{unsigned_tx};
    witness_only.inputs[0].non_witness_utxo = MakeTransactionRef(stripped_spent);
    witness_only.inputs[0].final_script_witness = witness;
    BOOST_CHECK(!PSBTInputSigned(witness_only.inputs[0]));
    BOOST_REQUIRE(FinalizeAndExtractPSBT(witness_only, extracted));
    BOOST_CHECK(PSBTInputSigned(witness_only.inputs[0]));
    BOOST_CHECK(witness_only.inputs[0].final_script_sig == WitnessCommitmentScript(witness));
    BOOST_CHECK(extracted.vin[0].scriptWitness.stack == witness.stack);
    BOOST_CHECK(GetWitnessForm(CTransaction{extracted}) == WitnessForm::COMPLETE);
}

BOOST_AUTO_TEST_CASE(psbt_final_witness_is_read_as_a_transaction_witness)
{
    CMutableTransaction unsigned_tx;
    unsigned_tx.vin.emplace_back(COutPoint{Sha("one"), 0});
    unsigned_tx.vin.emplace_back(COutPoint{Sha("two"), 0});
    unsigned_tx.vout.emplace_back(1, P2PKH);
    const auto psbt_with{[&](const std::vector<std::vector<valtype>>& stacks) {
        PartiallySignedTransaction psbt{unsigned_tx};
        for (size_t i{0}; i < stacks.size(); ++i) {
            psbt.inputs[i].final_script_witness.stack = stacks[i];
        }
        return psbt;
    }};
    const auto with_witnesses{[&](const std::vector<std::vector<valtype>>& stacks) { return Ser(psbt_with(stacks)); }};

    // No more items than a witness in a transaction may have
    BOOST_CHECK(ReadsWhole(with_witnesses({std::vector<valtype>(MAX_STACK_SIZE)}), PartiallySignedTransaction{}));
    BOOST_CHECK_EXCEPTION(ReadsWhole(with_witnesses({std::vector<valtype>(MAX_STACK_SIZE + 1)}),
                                     PartiallySignedTransaction{}),
                          std::ios_base::failure, HasReason("Vector length limit exceeded"));

    // and no more bytes, over all inputs, than the reader of a transaction takes
    BOOST_CHECK(ReadsWhole(with_witnesses({{valtype(MAX_TX_WEIGHT - 6)}}), PartiallySignedTransaction{}));
    BOOST_CHECK_EXCEPTION(ReadsWhole(with_witnesses({{valtype(MAX_TX_WEIGHT - 5)}}), PartiallySignedTransaction{}),
                          std::ios_base::failure, HasReason("Witness size limit exceeded"));
    BOOST_CHECK_EXCEPTION(ReadsWhole(with_witnesses({{valtype(MAX_TX_WEIGHT / 2)}, {valtype(MAX_TX_WEIGHT / 2)}}),
                                     PartiallySignedTransaction{}),
                          std::ios_base::failure, HasReason("Witness size limit exceeded"));

    // Two PSBTs do not merge into one with more: 200,006 and 199,994 bytes as read do, a witness
    // that both have counting once, and one byte more does not, with nothing merged
    const std::vector<valtype> first{valtype(MAX_TX_WEIGHT / 2)};
    const std::vector<valtype> fits{valtype(MAX_TX_WEIGHT / 2 - 12)};
    const std::vector<valtype> over{valtype(MAX_TX_WEIGHT / 2 - 11)};
    PartiallySignedTransaction merged{psbt_with({first})};
    BOOST_REQUIRE(merged.Merge(psbt_with({first, fits})));
    BOOST_CHECK(ReadsWhole(Ser(merged), PartiallySignedTransaction{}));
    PartiallySignedTransaction combined;
    BOOST_CHECK(CombinePSBTs(combined, {psbt_with({first}), psbt_with({{}, fits})}) == TransactionError::OK);
    BOOST_CHECK(ReadsWhole(Ser(combined), PartiallySignedTransaction{}));
    BOOST_REQUIRE(ReadsWhole(Ser(psbt_with({{}, over})), PartiallySignedTransaction{}));
    merged = psbt_with({first});
    BOOST_CHECK(!merged.Merge(psbt_with({{}, over})));
    BOOST_CHECK(merged.inputs[1].final_script_witness.IsNull());
    BOOST_CHECK(CombinePSBTs(combined, {psbt_with({first}), psbt_with({{}, over})}) == TransactionError::PSBT_FINAL_WITNESSES_TOO_LARGE);

    // and none beyond the stated size of the value
    for (const auto& [stated, reason] : {std::pair<uint8_t, const char*>{2, "Witness size limit exceeded"},
                                         {4, "Size of value was not the stated size"}}) {
        DataStream field;
        field << valtype{PSBT_IN_SCRIPTWITNESS} << stated << uint8_t{1} << valtype{0x51} << PSBT_SEPARATOR;
        PSBTInput input;
        BOOST_CHECK_EXCEPTION(field >> input, std::ios_base::failure, HasReason(reason));
    }
}

BOOST_AUTO_TEST_CASE(psbt_final_fields_that_do_not_agree)
{
    const CKey key{GenerateRandomKey()};
    FillableSigningProvider keystore;
    BOOST_REQUIRE(keystore.AddKey(key));
    CMutableTransaction spent;
    spent.vin.emplace_back(COutPoint{Sha("parent"), 0});
    spent.vout.emplace_back(COIN, GetScriptForDestination(PKHash{key.GetPubKey()}));
    spent.vout.emplace_back(COIN, CScript{} << OP_TRUE);
    const CTransactionRef spent_ref{MakeTransactionRef(spent)};
    const auto spending{[&](uint32_t n) {
        CMutableTransaction tx;
        tx.vin.emplace_back(COutPoint{spent.GetHash(), n});
        tx.vout.emplace_back(COIN / 2, P2PKH);
        PartiallySignedTransaction psbt{tx};
        psbt.inputs[0].non_witness_utxo = spent_ref;
        return psbt;
    }};
    CScriptWitness witness;
    witness.stack = {valtype{1, 2}};
    CScriptWitness other;
    other.stack = {valtype{3}};

    PartiallySignedTransaction signed_psbt{spending(0)};
    const PrecomputedTransactionData txdata{PrecomputePSBTData(signed_psbt)};
    BOOST_REQUIRE(SignPSBTInput(keystore, signed_psbt, 0, &txdata));
    const CScript signature{signed_psbt.inputs[0].final_script_sig};
    BOOST_REQUIRE(!signature.empty() && !signature.IsWitnessCommitment());

    // A signature that verifies beside a witness, a commitment to another witness, a commitment
    // without its witness: such a PSBT is not read, and where one is at hand it is not finalized
    for (const auto& [script_sig, final_witness] :
         std::vector<std::pair<CScript, CScriptWitness>>{{signature, witness},
                                                         {WitnessCommitmentScript(other), witness},
                                                         {WitnessCommitmentScript(witness), CScriptWitness{}}}) {
        PartiallySignedTransaction psbt{signed_psbt};
        psbt.inputs[0].final_script_sig = script_sig;
        psbt.inputs[0].final_script_witness = final_witness;
        BOOST_CHECK(!PSBTInputFinalFieldsAgree(psbt.inputs[0], psbt.tx->nType));
        PartiallySignedTransaction read;
        BOOST_CHECK_EXCEPTION(ReadsWhole(Ser(psbt), read), std::ios_base::failure,
                              HasReason("Input 0 has a final scriptSig and a final witness that do not agree"));
        CMutableTransaction extracted;
        BOOST_CHECK(!FinalizeAndExtractPSBT(psbt, extracted));
    }

    // nor a final witness in a transaction of a type that cannot have one
    PartiallySignedTransaction no_witnesses{spending(1)};
    no_witnesses.tx->nVersion = CTransaction::SPECIAL_VERSION;
    no_witnesses.tx->nType = TRANSACTION_MNHF_SIGNAL;
    no_witnesses.tx->vExtraPayload = {1};
    no_witnesses.inputs[0].final_script_witness = witness;
    BOOST_CHECK(!PSBTInputFinalFieldsAgree(no_witnesses.inputs[0], no_witnesses.tx->nType));
    CMutableTransaction extracted;
    BOOST_CHECK(!FinalizeAndExtractPSBT(no_witnesses, extracted));

    // A witness alone on an output that an empty scriptSig spends is finalized with its commitment,
    // and its input is final only then
    PartiallySignedTransaction alone{spending(1)};
    alone.inputs[0].final_script_witness = witness;
    node::PSBTAnalysis analysis{node::AnalyzePSBT(alone)};
    BOOST_CHECK(!analysis.inputs[0].is_final);
    BOOST_CHECK(analysis.next == PSBTRole::FINALIZER);
    BOOST_REQUIRE(FinalizeAndExtractPSBT(alone, extracted));
    BOOST_CHECK(extracted.vin[0].scriptSig == WitnessCommitmentScript(witness));
    BOOST_CHECK(GetWitnessForm(CTransaction{extracted}) == WitnessForm::COMPLETE);
    analysis = node::AnalyzePSBT(alone);
    BOOST_CHECK(analysis.inputs[0].is_final);
    BOOST_CHECK(analysis.next == PSBTRole::EXTRACTOR);

    // It counts as signed once its spent transaction is there too, which extraction needs
    PartiallySignedTransaction no_parent{alone};
    no_parent.inputs[0].non_witness_utxo = nullptr;
    BOOST_CHECK(!PSBTInputSigned(no_parent.inputs[0]));
    BOOST_CHECK(!PSBTInputSigned(no_parent, 0));
    BOOST_CHECK(PSBTInputSigned(alone.inputs[0]));
    BOOST_CHECK(PSBTInputSigned(alone, 0));
    // and has the output that the input spends
    PartiallySignedTransaction no_output{spending(2)};
    no_output.inputs[0].final_script_witness = witness;
    no_output.inputs[0].final_script_sig = WitnessCommitmentScript(witness);
    BOOST_CHECK(PSBTInputSigned(no_output.inputs[0]));
    BOOST_CHECK(!PSBTInputSigned(no_output, 0));

    // Two PSBTs whose final fields for an input differ, where one of them has a witness, do not
    // merge; the same witness with and without its commitment does
    PartiallySignedTransaction first{spending(1)};
    first.inputs[0].final_script_witness = witness;
    PartiallySignedTransaction other_witness{spending(1)};
    other_witness.inputs[0].final_script_witness = other;
    PartiallySignedTransaction script_sig{spending(1)};
    script_sig.inputs[0].final_script_sig = CScript{} << OP_1;
    for (const auto& [ours, theirs] :
         std::vector<std::pair<PartiallySignedTransaction, PartiallySignedTransaction>>{{first, other_witness},
                                                                                        {first, script_sig},
                                                                                        {script_sig, first}}) {
        PartiallySignedTransaction merged{ours};
        BOOST_CHECK(!merged.Merge(theirs));
        BOOST_CHECK(merged.inputs[0].final_script_sig == ours.inputs[0].final_script_sig);
        BOOST_CHECK(merged.inputs[0].final_script_witness.stack == ours.inputs[0].final_script_witness.stack);
        BOOST_CHECK(CombinePSBTs(merged, {ours, theirs}) == TransactionError::PSBT_FINAL_WITNESS_MISMATCH);
    }
    PartiallySignedTransaction merged{first};
    BOOST_CHECK(merged.Merge(alone));
    BOOST_CHECK(merged.inputs[0].final_script_sig == WitnessCommitmentScript(witness));
    BOOST_CHECK(merged.inputs[0].final_script_witness.stack == witness.stack);
    // Final scriptSigs without witnesses merge as before: the first is kept
    PartiallySignedTransaction another_script_sig{spending(1)};
    another_script_sig.inputs[0].final_script_sig = CScript{} << OP_2;
    merged = script_sig;
    BOOST_CHECK(merged.Merge(another_script_sig));
    BOOST_CHECK(merged.inputs[0].final_script_sig == script_sig.inputs[0].final_script_sig);
}

BOOST_AUTO_TEST_SUITE_END()
