// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <consensus/amount.h>
#include <consensus/tx_check.h>
#include <primitives/transaction.h>
#include <script/interpreter.h>
#include <script/script.h>
#include <script/script_error.h>
#include <serialize.h>
#include <test/fuzz/FuzzedDataProvider.h>
#include <test/fuzz/fuzz.h>
#include <test/fuzz/util.h>
#include <uint256.h>

#include <cassert>
#include <cstdint>
#include <vector>

FUZZ_TARGET(script_tree_spend)
{
    FuzzedDataProvider provider{buffer.data(), buffer.size()};
    using valtype = std::vector<unsigned char>;

    // A leaf, its initial stack and a path whose root is the output's, unless the fuzzer changes it
    const valtype leaf{ConsumeRandomLengthByteVector(provider, 2 * MAX_LEAF_SCRIPT_SIZE)};
    std::vector<valtype> stack;
    LIMITED_WHILE(provider.ConsumeBool(), 20)
    {
        stack.push_back(ConsumeRandomLengthByteVector(provider, provider.ConsumeBool() ? 600 : 17000));
    }
    const uint8_t leaf_version{provider.ConsumeBool() ? PQ_LEAF_VERSION : provider.ConsumeIntegral<uint8_t>()};
    valtype control{static_cast<unsigned char>(leaf_version | 1)};
    uint256 root{ComputeTapleafHash(leaf_version & PQ_LEAF_MASK, leaf)};
    LIMITED_WHILE(provider.ConsumeBool(), 4)
    {
        const uint256 node{ConsumeUInt256(provider)};
        control.insert(control.end(), node.begin(), node.end());
        root = ComputeTapbranchHash(root, node);
    }
    if (provider.ConsumeBool()) control = ConsumeRandomLengthByteVector(provider, 200);
    if (provider.ConsumeBool()) root = ConsumeUInt256(provider);
    stack.push_back(leaf);
    stack.push_back(control);

    CMutableTransaction tx;
    tx.nVersion = provider.ConsumeIntegral<int16_t>();
    tx.nType = provider.ConsumeIntegral<uint16_t>();
    tx.vin.emplace_back(COutPoint{ConsumeUInt256(provider), provider.ConsumeIntegral<uint32_t>()});
    tx.vin[0].scriptWitness.stack = stack;
    tx.vin[0].scriptSig = WitnessCommitmentScript(tx.vin[0].scriptWitness);
    LIMITED_WHILE(provider.ConsumeBool(), 3)
    {
        tx.vout.emplace_back(provider.ConsumeIntegralInRange<CAmount>(0, MAX_MONEY), CScript{} << OP_TRUE);
    }
    tx.vExtraPayload = ConsumeRandomLengthByteVector(provider, 64);
    const CTxOut spent{provider.ConsumeIntegralInRange<CAmount>(0, MAX_MONEY), CScript{} << OP_2 << ToByteVector(root)};

    PrecomputedTransactionData txdata;
    txdata.Init(tx, {spent});
    const MutableTransactionSignatureChecker checker{&tx, 0, spent.nValue, txdata, MissingDataBehavior::ASSERT_FAIL};
    const unsigned int flags{SCRIPT_VERIFY_P2SH | SCRIPT_VERIFY_PQ_OUTPUTS | provider.ConsumeIntegral<unsigned int>()};

    ScriptError error;
    const bool valid{VerifyScript(tx.vin[0].scriptSig, spent.scriptPubKey, &tx.vin[0].scriptWitness, flags, checker, &error)};
    assert(valid == (error == SCRIPT_ERR_OK));
    ScriptError again;
    assert(VerifyScript(tx.vin[0].scriptSig, spent.scriptPubKey, &tx.vin[0].scriptWitness, flags, checker, &again) == valid);
    assert(again == error);
}
