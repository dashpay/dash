// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <addresstype.h>
#include <script/script.h>
#include <common/args.h>
#include <script/signingprovider.h>
#include <script/solver.h>
#include <test/fuzz/FuzzedDataProvider.h>
#include <test/fuzz/fuzz.h>
#include <test/fuzz/util.h>
#include <test/util/setup_common.h>
#include <wallet/pqscriptpubkeyman.h>
#include <wallet/test/util.h>
#include <wallet/wallet.h>
#include <wallet/walletdb.h>

#include <limits>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <vector>

namespace wallet {
namespace {
const TestingSetup* g_setup;

void initialize_pq_wallet_records()
{
    static const auto testing_setup{MakeNoLogFileContext<const TestingSetup>()};
    g_setup = testing_setup.get();
    SetPQOutputsKnown(true);
}

/**
 * Records as a wallet file may hold them, loaded into a key manager that has no seed, and
 * then everything the wallet does with what was loaded.
 */
FUZZ_TARGET(pq_wallet_records, .init = initialize_pq_wallet_records)
{
    FuzzedDataProvider provider{buffer.data(), buffer.size()};
    CWallet wallet{g_setup->m_node.chain.get(), "", CreateMockableWalletDatabase()};
    PQScriptPubKeyMan man{wallet, wallet.cs_wallet,
                          [](SecureVector&) { return false; },
                          [] { return false; },
                          /*coin_type=*/1, /*keypool_size=*/2};

    LIMITED_WHILE(provider.ConsumeBool(), 30)
    {
        const auto type{static_cast<PQAddressType>(provider.ConsumeIntegral<uint8_t>())};
        // Mostly the first few, where records meet each other, and the ends of what an index can be
        const uint32_t index{provider.ConsumeBool() ? provider.ConsumeIntegralInRange<uint32_t>(0, 4)
                                                    : provider.PickValueInArray<uint32_t>({PQ_MAX_KEY_INDEX - 1, PQ_MAX_KEY_INDEX, PQ_MAX_KEY_INDEX + 1,
                                                                                           std::numeric_limits<uint32_t>::max() - 1, std::numeric_limits<uint32_t>::max()})};
        CallOneOf(
            provider,
            [&] {
                if (const auto record{ConsumeDeserializable<PQKeyRecord>(provider)}) man.LoadKey(type, index, *record);
            },
            [&] { man.LoadNextIndex(type, provider.ConsumeIntegral<uint32_t>()); },
            [&] {
                if (const auto meta{ConsumeDeserializable<PQMeta>(provider)}) man.LoadMeta(*meta);
            });
    }
    man.FinishLoad();
    if (provider.ConsumeBool()) (void)man.CommitLoad();

    for (const auto& info : man.ListAddresses()) {
        assert(man.IsMine(info.script) == ISMINE_SPENDABLE);
        const auto solving{man.GetSolvingProvider(info.script)};
        assert(solving);
        CTxDestination dest;
        assert(ExtractDestination(info.script, dest));
        std::vector<pqsig::LeafSpend> leaves;
        if (solving->GetPQLeafSpends(uint256{std::get<PQMerkleRoot>(dest)}, leaves)) {
            for (const pqsig::LeafSpend& leaf : leaves) {
                if (const auto keys{pqsig::ParseAllOfLeafScript(leaf.script)}) {
                    for (const auto& key : *keys) (void)solving->GetPQSignatureSize(key);
                }
            }
        }
        WalletBatch batch{wallet.GetDatabase()};
        (void)man.MarkUnusedAddresses(batch, info.script, std::nullopt);
    }
    (void)man.KeyScheme();
    for (const PQAddressType type : PQ_ADDRESS_TYPES) {
        (void)man.PeekPQDestination(type);
        (void)man.GetNewPQDestination(type);
    }
    (void)man.TopUp();
    (void)man.Warnings();
    (void)man.IsInUse();
    (void)man.GetScriptPubKeys();
}
} // namespace
} // namespace wallet
