// Copyright (c) 2020-2021 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <key.h>
#include <key_io.h>
#include <test/util/setup_common.h>
#include <script/solver.h>
#include <wallet/scriptpubkeyman.h>
#include <wallet/wallet.h>
#include <wallet/test/util.h>

#include <algorithm>
#include <list>

#include <boost/test/unit_test.hpp>

using node::NodeContext;

namespace wallet {
BOOST_FIXTURE_TEST_SUITE(scriptpubkeyman_tests, BasicTestingSetup)

// Test LegacyScriptPubKeyMan::CanProvide behavior, making sure it returns true
// for recognized scripts even when keys may not be available for signing.
BOOST_AUTO_TEST_CASE(CanProvide)
{
    // Set up wallet and keyman variables.
    NodeContext node;
    std::unique_ptr<interfaces::Chain> chain = interfaces::MakeChain(node);
    CWallet wallet(chain.get(), "", CreateMockableWalletDatabase());
    LegacyScriptPubKeyMan& keyman = *wallet.GetOrCreateLegacyScriptPubKeyMan();

    // Make a 1 of 2 multisig script
    std::vector<CKey> keys(2);
    std::vector<CPubKey> pubkeys;
    for (CKey& key : keys) {
        key.MakeNewKey(true);
        pubkeys.emplace_back(key.GetPubKey());
    }
    CScript multisig_script = GetScriptForMultisig(1, pubkeys);
    CScript p2sh_script = GetScriptForDestination(ScriptHash(multisig_script));
    SignatureData data;

    // Verify the p2sh(multisig) script is not recognized until the multisig
    // script is added to the keystore to make it solvable
    BOOST_CHECK(!keyman.CanProvide(p2sh_script, data));
    keyman.AddCScript(multisig_script);
    BOOST_CHECK(keyman.CanProvide(p2sh_script, data));
}

BOOST_AUTO_TEST_CASE(reserve_all_matches_single_reservations)
{
    CExtKey root;
    root.SetSeed(std::vector<std::byte>(32));

    // The hardened variant writes a cache item per address, and here the look-ahead is shorter than the reservation
    for (const std::string suffix : {"/*)", "/*h)"}) {
        const auto make_wallet = [&] {
            auto wallet{std::make_unique<CWallet>(m_node.chain.get(), "", CreateMockableWalletDatabase())};
            wallet->m_keypool_size = 3;
            LOCK(wallet->cs_wallet);
            wallet->SetWalletFlag(WALLET_FLAG_DESCRIPTORS);
            FlatSigningProvider provider;
            std::string error;
            WalletDescriptor desc{Parse("pkh(" + EncodeExtKey(root) + suffix, provider, error, /*require_checksum=*/false), 0, 0, 0, 0};
            wallet->AddActiveScriptPubKeyMan(Assert(wallet->AddWalletDescriptor(desc, provider, "", /*internal=*/false))->GetID(), /*internal=*/false);
            return wallet;
        };
        const auto single_wallet{make_wallet()}, batch_wallet{make_wallet()};
        std::list<ReserveDestination> single, batch;
        std::vector<ReserveDestination*> batch_ptrs;
        for (int i = 0; i < 10; ++i) {
            BOOST_REQUIRE(single.emplace_back(single_wallet.get()).GetReservedDestination(/*internal=*/false));
            batch_ptrs.push_back(&batch.emplace_back(batch_wallet.get()));
        }

        // Nothing is reserved when the wallet can't record it, with and without the need to extend the look-ahead
        GetMockableDatabase(*batch_wallet).m_pass = false;
        BOOST_CHECK(!ReserveDestination::ReserveAll({batch_ptrs[0], batch_ptrs[1]}));
        BOOST_CHECK(!ReserveDestination::ReserveAll(batch_ptrs));
        BOOST_CHECK(std::ranges::all_of(batch, [](const auto& dest) { return !IsValidDestination(dest.GetAddress()); }));
        GetMockableDatabase(*batch_wallet).m_pass = true;

        // Failing after the cache items were written, as a failed commit would, must not let a later write save a
        // range without them
        {
            MockableDatabase& db{GetMockableDatabase(*batch_wallet)};
            const MockableData records{db.m_records};
            const boost::signals2::scoped_connection fail{batch_wallet->GetScriptPubKeyMan(/*internal=*/false)->NotifyCanGetAddressesChanged.connect([] {
                throw std::runtime_error("commit failed");
            })};
            BOOST_CHECK_THROW(ReserveDestination::ReserveAll(batch_ptrs), std::runtime_error);
            BOOST_CHECK(suffix == "/*)" || db.m_records.size() > records.size());
            db.m_records = records;
        }

        BOOST_REQUIRE(ReserveDestination::ReserveAll(batch_ptrs));
        BOOST_CHECK(std::ranges::equal(single, batch, {}, &ReserveDestination::GetAddress, &ReserveDestination::GetAddress));
        BOOST_CHECK(GetMockableDatabase(*single_wallet).m_records == GetMockableDatabase(*batch_wallet).m_records);

        CWallet reloaded{/*chain=*/nullptr, "", CreateMockableWalletDatabase(GetMockableDatabase(*batch_wallet).m_records)};
        BOOST_CHECK_EQUAL(reloaded.LoadWallet(), DBErrors::LOAD_OK);
        for (const ReserveDestination& dest : batch) {
            BOOST_CHECK_EQUAL(WITH_LOCK(batch_wallet->cs_wallet, return batch_wallet->IsMine(dest.GetAddress())), ISMINE_SPENDABLE);
            BOOST_CHECK_EQUAL(WITH_LOCK(reloaded.cs_wallet, return reloaded.IsMine(dest.GetAddress())), ISMINE_SPENDABLE);
        }

        // Destinations that already have an address keep it
        const CTxDestination first{batch.front().GetAddress()};
        BOOST_CHECK(ReserveDestination::ReserveAll(batch_ptrs));
        BOOST_CHECK(batch.front().GetAddress() == first);

        single.clear();
        batch.clear();
        BOOST_CHECK(GetMockableDatabase(*single_wallet).m_records == GetMockableDatabase(*batch_wallet).m_records);
    }
}

BOOST_AUTO_TEST_SUITE_END()
} // namespace wallet
