// Copyright (c) 2012-2021 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <test/util/setup_common.h>
#include <clientversion.h>
#include <hash.h>
#include <key_io.h>
#include <primitives/transaction.h>
#include <script/descriptor.h>
#include <script/script.h>
#include <streams.h>
#include <uint256.h>
#include <util/message.h>
#include <util/strencodings.h>
#include <wallet/bip39.h>
#include <wallet/crypter.h>
#include <wallet/hdchain.h>
#include <wallet/test/util.h>
#include <wallet/test/wallet_test_fixture.h>
#include <wallet/transaction.h>
#include <wallet/wallet.h>
#include <wallet/walletdb.h>

#include <boost/test/unit_test.hpp>

#include <algorithm>
#include <functional>
#include <string>
#include <utility>
#include <vector>

namespace wallet {
BOOST_FIXTURE_TEST_SUITE(walletdb_tests, WalletTestingSetup)

BOOST_AUTO_TEST_CASE(walletdb_readkeyvalue)
{
    /**
     * When ReadKeyValue() reads from either a "key" or "wkey" it first reads the DataStream into a
     * CPrivKey or CWalletKey respectively and then reads a hash of the pubkey and privkey into a uint256.
     * Wallets from 0.8 or before do not store the pubkey/privkey hash, trying to read the hash from old
     * wallets throws an exception, for backwards compatibility this read is wrapped in a try block to
     * silently fail. The test here makes sure the type of exception thrown from DataStream::read()
     * matches the type we expect, otherwise we need to update the "key"/"wkey" exception type caught.
     */
    DataStream ssValue{};
    uint256 dummy;
    BOOST_CHECK_THROW(ssValue >> dummy, std::ios_base::failure);
}

// Helper: build the value stream for an HD chain DB record and run LoadHDChain.
static bool TryReadHDChainRecord(CWallet& wallet, const std::string& dbKey, bool fCrypted, std::string& strErrOut)
{
    CHDChain chain;
    chain.SetCrypted(fCrypted);

    DataStream ssValue{};
    ssValue << chain;

    return LoadHDChain(&wallet, ssValue, strErrOut, /*crypted=*/dbKey == DBKeys::CRYPTED_HDCHAIN);
}

BOOST_AUTO_TEST_CASE(walletdb_hdchain_type_mismatch)
{
    // Regression: a wallet record claiming HDCHAIN but carrying a crypted CHDChain
    // (or vice versa) used to trigger an assert and abort the process. It must now
    // surface as a graceful load error.
    std::string strErr;

    BOOST_CHECK(!TryReadHDChainRecord(m_wallet, DBKeys::HDCHAIN, /*fCrypted=*/true, strErr));
    BOOST_CHECK_EQUAL(strErr, "Error reading wallet database: HD chain type mismatch");

    strErr.clear();
    BOOST_CHECK(!TryReadHDChainRecord(m_wallet, DBKeys::CRYPTED_HDCHAIN, /*fCrypted=*/false, strErr));
    BOOST_CHECK_EQUAL(strErr, "Error reading wallet database: HD chain type mismatch");
}

BOOST_AUTO_TEST_CASE(walletdb_platform_data_records)
{
    LOCK(m_wallet.cs_wallet);

    // Round-trip through the in-memory map: write, prefix query, erase.
    const std::vector<unsigned char> value_a{0x01, 0x02};
    const std::vector<unsigned char> value_b{0x03};
    BOOST_CHECK(m_wallet.WritePlatformData("platform/identity/0", value_a));
    BOOST_CHECK(m_wallet.WritePlatformData("platform/identity/1", value_b));
    BOOST_CHECK(m_wallet.WritePlatformData("platform/metadata", value_b));

    auto records{m_wallet.GetPlatformData("platform/identity/")};
    BOOST_CHECK_EQUAL(records.size(), 2U);
    BOOST_CHECK(records.at("platform/identity/0") == value_a);
    BOOST_CHECK(records.at("platform/identity/1") == value_b);
    BOOST_CHECK_EQUAL(m_wallet.GetPlatformData("").size(), 3U);
    BOOST_CHECK(m_wallet.GetPlatformData("platform/idem").empty());

    // An empty value erases the record.
    BOOST_CHECK(m_wallet.WritePlatformData("platform/identity/0", {}));
    records = m_wallet.GetPlatformData("platform/identity/");
    BOOST_CHECK_EQUAL(records.size(), 1U);
    BOOST_CHECK_EQUAL(records.count("platform/identity/0"), 0U);
}

//! Load a wallet whose database holds a PLATFORM_DATA record under
//! `record_key` with a truncated value (claims five bytes, carries none),
//! next to an intact record, and report the load result and the Platform
//! data that made it into the wallet.
static DBErrors LoadWithCorruptPlatformRecord(const node::NodeContext& node, const std::string& record_key,
                                              std::map<std::string, std::vector<unsigned char>>& platform_data_out)
{
    CWallet wallet(node.chain.get(), "", CreateMockableWalletDatabase());
    const std::vector<unsigned char> truncated{0x05};
    const std::vector<unsigned char> intact_value{0x01, 0x02};
    {
        const std::unique_ptr<DatabaseBatch> batch{wallet.GetDatabase().MakeBatch()};
        BOOST_REQUIRE(batch->Write(std::make_pair(DBKeys::PLATFORM_DATA, record_key), Span{truncated}));
        BOOST_REQUIRE(batch->Write(std::make_pair(DBKeys::PLATFORM_DATA, std::string{"platform/intact"}), intact_value));
    }
    const DBErrors result{WalletBatch(wallet.GetDatabase()).LoadWallet(&wallet)};
    platform_data_out = WITH_LOCK(wallet.cs_wallet, return wallet.GetPlatformData(""));
    return result;
}

BOOST_AUTO_TEST_CASE(walletdb_platform_data_corruption_policy)
{
    // Platform records are opaque cache/metadata. Damage is noncritical, the
    // wallet still loads, and intact records survive. There is no reserved
    // Platform seed-selection record.
    std::map<std::string, std::vector<unsigned char>> platform_data;
    BOOST_CHECK(LoadWithCorruptPlatformRecord(m_node, "platform/metadata", platform_data) ==
                DBErrors::NONCRITICAL_ERROR);
    BOOST_CHECK_EQUAL(platform_data.count("platform/metadata"), 0U);
    BOOST_CHECK(platform_data.at("platform/intact") == std::vector<unsigned char>({0x01, 0x02}));

    platform_data.clear();
    BOOST_CHECK(LoadWithCorruptPlatformRecord(m_node, "platform/identity/0", platform_data) ==
                DBErrors::NONCRITICAL_ERROR);
    BOOST_CHECK_EQUAL(platform_data.count("platform/identity/0"), 0U);
    BOOST_CHECK(platform_data.at("platform/intact") == std::vector<unsigned char>({0x01, 0x02}));
}

BOOST_AUTO_TEST_CASE(walletdb_dash_record_load_policy)
{
    // Damage to an hdpubkey or g_object record is noncritical. An HD chain
    // whose encryption state disagrees with its record type, or with the
    // wallet's, is corrupt.
    CHDChain plain_chain;
    BOOST_REQUIRE(plain_chain.SetSeed(SecureVector(32, 0x01), /*fUpdateID=*/true));
    CHDChain crypted_chain{plain_chain};
    crypted_chain.SetCrypted(true);
    const std::pair<std::string, unsigned int> mkey_key{DBKeys::MASTER_KEY, 1};
    const std::vector<unsigned char> truncated{0x05};
    CKey key;
    key.MakeNewKey(/*fCompressed=*/true);

    using WriteRecords = std::function<bool(DatabaseBatch&)>;
    const std::vector<std::pair<WriteRecords, DBErrors>> rows{
        {[&](DatabaseBatch& batch) { return batch.Write(DBKeys::HDCHAIN, plain_chain); }, DBErrors::LOAD_OK},
        {[&](DatabaseBatch& batch) {
             return batch.Write(DBKeys::CRYPTED_HDCHAIN, crypted_chain) && batch.Write(mkey_key, CMasterKey{});
         }, DBErrors::LOAD_OK},
        {[&](DatabaseBatch& batch) {
             return batch.Write(DBKeys::HDCHAIN, plain_chain) && batch.Write(mkey_key, CMasterKey{});
         }, DBErrors::CORRUPT},
        {[&](DatabaseBatch& batch) { return batch.Write(DBKeys::CRYPTED_HDCHAIN, crypted_chain); }, DBErrors::CORRUPT},
        {[&](DatabaseBatch& batch) {
             return batch.Write(DBKeys::HDCHAIN, crypted_chain) && batch.Write(mkey_key, CMasterKey{});
         }, DBErrors::CORRUPT},
        {[&](DatabaseBatch& batch) {
             return batch.Write(std::make_pair(DBKeys::HDPUBKEY, key.GetPubKey()), Span{truncated});
         }, DBErrors::NONCRITICAL_ERROR},
        {[&](DatabaseBatch& batch) {
             return batch.Write(std::make_pair(DBKeys::G_OBJECT, uint256::ONE), Span{truncated});
         }, DBErrors::NONCRITICAL_ERROR},
    };
    for (size_t i{0}; i < rows.size(); ++i) {
        CWallet wallet(m_node.chain.get(), "", CreateMockableWalletDatabase());
        BOOST_REQUIRE(rows[i].first(*wallet.GetDatabase().MakeBatch()));
        BOOST_CHECK_MESSAGE(WalletBatch(wallet.GetDatabase()).LoadWallet(&wallet) == rows[i].second, "row " << i);
        if (rows[i].second == DBErrors::LOAD_OK) {
            // An encrypted HD chain counts as encrypted key material even without any ckey records.
            BOOST_CHECK_MESSAGE(wallet.HaveCryptedKeys() == wallet.HasEncryptionKeys(), "row " << i);
        }
    }
}

BOOST_AUTO_TEST_CASE(walletdb_descriptor_orphan_records)
{
    // A descriptor cache, key or encrypted key record whose descriptor ID has
    // no descriptor record, or is the legacy manager's ID, is not loaded. An
    // interrupted importdescriptors can leave such records behind.
    CExtKey root;
    const std::vector<unsigned char> seed(32, 1);
    root.SetSeed(MakeByteSpan(seed));
    const CPubKey pubkey{root.key.GetPubKey()};
    for (const bool legacy_owner : {false, true}) {
        for (int record = 0; record < 3; ++record) {
            CWallet wallet(m_node.chain.get(), "", CreateMockableWalletDatabase());
            const uint256 owner{legacy_owner ? uint256::ONE : uint256::TWO};
            {
                WalletBatch batch(wallet.GetDatabase());
                switch (record) {
                case 0: BOOST_REQUIRE(batch.WriteDescriptorParentCache(root.Neuter(), owner, 0)); break;
                case 1: BOOST_REQUIRE(batch.WriteDescriptorKey(owner, pubkey, root.key.GetPrivKey(), "", "")); break;
                case 2: BOOST_REQUIRE(batch.WriteCryptedDescriptorKey(owner, pubkey, {1}, {}, {})); break;
                }
            }
            BOOST_CHECK(wallet.LoadWallet() == DBErrors::LOAD_OK);
        }
    }
}

BOOST_AUTO_TEST_CASE(walletdb_read_write_deadlock)
{
    // Exercises a db read write operation that shouldn't deadlock.
    for (const DatabaseFormat& db_format : DATABASE_FORMATS) {
        // Context setup
        DatabaseOptions options;
        options.require_format = db_format;
        DatabaseStatus status;
        bilingual_str error_string;
        std::unique_ptr<WalletDatabase> db = MakeDatabase(m_path_root / strprintf("wallet_%d_.dat", db_format).c_str(), options, status, error_string);
        BOOST_REQUIRE(status == DatabaseStatus::SUCCESS);

        std::shared_ptr<CWallet> wallet(new CWallet(m_node.chain.get(), "", std::move(db)));
        wallet->m_keypool_size = 4;

        // Create legacy spkm
        LOCK(wallet->cs_wallet);
        auto legacy_spkm = wallet->GetOrCreateLegacyScriptPubKeyMan();
        BOOST_CHECK(!HasLegacyRecords(*wallet));
        BOOST_CHECK(legacy_spkm->CanGenerateKeys() && legacy_spkm->TopUp());
        BOOST_CHECK(HasLegacyRecords(*wallet));
        wallet->Flush();

        // Now delete all records, which performs a read write operation.
        BOOST_CHECK(wallet->GetLegacyScriptPubKeyMan()->DeleteRecords());
        BOOST_CHECK(!HasLegacyRecords(*wallet));
    }
}

BOOST_AUTO_TEST_CASE(walletdb_unreadable_tx_record)
{
    CWallet wallet(m_node.chain.get(), "", CreateMockableWalletDatabase());
    const std::vector<unsigned char> truncated{0x05};
    BOOST_REQUIRE(wallet.GetDatabase().MakeBatch()->Write(std::make_pair(DBKeys::TX, uint256::ONE), Span{truncated}));
    BOOST_CHECK(wallet.LoadWallet() == DBErrors::CORRUPT);
}

BOOST_AUTO_TEST_CASE(walletdb_descriptor_mnemonic_consistency)
{
    const SecureString mnemonic{"abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"};
    const SecureString passphrase{"recovery passphrase"};
    SecureVector seed;
    CMnemonic::ToSeed(mnemonic, passphrase, seed);
    CExtKey root;
    root.SetSeed(MakeByteSpan(seed));
    const CPubKey pubkey{root.key.GetPubKey()};
    const CPrivKey privkey{root.key.GetPrivKey()};
    enum class Record { NO_MNEMONIC, MATCHING, MISMATCHED };
    for (const Record record : {Record::NO_MNEMONIC, Record::MATCHING, Record::MISMATCHED}) {
        CWallet wallet(m_node.chain.get(), "", CreateMockableWalletDatabase());
        FlatSigningProvider provider;
        std::string error;
        auto parsed{Parse("pkh(" + HexStr(pubkey) + ")", provider, error, false)};
        BOOST_REQUIRE_MESSAGE(parsed, error);
        WalletDescriptor descriptor(std::move(parsed), 0, 0, 1, 0);
        {
            WalletBatch batch(wallet.GetDatabase());
            BOOST_REQUIRE(batch.WriteWalletFlags(WALLET_FLAG_DESCRIPTORS));
            BOOST_REQUIRE(batch.WriteDescriptor(descriptor.id, descriptor));
            if (record == Record::NO_MNEMONIC) {
                // Records written before mnemonics were stored end after the key hash.
                std::vector<unsigned char> key_bytes(pubkey.begin(), pubkey.end());
                key_bytes.insert(key_bytes.end(), privkey.begin(), privkey.end());
                BOOST_REQUIRE(wallet.GetDatabase().MakeBatch()->Write(std::make_pair(DBKeys::WALLETDESCRIPTORKEY, std::make_pair(descriptor.id, pubkey)), std::make_pair(privkey, Hash(key_bytes))));
            } else {
                BOOST_REQUIRE(batch.WriteDescriptorKey(descriptor.id, pubkey, privkey, mnemonic, record == Record::MATCHING ? passphrase : SecureString{"wrong passphrase"}));
            }
        }
        const auto result{wallet.LoadWallet()};
        if (record == Record::MISMATCHED) {
            BOOST_CHECK(result == DBErrors::CORRUPT);
            continue;
        }
        BOOST_REQUIRE(result == DBErrors::LOAD_OK);
        LOCK(wallet.cs_wallet);
        BOOST_CHECK(wallet.IsMine(GetScriptForDestination(PKHash(pubkey))) == ISMINE_SPENDABLE);
        std::string signature;
        BOOST_CHECK(wallet.SignMessage("descriptor load regression", PKHash(pubkey), signature) == SigningResult::OK);
        BOOST_CHECK(MessageVerify(EncodeDestination(PKHash(pubkey)), signature, "descriptor load regression") == MessageVerificationResult::OK);
    }
}

//! A wallet stores its transactions with their witnesses, after a flag that older versions refuse, and a held copy
//! without witnesses is completed by the transaction with them
BOOST_AUTO_TEST_CASE(walletdb_tx_with_witnesses)
{
    CMutableTransaction mtx;
    mtx.vin.emplace_back(COutPoint{Txid::FromUint256(uint256::ONE), 0}, CScript{} << OP_1);
    mtx.vin.emplace_back(COutPoint{Txid::FromUint256(uint256::ONE), 1});
    mtx.vin[1].scriptWitness.stack = {{0x01, 0x02}, std::vector<unsigned char>(80, 0x03)};
    mtx.vout.emplace_back(COIN, CScript{} << OP_TRUE);
    const CTransactionRef complete{MakeTransactionRef(mtx)};
    mtx.vin[1].scriptWitness.stack[0][0] ^= 1;
    const CTransactionRef other{MakeTransactionRef(mtx)};
    mtx.vin[1].scriptWitness.SetNull();
    const CTransactionRef stripped{MakeTransactionRef(mtx)};
    BOOST_REQUIRE(stripped->GetHash() == complete->GetHash() && other->GetHash() == complete->GetHash());

    const auto add{[](CWallet& wallet, const CTransactionRef& tx) {
        LOCK(wallet.cs_wallet);
        BOOST_REQUIRE(wallet.AddToWallet(tx, TxStateInactive{}));
        return wallet.mapWallet.at(tx->GetHash()).tx;
    }};
    const auto reload{[&](CWallet& wallet) {
        auto reloaded{std::make_unique<CWallet>(m_node.chain.get(), "", DuplicateMockDatabase(wallet.GetDatabase()))};
        BOOST_REQUIRE(reloaded->LoadWallet() == DBErrors::LOAD_OK);
        return reloaded;
    }};

    {
        CWallet wallet(m_node.chain.get(), "", CreateMockableWalletDatabase());
        BOOST_CHECK(add(wallet, complete)->GetWitnessHash() == complete->GetWitnessHash());
        BOOST_CHECK(wallet.IsWalletFlagSet(WALLET_FLAG_WITNESS_TXS));
        const auto reloaded{reload(wallet)};
        BOOST_CHECK(reloaded->IsWalletFlagSet(WALLET_FLAG_WITNESS_TXS));
        LOCK(reloaded->cs_wallet);
        BOOST_CHECK(reloaded->mapWallet.at(complete->GetHash()).tx->GetWitnessHash() == complete->GetWitnessHash());
    }

    // A transaction without witnesses is stored as before, and sets no flag
    {
        CWallet wallet(m_node.chain.get(), "", CreateMockableWalletDatabase());
        add(wallet, stripped);
        BOOST_CHECK(!wallet.IsWalletFlagSet(WALLET_FLAG_WITNESS_TXS));
        DataStream key;
        key << std::make_pair(DBKeys::TX, stripped->GetHash());
        DataStream base_form;
        base_form << TX_NO_WITNESS(*stripped);
        const SerializeData& record{GetMockableDatabase(wallet).m_records.at(SerializeData{key.begin(), key.end()})};
        BOOST_CHECK(std::equal(base_form.begin(), base_form.end(), record.begin()));

        // and is completed by the transaction with witnesses, which another copy with witnesses does not replace
        BOOST_CHECK(add(wallet, complete)->GetWitnessHash() == complete->GetWitnessHash());
        BOOST_CHECK(wallet.IsWalletFlagSet(WALLET_FLAG_WITNESS_TXS));
        BOOST_CHECK(add(wallet, other)->GetWitnessHash() == complete->GetWitnessHash());
        BOOST_CHECK(add(wallet, stripped)->GetWitnessHash() == complete->GetWitnessHash());
        const auto reloaded{reload(wallet)};
        LOCK(reloaded->cs_wallet);
        BOOST_CHECK(reloaded->mapWallet.at(complete->GetHash()).tx->GetWitnessHash() == complete->GetWitnessHash());
    }

    // A wallet that holds a transaction with witnesses without the flag gets it when it is loaded
    {
        CWallet wallet(m_node.chain.get(), "", CreateMockableWalletDatabase());
        add(wallet, complete);
        // (witness_txs is the only flag of this wallet)
        BOOST_REQUIRE(WalletBatch{wallet.GetDatabase()}.WriteWalletFlags(0));
        const auto reloaded{reload(wallet)};
        BOOST_CHECK(reloaded->IsWalletFlagSet(WALLET_FLAG_WITNESS_TXS));
        BOOST_CHECK(reload(*reloaded)->IsWalletFlagSet(WALLET_FLAG_WITNESS_TXS));

        // also where another record does not load, and the wallet is used without it
        const std::vector<unsigned char> truncated{0x05};
        BOOST_REQUIRE(wallet.GetDatabase().MakeBatch()->Write(std::make_pair(DBKeys::G_OBJECT, uint256::ONE), Span{truncated}));
        CWallet damaged(m_node.chain.get(), "", DuplicateMockDatabase(wallet.GetDatabase()));
        BOOST_CHECK(damaged.LoadWallet() == DBErrors::NONCRITICAL_ERROR);
        BOOST_CHECK(damaged.IsWalletFlagSet(WALLET_FLAG_WITNESS_TXS));
    }

    // Where the completed transaction cannot be written, the held copy stays as it is stored, and is completed later
    {
        CWallet wallet(m_node.chain.get(), "", CreateMockableWalletDatabase());
        CMutableTransaction another{*complete};
        another.nLockTime = 1;
        add(wallet, MakeTransactionRef(another));
        add(wallet, stripped);
        BOOST_REQUIRE(wallet.IsWalletFlagSet(WALLET_FLAG_WITNESS_TXS));
        GetMockableDatabase(wallet).m_pass = false;
        BOOST_CHECK(WITH_LOCK(wallet.cs_wallet, return wallet.AddToWallet(complete, TxStateInactive{})) == nullptr);
        BOOST_CHECK(WITH_LOCK(wallet.cs_wallet, return !wallet.mapWallet.at(complete->GetHash()).tx->HasWitness()));
        GetMockableDatabase(wallet).m_pass = true;
        add(wallet, complete);
        const auto reloaded{reload(wallet)};
        LOCK(reloaded->cs_wallet);
        BOOST_CHECK(reloaded->mapWallet.at(complete->GetHash()).tx->GetWitnessHash() == complete->GetWitnessHash());
    }

    // A held copy without witnesses is completed by the transaction in the mempool, which another copy does not replace
    {
        CWallet wallet(m_node.chain.get(), "", CreateMockableWalletDatabase());
        add(wallet, stripped);
        wallet.transactionAddedToMempool(complete, /*nAcceptTime=*/0);
        wallet.transactionAddedToMempool(other, /*nAcceptTime=*/0);
        LOCK(wallet.cs_wallet);
        const CWalletTx& wtx{wallet.mapWallet.at(complete->GetHash())};
        BOOST_CHECK(wtx.tx->GetWitnessHash() == complete->GetWitnessHash());
        BOOST_CHECK(wallet.IsWalletFlagSet(WALLET_FLAG_WITNESS_TXS));
    }
}

BOOST_AUTO_TEST_SUITE_END()
} // namespace wallet
