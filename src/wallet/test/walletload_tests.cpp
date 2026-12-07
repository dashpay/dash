// Copyright (c) 2022 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://www.opensource.org/licenses/mit-license.php.

#include <base58.h>
#include <key_io.h>
#include <script/descriptor.h>
#include <script/solver.h>
#include <util/strencodings.h>
#include <wallet/test/util.h>
#include <wallet/wallet.h>
#include <wallet/walletdb.h>
#include <test/util/setup_common.h>
#include <util/chaintype.h>

#include <boost/test/unit_test.hpp>

namespace wallet {

BOOST_AUTO_TEST_SUITE(walletload_tests)

class DummyDescriptor final : public Descriptor {
private:
    std::string desc;
public:
    explicit DummyDescriptor(const std::string& descriptor) : desc(descriptor) {};
    ~DummyDescriptor() = default;

    std::string ToString() const override { return desc; }
    std::optional<OutputType> GetOutputType() const override { return OutputType::UNKNOWN; }

    bool IsRange() const override { return false; }
    bool IsSolvable() const override { return false; }
    bool IsSingleType() const override { return true; }
    bool ToPrivateString(const SigningProvider& provider, std::string& out) const override { return false; }
    bool ToNormalizedString(const SigningProvider& provider, std::string& out, const DescriptorCache* cache = nullptr) const override { return false; }
    bool Expand(int pos, const SigningProvider& provider, std::vector<CScript>& output_scripts, FlatSigningProvider& out, DescriptorCache* write_cache = nullptr) const override { return false; };
    bool ExpandFromCache(int pos, const DescriptorCache& read_cache, std::vector<CScript>& output_scripts, FlatSigningProvider& out) const override { return false; }
    void ExpandPrivate(int pos, const SigningProvider& provider, FlatSigningProvider& out) const override {}
};

BOOST_FIXTURE_TEST_CASE(wallet_load_unknown_descriptor, TestingSetup)
{
    std::unique_ptr<WalletDatabase> database = CreateMockableWalletDatabase();
    {
        // Write unknown active descriptor
        WalletBatch batch(*database, false);
        std::string unknown_desc = "trx(tpubD6NzVbkrYhZ4Y4S7m6Y5s9GD8FqEMBy56AGphZXuagajudVZEnYyBahZMgHNCTJc2at82YX6s8JiL1Lohu5A3v1Ur76qguNH4QVQ7qYrBQx/86'/1'/0'/0/*)#8pn8tzdt";
        WalletDescriptor wallet_descriptor(std::make_shared<DummyDescriptor>(unknown_desc), 0, 0, 0, 0);
        BOOST_CHECK(batch.WriteDescriptor(uint256(), wallet_descriptor));
        BOOST_CHECK(batch.WriteActiveScriptPubKeyMan(uint256(), false));
    }

    {
        // Now try to load the wallet and verify the error.
        const std::shared_ptr<CWallet> wallet(new CWallet(m_node.chain.get(), "", std::move(database)));
        BOOST_CHECK_EQUAL(wallet->LoadWallet(), DBErrors::UNKNOWN_DESCRIPTOR);
    }
}

bool HasAnyRecordOfType(WalletDatabase& db, const std::string& key)
{
    std::unique_ptr<DatabaseBatch> batch = db.MakeBatch(false);
    BOOST_CHECK(batch);
    std::unique_ptr<DatabaseCursor> cursor = batch->GetNewCursor();
    BOOST_CHECK(cursor);
    while (true) {
        DataStream ssKey{};
        DataStream ssValue{};
        DatabaseCursor::Status status = cursor->Next(ssKey, ssValue);
        assert(status != DatabaseCursor::Status::FAIL);
        if (status == DatabaseCursor::Status::DONE) break;
        std::string type;
        ssKey >> type;
        if (type == key) return true;
    }
    return false;
}

template<typename... Args>
SerializeData MakeSerializeData(const Args&... args)
{
    DataStream s{};
    SerializeMany(s, args...);
    return {s.begin(), s.end()};
}


BOOST_FIXTURE_TEST_CASE(wallet_load_ckey, TestingSetup)
{
    SerializeData ckey_record_key;
    SerializeData ckey_record_value;
    MockableData records;

    {
        // Context setup.
        // Create and encrypt legacy wallet
        std::shared_ptr<CWallet> wallet(new CWallet(m_node.chain.get(), "", CreateMockableWalletDatabase()));
        LOCK(wallet->cs_wallet);
        auto legacy_spkm = wallet->GetOrCreateLegacyScriptPubKeyMan();
        BOOST_CHECK(legacy_spkm->CanGenerateKeys() && legacy_spkm->TopUp());

        // Retrieve a key
        CTxDestination dest = *Assert(legacy_spkm->GetNewDestination());
        CKeyID key_id = GetKeyForDestination(*legacy_spkm, dest);
        CKey first_key;
        BOOST_CHECK(legacy_spkm->GetKey(key_id, first_key));

        // Encrypt the wallet
        BOOST_CHECK(wallet->EncryptWallet("encrypt"));
        wallet->Flush();

        // Store a copy of all the records
        records = GetMockableDatabase(*wallet).m_records;

        // Get the record for the retrieved key
        ckey_record_key = MakeSerializeData(DBKeys::CRYPTED_KEY, first_key.GetPubKey());
        ckey_record_value = records.at(ckey_record_key);
    }

    {
        // First test case:
        // Erase all the crypted keys from db and unlock the wallet.
        // The wallet will only re-write the crypted keys to db if any checksum is missing at load time.
        // So, if any 'ckey' record re-appears on db, then the checksums were not properly calculated, and we are re-writing
        // the records every time that 'CWallet::Unlock' gets called, which is not good.

        // Load the wallet and check that is encrypted
        std::shared_ptr<CWallet> wallet(new CWallet(m_node.chain.get(), "", CreateMockableWalletDatabase(records)));
        BOOST_CHECK_EQUAL(wallet->LoadWallet(), DBErrors::LOAD_OK);
        BOOST_CHECK(wallet->IsCrypted());
        BOOST_CHECK(HasAnyRecordOfType(wallet->GetDatabase(), DBKeys::CRYPTED_KEY));

        // Now delete all records and check that the 'Unlock' function doesn't re-write them
        BOOST_CHECK(wallet->GetLegacyScriptPubKeyMan()->DeleteRecords());
        BOOST_CHECK(!HasAnyRecordOfType(wallet->GetDatabase(), DBKeys::CRYPTED_KEY));
        BOOST_CHECK(wallet->Unlock("encrypt"));
        BOOST_CHECK(!HasAnyRecordOfType(wallet->GetDatabase(), DBKeys::CRYPTED_KEY));
    }

    {
        // Second test case:
        // Verify that loading up a 'ckey' with no checksum triggers a complete re-write of the crypted keys.

        // Cut off the 32 byte checksum from a ckey record
        records[ckey_record_key].resize(ckey_record_value.size() - 32);

        // Load the wallet and check that is encrypted
        std::shared_ptr<CWallet> wallet(new CWallet(m_node.chain.get(), "", CreateMockableWalletDatabase(records)));
        BOOST_CHECK_EQUAL(wallet->LoadWallet(), DBErrors::LOAD_OK);
        BOOST_CHECK(wallet->IsCrypted());
        BOOST_CHECK(HasAnyRecordOfType(wallet->GetDatabase(), DBKeys::CRYPTED_KEY));

        // Now delete all ckey records and check that the 'Unlock' function re-writes them
        // (this is because the wallet, at load time, found a ckey record with no checksum)
        BOOST_CHECK(wallet->GetLegacyScriptPubKeyMan()->DeleteRecords());
        BOOST_CHECK(!HasAnyRecordOfType(wallet->GetDatabase(), DBKeys::CRYPTED_KEY));
        BOOST_CHECK(wallet->Unlock("encrypt"));
        BOOST_CHECK(HasAnyRecordOfType(wallet->GetDatabase(), DBKeys::CRYPTED_KEY));
    }

    {
        // Third test case:
        // Verify that loading up a 'ckey' with an invalid checksum throws an error.

        // Cut off the 32 byte checksum from a ckey record
        records[ckey_record_key].resize(ckey_record_value.size() - 32);
        // Fill in the checksum space with 0s
        records[ckey_record_key].resize(ckey_record_value.size());

        std::shared_ptr<CWallet> wallet(new CWallet(m_node.chain.get(), "", CreateMockableWalletDatabase(records)));
        BOOST_CHECK_EQUAL(wallet->LoadWallet(), DBErrors::CORRUPT);
    }

    {
        // Fourth test case:
        // Verify that loading up a 'ckey' with an invalid pubkey throws an error
        CPubKey invalid_key;
        BOOST_CHECK(!invalid_key.IsValid());
        SerializeData key = MakeSerializeData(DBKeys::CRYPTED_KEY, invalid_key);
        records[key] = ckey_record_value;

        std::shared_ptr<CWallet> wallet(new CWallet(m_node.chain.get(), "", CreateMockableWalletDatabase(records)));
        BOOST_CHECK_EQUAL(wallet->LoadWallet(), DBErrors::CORRUPT);
    }
}

struct PQRegTestingSetup : TestingSetup {
    PQRegTestingSetup() : TestingSetup{ChainType::REGTEST} { SetPQOutputsKnown(true); }
    ~PQRegTestingSetup() { SetPQOutputsKnown(false); }
};

// Experimental builds wrote a post-quantum address in a Base58 form and then in a Bech32m form under
// HRPs of its own, neither of which is an address any more. A wallet that names one is not loaded,
// and not written.
BOOST_FIXTURE_TEST_CASE(wallet_load_pq_address_in_retired_form, PQRegTestingSetup)
{
    const std::string base58_form{"Tq12EN9xqstnGC1yERpToDnNVamYYA1maGDR9RdcNHb5EyHrR88U"};
    const std::string bip350_form{"dsrt1zqqqsyqcyq5rqwzqfpg9scrgwpugpzysnzs23v9ccrydpk8qarc0sc02u38"};
    const std::string address{"tdash1xqqqzqsrqszsvpcgpy9qkrqdpc83qygjzv2p29shrqv35xcur50p7w4yukl"};
    // Base58Check of 34 bytes under another prefix, and a string one character from the form
    const std::string other_prefix{"Xq2RrfSBvQJw4eQ6vSrQHQs7jPSvyc5fbr4iSNdjV99N7LVahLSd"};
    const std::string damaged{"Tq12EN9xqstnGC1yERpToDnNVamYYA1maGDR9RdcNHb5EyHrR88V"};
    const auto under_the_prefix = [](size_t size) {
        std::vector<unsigned char> data(2 + size, 7);
        data[0] = 181;
        data[1] = 91;
        return EncodeBase58Check(data);
    };
    BOOST_REQUIRE(std::holds_alternative<PQMerkleRoot>(DecodeDestination(address)));
    BOOST_CHECK(!IsValidDestination(DecodeDestination(base58_form)));
    BOOST_CHECK(!IsValidDestination(DecodeDestination(bip350_form)));

    const auto with_checksum = [](const std::string& descriptor) { return descriptor + "#" + GetDescriptorChecksum(descriptor); };
    const auto load = [&](const std::function<void(DatabaseBatch&)>& write) {
        MockableData records;
        {
            std::unique_ptr<WalletDatabase> database{CreateMockableWalletDatabase()};
            std::unique_ptr<DatabaseBatch> batch{database->MakeBatch(false)};
            BOOST_REQUIRE(batch->Write(DBKeys::FLAGS, uint64_t{WALLET_FLAG_DESCRIPTORS}));
            write(*batch);
            records = static_cast<MockableDatabase&>(*database).m_records;
        }
        std::shared_ptr<CWallet> wallet(new CWallet(m_node.chain.get(), "", CreateMockableWalletDatabase(records)));
        const DBErrors result{wallet->LoadWallet()};
        // A wallet that is not loaded is as it was
        if (result != DBErrors::LOAD_OK) BOOST_CHECK(GetMockableDatabase(*wallet).m_records == records);
        return result;
    };
    const auto descriptor_record = [&](DatabaseBatch& batch, const std::string& text) {
        // creation_time, next_index, range_start, range_end
        const auto parsed{[&] { FlatSigningProvider keys; std::string error; return Parse(text, keys, error, /*require_checksum=*/false); }()};
        const uint256 id{parsed ? DescriptorID(*parsed) : uint256::ONE};
        BOOST_REQUIRE(batch.Write(std::make_pair(DBKeys::WALLETDESCRIPTOR, id),
                                  std::make_pair(text, std::make_pair(uint64_t{1700000000}, std::make_pair(int32_t{0}, std::make_pair(int32_t{0}, int32_t{1}))))));
    };

    // Each kind of record that holds an address as text, with either form
    const auto records_naming = [&](const std::string& form) {
        return std::vector<std::function<void(DatabaseBatch&)>>{
            [=](DatabaseBatch& batch) { BOOST_REQUIRE(batch.Write(std::make_pair(DBKeys::NAME, form), std::string{"label"})); },
            [=](DatabaseBatch& batch) { BOOST_REQUIRE(batch.Write(std::make_pair(DBKeys::PURPOSE, form), std::string{"receive"})); },
            [=](DatabaseBatch& batch) { BOOST_REQUIRE(batch.Write(std::make_pair(DBKeys::DESTDATA, std::make_pair(form, std::string{"used"})), std::string{"1"})); },
            [=](DatabaseBatch& batch) { BOOST_REQUIRE(batch.Write(std::make_pair(DBKeys::DESTDATA, std::make_pair(form, std::string{"rr7"})), std::string{"request"})); },
            [&, form](DatabaseBatch& batch) { descriptor_record(batch, with_checksum("addr(" + form + ")")); },
            [&, form](DatabaseBatch& batch) { descriptor_record(batch, "addr(" + form + ")"); },
        };
    };
    const auto old_form{records_naming(base58_form)};
    for (const std::string& form : {base58_form, bip350_form, ToUpper(bip350_form), std::string{"ds1zqqqsyqcyq5rqwzqfpg9scrgwpugpzysnzs23v9ccrydpk8qarc0sk4e462"},
                                    std::string{"tds1zqqqsyqcyq5rqwzqfpg9scrgwpugpzysnzs23v9ccrydpk8qarc0shvtjt9"}}) {
        for (const auto& write : records_naming(form)) {
            BOOST_CHECK_MESSAGE(load(write) == DBErrors::PQ_ADDRESS_IN_RETIRED_FORM, form);
        }
    }
    BOOST_CHECK(load([&](DatabaseBatch& batch) { BOOST_REQUIRE(batch.Write(std::make_pair(DBKeys::NAME, under_the_prefix(32)), std::string{"label"})); }) == DBErrors::PQ_ADDRESS_IN_RETIRED_FORM);

    // What is not of those forms loads as it always did: an address of today's form, a label
    // under a string that is no address of any form (the prefix on 31 and on 33 bytes, and
    // version 1 under the old HRP, included), a descriptor of another kind
    BOOST_CHECK(load([&](DatabaseBatch& batch) {
        BOOST_REQUIRE(batch.Write(std::make_pair(DBKeys::NAME, std::string{"dsrt1pqqqsyqcyq5rqwzqfpg9scrgwpugpzysnzs23v9ccrydpk8qarc0ssjnnlv"}), std::string{"nothing"}));
        BOOST_REQUIRE(batch.Write(std::make_pair(DBKeys::NAME, address), std::string{"label"}));
        BOOST_REQUIRE(batch.Write(std::make_pair(DBKeys::NAME, other_prefix), std::string{"nothing"}));
        BOOST_REQUIRE(batch.Write(std::make_pair(DBKeys::NAME, damaged), std::string{"nothing"}));
        BOOST_REQUIRE(batch.Write(std::make_pair(DBKeys::NAME, under_the_prefix(31)), std::string{"nothing"}));
        BOOST_REQUIRE(batch.Write(std::make_pair(DBKeys::NAME, under_the_prefix(33)), std::string{"nothing"}));
        BOOST_REQUIRE(batch.Write(std::make_pair(DBKeys::NAME, std::string{"label"}), base58_form));
        descriptor_record(batch, with_checksum("addr(" + address + ")"));
    }) == DBErrors::LOAD_OK);
    BOOST_CHECK(load([&](DatabaseBatch& batch) { descriptor_record(batch, with_checksum("addr(" + other_prefix + ")")); }) == DBErrors::UNKNOWN_DESCRIPTOR);

    // On a chain whose rules do not schedule post-quantum outputs nothing is looked for: the
    // label lands where every label under a string that is no address lands, and the
    // descriptor is one that is not recognized
    SetPQOutputsKnown(false);
    BOOST_CHECK(load(old_form[0]) == DBErrors::LOAD_OK);
    BOOST_CHECK(load(old_form[4]) == DBErrors::UNKNOWN_DESCRIPTOR);
    BOOST_CHECK(load(records_naming(bip350_form)[0]) == DBErrors::LOAD_OK);
    SetPQOutputsKnown(true);
}

BOOST_AUTO_TEST_SUITE_END()
} // namespace wallet
