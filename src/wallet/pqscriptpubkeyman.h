// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_WALLET_PQSCRIPTPUBKEYMAN_H
#define BITCOIN_WALLET_PQSCRIPTPUBKEYMAN_H

#include <pqsig/pqscript.h>
#include <pubkey.h>
#include <script/script.h>
#include <serialize.h>
#include <support/allocators/secure.h>
#include <sync.h>
#include <uint256.h>
#include <wallet/hardenedtree.h>
#include <wallet/scriptpubkeyman.h>

#include <array>
#include <cstdint>
#include <functional>
#include <map>
#include <optional>
#include <string>
#include <vector>

namespace wallet {

/** The kinds of post-quantum address the wallet can make. Stored in the wallet database. */
enum class PQAddressType : uint8_t {
    SHRINCS = 1,  //!< one leaf: a SHRINCS key
    SLHDSA = 2,   //!< one leaf: an SLH-DSA-SHA2-128s key
    HYBRID = 3,   //!< one leaf: an ECDSA key and a SHRINCS key, both of which must sign
    FALLBACK = 4, //!< two leaves: an ECDSA key alone, or a SHRINCS key alone
    SHRINCS_SLHDSA = 5, //!< two leaves: a SHRINCS key alone, or an SLH-DSA-SHA2-128s key alone
    MLDSA = 6,          //!< one leaf: an ML-DSA-65 key
    MLDSA_SLHDSA = 7,   //!< two leaves: an ML-DSA-65 key alone, or an SLH-DSA-SHA2-128s key alone
};
inline constexpr std::array<PQAddressType, 7> PQ_ADDRESS_TYPES{PQAddressType::SHRINCS, PQAddressType::SLHDSA,
                                                                PQAddressType::HYBRID, PQAddressType::FALLBACK,
                                                                PQAddressType::SHRINCS_SLHDSA, PQAddressType::MLDSA,
                                                                PQAddressType::MLDSA_SLHDSA};

std::optional<PQAddressType> ParsePQAddressType(const std::string& name);
std::string FormatPQAddressType(PQAddressType type);

/** How many unused addresses of a type in use are kept ready, as a locked wallet cannot derive more. */
inline constexpr unsigned int DEFAULT_PQ_KEYPOOL_SIZE{5};
//! The last index a key of an address type can have. No wallet comes near it: a record beyond
//! it in a wallet file was not written by this software, and is not taken.
inline constexpr uint32_t PQ_MAX_KEY_INDEX{0x7fffffff};
/** The unbalanced tree depth of the wallet's SHRINCS keys. The wallet signs on their stateless path only. */
inline constexpr uint8_t PQ_WALLET_SHRINCS_DEPTH{255};

/** The public half of one address: its typed public keys. Absent keys are empty. */
struct PQKeyRecord {
    pqsig::TypedPubKey shrincs;
    pqsig::TypedPubKey slhdsa;
    pqsig::TypedPubKey ecdsa;
    int64_t create_time{0};
    //! Follows the rest in the record of an address that has one, and in no other record
    pqsig::TypedPubKey mldsa;

    template <typename Stream>
    void Serialize(Stream& s) const
    {
        s << shrincs << slhdsa << ecdsa << create_time;
        if (!mldsa.empty()) s << mldsa;
    }
    template <typename Stream>
    void Unserialize(Stream& s)
    {
        s >> shrincs >> slhdsa >> ecdsa >> create_time;
        mldsa.clear();
        if (!s.empty()) s >> mldsa;
    }
};

/**
 * How the keys of a wallet derive from its seed. A scheme that was in a version that others
 * ran is never removed from here: its keys can be signed with for as long as coins may be at
 * their addresses. The derivations numbered 0 to 2 before this one ran on regtest and devnets
 * only, and are not kept.
 */
enum class PQKeyScheme : uint8_t {
    //! A number this version does not derive by
    UNKNOWN = 0,
    //! The Dash hardened tree of key-wallet (wallet/hardenedtree.h)
    HARDENED_TREE = 3,
};
inline constexpr PQKeyScheme PQ_KEY_SCHEME_CURRENT{PQKeyScheme::HARDENED_TREE};

struct PQMeta {
    //! Identifies the seed the records belong to, as the scheme names it.
    uint256 seed_id;
    uint8_t scheme{static_cast<uint8_t>(PQKeyScheme::UNKNOWN)};

    template <typename Stream>
    void Serialize(Stream& s) const
    {
        s << seed_id << scheme;
    }

    template <typename Stream>
    void Unserialize(Stream& s)
    {
        s >> seed_id;
        scheme = static_cast<uint8_t>(PQKeyScheme::UNKNOWN);
        if (!s.empty()) s >> scheme;
    }
};

/** What the chain says about post-quantum outputs, as the wallet last heard it. */
struct PQChainState {
    bool active{false};
    //! The ECDSA freeze is locked in or active: an InstantSend lock no longer stands for a spend
    //! that it makes invalid, and the wallet creates no output that it freezes.
    bool freeze_locked_in{false};
    //! The next block rejects spends of more than 100 DASH that rest on ECDSA alone.
    bool freeze_active{false};
};

/**
 * Keys and scripts of the wallet's post-quantum addresses.
 *
 * Every secret is derived from the BIP39 seed of the wallet's mnemonic when it is
 * needed, so nothing secret is stored here and a wallet restored from its words
 * has the same addresses. Not from the BIP32 master key that the same seed
 * gives: a descriptor wallet keeps the public half of that key and its chain
 * code unencrypted, so whoever can compute a secp256k1 private key from its
 * public key has the master private key from a copy of the wallet file, and
 * with it every key below it. The seed has no public form. There is no public
 * derivation: making a new address needs the seed, which is why unused
 * addresses are kept ready.
 *
 * All methods take the wallet's own lock.
 */
class PQScriptPubKeyMan : public ScriptPubKeyMan
{
public:
    /** Gives the 64 bytes of the BIP39 seed, or false while the wallet is locked or if it holds no mnemonic. */
    using SeedFn = std::function<bool(SecureVector&)>;
    /** Whether the wallet holds the words of the seed SeedFn gives, which a locked wallet can tell too. */
    using HoldsSeedFn = std::function<bool()>;
    /**
     * Shows take the BIP39 seed of each descriptor of the wallet that holds its words, whether
     * the descriptor is active or not, until take says that it is the one. False if none was.
     */
    using SeedSearchFn = std::function<bool(const std::function<bool(const SecureVector&)>& take)>;
    using KeyId = std::pair<PQAddressType, uint32_t>;

    PQScriptPubKeyMan(WalletStorage& storage, RecursiveMutex& wallet_mutex, SeedFn seed, HoldsSeedFn holds_seed, uint32_t coin_type,
                      unsigned int keypool_size);

    /**
     * The seed of the keys this wallet has is the one its records name, wherever in the wallet
     * it is: a wallet whose active descriptors were replaced by those of another seed
     * (importdescriptors) still holds the words its post-quantum keys were made from. seed of
     * the constructor gives the active seed, which is where the keys of a wallet without
     * records come from; this goes through every descriptor.
     */
    void SetSeedSearch(SeedSearchFn seeds);
    /**
     * Why this version cannot sign for the coins at this wallet's post-quantum addresses, or
     * nullopt if it can, or cannot tell (a locked wallet whose seed has not been read yet):
     * their derivation scheme is not one this version derives by, or the wallet does not hold
     * their seed.
     * Such coins are not spendable, and are not chosen for a payment.
     */
    std::optional<std::string> CannotSignReason() const;
    /** The descriptors of the wallet have changed, or it was unlocked: what CannotSignReason() found is asked again. */
    void SeedSourcesChanged();
    /** The scheme number in the wallet's records, also one this version does not know. Nullopt without records. */
    std::optional<uint8_t> RecordedSchemeNumber() const;

    //! Loading from the wallet database
    void LoadKey(PQAddressType type, uint32_t index, const PQKeyRecord& record);
    void LoadNextIndex(PQAddressType type, uint32_t next);
    void LoadMeta(const PQMeta& meta);
    /** Hand the loaded scripts to the wallet. Nothing is written until CommitLoad(). */
    void FinishLoad();
    /**
     * The wallet is loaded and will be used: from here on it writes. A node does this once for
     * each wallet it loads, after everything that can still refuse the wallet; a tool that only
     * reads the file never does it.
     */
    bool CommitLoad();
    /**
     * Identifies the seed the keys of this wallet derive from by the current scheme: the one
     * its records name, if the wallet holds it, and the active one for a wallet without
     * records. Nullopt if that seed cannot be read.
     */
    std::optional<uint256> SeedId() const;
    /** The scheme the records of this wallet were made by: the current one for a wallet without records. */
    PQKeyScheme KeyScheme() const;
    /** Whether this wallet may make and hand out addresses: its records are of the current scheme. Says why not. */
    bool MayMakeAddresses(bilingual_str& error) const;

    /** A new address of the given type. Needs the seed unless an unused address is ready. */
    util::Result<CTxDestination> GetNewPQDestination(PQAddressType type);
    /** The address GetNewPQDestination() would return next, without handing it out. */
    util::Result<CTxDestination> PeekPQDestination(PQAddressType type);
    /** Hand out the address PeekPQDestination() returned, if it is still the next one. */
    bool KeepPQDestination(PQAddressType type, const CTxDestination& dest);
    /** Make addresses of the given type ready, at least count of them. */
    bool TopUpType(PQAddressType type, unsigned int count, bilingual_str& error);

    isminetype IsMine(const CScript& script) const override;
    isminetype IsMine(const CTxDestination& dest) const override;
    bool TopUp(unsigned int size = 0) override;
    std::vector<WalletDestination> MarkUnusedAddresses(WalletBatch& batch, const CScript& script, const std::optional<int64_t>& block_time) override;
    bool HavePrivateKeys() const override { return true; }
    bool CanProvide(const CScript& script, SignatureData& sigdata) override;
    std::unique_ptr<SigningProvider> GetSolvingProvider(const CScript& script) const override;
    bool SignTransaction(CMutableTransaction& tx, const std::map<COutPoint, Coin>& coins, int sighash, std::map<int, bilingual_str>& input_errors) const override;
    TransactionError FillPSBT(PartiallySignedTransaction& psbt, const PrecomputedTransactionData& txdata, int sighash_type = 1 /* SIGHASH_ALL */, bool sign = true, bool bip32derivs = false, int* n_signed = nullptr, bool finalize = true) const override;
    uint256 GetID() const override;
    std::unordered_set<CScript, SaltedSipHasher> GetScriptPubKeys() const override;



    std::optional<PQAddressType> TypeOfScript(const CScript& script) const;
    /** What the user has to be told, as it stands now. */
    std::vector<std::string> Warnings() const;



    void SetChainState(const PQChainState& state);
    PQChainState GetChainState() const;
    //! The owner no longer trusts ML-DSA: "mldsa-slhdsa" addresses are spent through their SLH-DSA leaf (-pqavoidmldsa)
    void SetAvoidMlDsa(bool avoid);

    struct AddressInfo {
        PQAddressType type{};
        uint32_t index{0};
        CScript script;
        bool handed_out{false};
    };
    std::vector<AddressInfo> ListAddresses() const;
    bool IsInUse() const;

private:
    friend class PQSigningProvider;

    struct Entry {
        PQKeyRecord record;
        CScript script;
        std::vector<pqsig::LeafSpend> leaves;
    };

    RecursiveMutex& m_wallet_mutex;
    const SeedFn m_seed;
    const HoldsSeedFn m_holds_seed;
    SeedSearchFn m_seed_search;
    //! The master node of the hardened tree of the seed the records name, or of the active
    //! seed for a wallet without records
    std::optional<hardened::Node> OwnMaster() const;
    //! What CannotSignReason() found last: nullopt if it has not been asked since the sources changed
    struct CannotSign {
        bool locked{false};
        std::optional<std::string> reason;
    };
    mutable std::optional<CannotSign> m_cannot_sign;
    const uint32_t m_coin_type;
    const unsigned int m_keypool_size;

    std::map<KeyId, Entry> m_entries;
    std::map<PQAddressType, uint32_t> m_next_index;
    std::map<CScript, KeyId> m_scripts;
    std::map<pqsig::TypedPubKey, KeyId> m_typed_keys;
    std::map<CKeyID, KeyId> m_ecdsa_keys;
    std::optional<PQMeta> m_meta;
    PQChainState m_chain_state;
    bool m_avoid_mldsa{false};
    //! Whether the user was told that this wallet makes no addresses
    bool m_scheme_warned{false};
    bool m_load_committed{false};

    /**
     * The key-generation seed of the key of one address in the given role (48 bytes of SHRINCS
     * and SLH-DSA, 32 of a secp256k1 key, at the front), or nullopt without the seed.
     */
    std::optional<std::array<unsigned char, 64>> DeriveSecret(PQAddressType type, uint32_t index, uint8_t role, uint256* seed_id = nullptr) const;
    bool EnsureMeta(bilingual_str& error);
    /** Tell the user once in a session if this wallet makes no addresses. */
    void RecordScheme();
    bool GenerateKey(WalletBatch& batch, PQAddressType type, uint32_t index, bilingual_str& error);
    static bool BuildEntry(Entry& entry, PQAddressType type);
    void IndexEntry(const KeyId& id, const Entry& entry);
    uint32_t ReadyCount(PQAddressType type) const;


    /** The leaves a spend may use now, the preferred one first. */
    std::vector<pqsig::LeafSpend> SpendableLeaves(const KeyId& id) const;
    using SigningKey = std::vector<unsigned char, secure_allocator<unsigned char>>;
    std::optional<SigningKey> DeriveSigningKey(const pqsig::TypedPubKey& typed) const;
    size_t SignatureSize(Span<const unsigned char> typed_pubkey) const;
    bool GetEcdsaKey(const CKeyID& keyid, CKey& key) const;
    bool GetEcdsaPubKey(const CKeyID& keyid, CPubKey& pubkey) const;
};

} // namespace wallet

#endif // BITCOIN_WALLET_PQSCRIPTPUBKEYMAN_H
