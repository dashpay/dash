// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <wallet/pqscriptpubkeyman.h>

#include <addresstype.h>
#include <crypto/hmac_sha512.h>
#include <hash.h>
#include <key.h>
#include <key_io.h>
#include <logging.h>
#include <psbt.h>
#include <random.h>
#include <script/interpreter.h>
#include <script/sign.h>
#include <script/signingprovider.h>
#include <support/cleanse.h>
#include <sync.h>
#include <util/strencodings.h>
#include <util/time.h>
#include <util/translation.h>
#include <wallet/walletdb.h>

#include <algorithm>
#include <limits>
#include <set>
#include <utility>

namespace wallet {
namespace {
constexpr uint8_t ROLE_SHRINCS{1};
constexpr uint8_t ROLE_SLHDSA{2};
constexpr uint8_t ROLE_ECDSA{3};
constexpr uint8_t ROLE_MLDSA{4};

const std::string SEED_ID_TAG{"DashPQ/seedid"};

bool HasMlDsa(PQAddressType type) { return type == PQAddressType::MLDSA || type == PQAddressType::MLDSA_SLHDSA; }
bool HasShrincs(PQAddressType type) { return type != PQAddressType::SLHDSA && !HasMlDsa(type); }
bool HasSlhDsa(PQAddressType type) { return type == PQAddressType::SLHDSA || type == PQAddressType::SHRINCS_SLHDSA || type == PQAddressType::MLDSA_SLHDSA; }
bool HasEcdsa(PQAddressType type) { return type == PQAddressType::HYBRID || type == PQAddressType::FALLBACK; }

} // namespace

std::optional<PQAddressType> ParsePQAddressType(const std::string& name)
{
    for (const PQAddressType type : PQ_ADDRESS_TYPES) {
        if (name == FormatPQAddressType(type)) return type;
    }
    return std::nullopt;
}

std::string FormatPQAddressType(PQAddressType type)
{
    switch (type) {
    case PQAddressType::SHRINCS: return "shrincs";
    case PQAddressType::SLHDSA: return "slhdsa";
    case PQAddressType::HYBRID: return "hybrid";
    case PQAddressType::FALLBACK: return "fallback";
    case PQAddressType::SHRINCS_SLHDSA: return "shrincs-slhdsa";
    case PQAddressType::MLDSA: return "mldsa";
    case PQAddressType::MLDSA_SLHDSA: return "mldsa-slhdsa";
    }
    return "unknown";
}

/** Hands the manager's scripts and, when asked, its signing ability to the signing code. */
class PQSigningProvider final : public SigningProvider
{
    const PQScriptPubKeyMan& m_man;
    const bool m_with_secrets;
    mutable std::map<pqsig::TypedPubKey, PQScriptPubKeyMan::SigningKey> m_signing_keys;

public:
    PQSigningProvider(const PQScriptPubKeyMan& man, bool with_secrets) : m_man{man}, m_with_secrets{with_secrets} {}

    bool GetPQLeafSpends(const uint256& merkle_root, std::vector<pqsig::LeafSpend>& leaves) const override
    {
        LOCK(m_man.m_wallet_mutex);
        const auto it = m_man.m_scripts.find(pqsig::ScriptForMerkleRoot(merkle_root));
        if (it == m_man.m_scripts.end()) return false;
        leaves = m_man.SpendableLeaves(it->second);
        return !leaves.empty();
    }
    bool SignPQ(Span<const unsigned char> typed_pubkey, const uint256& sighash, std::vector<unsigned char>& sig) const override
    {
        if (!m_with_secrets) return false;
        const pqsig::TypedPubKey typed{typed_pubkey.begin(), typed_pubkey.end()};
        auto it = m_signing_keys.find(typed);
        if (it == m_signing_keys.end()) {
            auto key = m_man.DeriveSigningKey(typed);
            if (!key) return false;
            it = m_signing_keys.emplace(typed, std::move(*key)).first;
        }
        unsigned char random[pqsig::SIGN_RANDOM_SIZE];
        GetStrongRandBytes(random);
        const bool ok{pqsig::SignTyped(typed[0], it->second, /*shrincs_state=*/std::nullopt, random, sighash, sig)};
        memory_cleanse(random, sizeof(random));
        return ok;
    }
    size_t GetPQSignatureSize(Span<const unsigned char> typed_pubkey) const override { return m_man.SignatureSize(typed_pubkey); }
    bool GetPubKey(const CKeyID& keyid, CPubKey& pubkey) const override { return m_man.GetEcdsaPubKey(keyid, pubkey); }
    bool HaveKey(const CKeyID& keyid) const override
    {
        CPubKey pubkey;
        return m_man.GetEcdsaPubKey(keyid, pubkey);
    }
    bool GetKey(const CKeyID& keyid, CKey& key) const override { return m_with_secrets && m_man.GetEcdsaKey(keyid, key); }
};

PQScriptPubKeyMan::PQScriptPubKeyMan(WalletStorage& storage, RecursiveMutex& wallet_mutex, SeedFn seed, HoldsSeedFn holds_seed, uint32_t coin_type,
                                     unsigned int keypool_size)
    : ScriptPubKeyMan{storage}, m_wallet_mutex{wallet_mutex}, m_seed{std::move(seed)}, m_holds_seed{std::move(holds_seed)}, m_coin_type{coin_type},
      m_keypool_size{keypool_size}
{
}

uint256 PQScriptPubKeyMan::GetID() const
{
    return (HashWriter{} << std::string{"DashPQ/scriptpubkeyman"}).GetSHA256();
}

namespace {
constexpr size_t BIP39_SEED_SIZE{64};

/**
 * A key of an address is at m/9'/coin'/feature'/account'/shape'/change'/key type'/index' of the
 * hardened tree. This wallet has one account and no change chain; the shape, the number of the
 * address type, keeps a key out of the addresses of every other type. A key's 32 bytes are
 * expanded with HKDF-SHA256 into the seed its key generation takes, as dashcore-crypto does
 * for SLH-DSA.
 * TODO(key-wallet): the feature index, the shape level, the key types and tags of SHRINCS and of
 * a secp256k1 key in a leaf, and the expansion of SHRINCS are proposals until key-wallet defines
 * them (reports/pq-derivation-asks.md of the plan).
 */
constexpr uint32_t DIP9_PURPOSE{9};
constexpr uint32_t PQ_PAYMENT_FEATURE{64};

struct LeafDerivation {
    uint32_t key_type{0};
    std::string_view tag;
    //! HKDF info of the expansion into the key-generation seed; empty: the 32 bytes are the key
    std::string_view expansion;
    size_t seed_size{0};
};

LeafDerivation LeafDerivationOf(uint8_t role)
{
    switch (role) {
    case ROLE_SHRINCS: return {10, "Dash hardened SHRINCS", "SHRINCS", shrincs::SEED_SIZE};
    case ROLE_SLHDSA: return {8, "Dash hardened SLH_DSA_SHA2_128S", "SLH-DSA-SHA2-128s", pqsig::SLHDSA_SEED_SIZE};
    // key-wallet's HardenedKeyType::MlDsa65 (key-wallet/src/dip9.rs): the 32 bytes are the seed
    case ROLE_MLDSA: return {5, "Dash hardened ML_DSA_65", "", pqsig::MLDSA65_SEED_SIZE};
    default: return {0, "Dash hardened ECDSA_SECP256K1", "", 32};
    }
}

std::optional<hardened::Node> MasterOfSeed(const SecureVector& seed)
{
    if (seed.size() != BIP39_SEED_SIZE) return std::nullopt;
    return hardened::Node::Master(seed);
}

uint256 SeedIdOfMaster(const hardened::Node& master)
{
    std::array<unsigned char, CHMAC_SHA512::OUTPUT_SIZE> id;
    CHMAC_SHA512(master.Secret().data(), master.Secret().size())
        .Write(UCharCast(SEED_ID_TAG.data()), SEED_ID_TAG.size())
        .Write(master.ChainCode().data(), master.ChainCode().size())
        .Finalize(id.data());
    const uint256 seed_id{(HashWriter{} << SEED_ID_TAG << Span{id}).GetSHA256()};
    memory_cleanse(id.data(), id.size());
    return seed_id;
}
} // namespace

void PQScriptPubKeyMan::SetSeedSearch(SeedSearchFn seeds)
{
    LOCK(m_wallet_mutex);
    m_seed_search = std::move(seeds);
    m_cannot_sign.reset();
}

std::optional<hardened::Node> PQScriptPubKeyMan::OwnMaster() const
{
    std::optional<hardened::Node> master;
    if (SecureVector seed; m_seed(seed)) master = MasterOfSeed(seed);
    // A wallet without records makes its first key from the seed it uses for everything else
    if (!m_meta || (master && SeedIdOfMaster(*master) == m_meta->seed_id)) return master;
    // The records name another seed than the active one: it is looked for in every descriptor
    master.reset();
    if (m_seed_search) {
        m_seed_search([&](const SecureVector& candidate) {
            master = MasterOfSeed(candidate);
            if (master && SeedIdOfMaster(*master) == m_meta->seed_id) return true;
            master.reset();
            return false;
        });
    }
    return master;
}

PQKeyScheme PQScriptPubKeyMan::KeyScheme() const
{
    LOCK(m_wallet_mutex);
    if (!m_meta || m_meta->scheme == static_cast<uint8_t>(PQ_KEY_SCHEME_CURRENT)) return PQ_KEY_SCHEME_CURRENT;
    return PQKeyScheme::UNKNOWN;
}

std::optional<uint256> PQScriptPubKeyMan::SeedId() const
{
    LOCK(m_wallet_mutex);
    const auto master{OwnMaster()};
    if (!master) return std::nullopt;
    return SeedIdOfMaster(*master);
}

std::optional<uint8_t> PQScriptPubKeyMan::RecordedSchemeNumber() const
{
    LOCK(m_wallet_mutex);
    if (!m_meta) return std::nullopt;
    return m_meta->scheme;
}

void PQScriptPubKeyMan::SeedSourcesChanged()
{
    LOCK(m_wallet_mutex);
    m_cannot_sign.reset();
}

std::optional<std::string> PQScriptPubKeyMan::CannotSignReason() const
{
    LOCK(m_wallet_mutex);
    if (!m_meta) return std::nullopt;
    // What was found holds until the wallet has other descriptors, or is locked or unlocked
    const bool locked{m_storage.IsLocked(/*fForMixing=*/false)};
    if (m_cannot_sign && m_cannot_sign->locked == locked) return m_cannot_sign->reason;
    const auto found{[&](std::optional<std::string> reason) {
        m_cannot_sign = CannotSign{locked, reason};
        return reason;
    }};
    if (KeyScheme() == PQKeyScheme::UNKNOWN) return found(strprintf("its derivation scheme (%u) is not one this version derives by", m_meta->scheme));
    // Not told apart while the wallet is locked: no seed can be read then, and the coins of a
    // locked wallet are spendable once it is unlocked
    if (locked || OwnMaster()) return found(std::nullopt);
    return found(std::string{"the wallet does not hold the seed it was made from"});
}

std::optional<std::array<unsigned char, 64>> PQScriptPubKeyMan::DeriveSecret(PQAddressType type, uint32_t index, uint8_t role, uint256* seed_id) const
{
    if (KeyScheme() != PQ_KEY_SCHEME_CURRENT) return std::nullopt;
    const auto master{OwnMaster()};
    if (!master) return std::nullopt;
    if (seed_id) *seed_id = SeedIdOfMaster(*master);
    const LeafDerivation leaf{LeafDerivationOf(role)};
    hardened::Node node{*master};
    for (const uint32_t level : {DIP9_PURPOSE, m_coin_type, PQ_PAYMENT_FEATURE, /*account=*/uint32_t{0}, uint32_t{static_cast<uint8_t>(type)},
                                 /*change=*/uint32_t{0}, leaf.key_type, index}) {
        node = node.Child(level);
    }
    std::array<unsigned char, 32> key;
    hardened::LeafKey(node, leaf.tag, key);
    std::array<unsigned char, 64> out{};
    if (leaf.expansion.empty()) {
        std::copy(key.begin(), key.end(), out.begin());
    } else {
        hardened::HkdfSha256(key, leaf.expansion, Span{out}.first(leaf.seed_size));
    }
    memory_cleanse(key.data(), key.size());
    return out;
}

bool PQScriptPubKeyMan::EnsureMeta(bilingual_str& error)
{
    if (m_meta && KeyScheme() == PQKeyScheme::UNKNOWN) {
        error = strprintf(_("The post-quantum addresses of this wallet were made by a derivation scheme (%u) that this version does not derive by: use the version that made them"), m_meta->scheme);
        return false;
    }
    uint256 seed_id;
    auto secret = DeriveSecret(PQAddressType::SHRINCS, 0, ROLE_SHRINCS, &seed_id);
    if (!secret) {
        // With records, the seed they name was looked for in every descriptor of the wallet
        error = m_meta && !m_storage.IsLocked(/*fForMixing=*/false)
                    ? _("The post-quantum addresses of this wallet belong to another seed: the wallet does not hold the seed they were made from")
                    : _("Post-quantum addresses derive from the wallet's mnemonic: the wallet must be unlocked, and must be a descriptor wallet that holds its mnemonic");
        return false;
    }
    memory_cleanse(secret->data(), secret->size());
    if (m_meta) {
        if (m_meta->seed_id != seed_id) {
            error = _("The post-quantum addresses of this wallet belong to another seed");
            return false;
        }
        return true;
    }
    return false;
}

bool PQScriptPubKeyMan::MayMakeAddresses(bilingual_str& error) const
{
    LOCK(m_wallet_mutex);
    if (KeyScheme() != PQ_KEY_SCHEME_CURRENT) {
        error = strprintf(_("The post-quantum addresses of this wallet were made by a derivation scheme (%u) that this version does not derive by: use the version that made them"), m_meta->scheme);
        return false;
    }
    // A wallet without records makes its first key from the seed of its mnemonic
    if (!m_meta && !m_holds_seed()) {
        error = _("Post-quantum addresses derive from the wallet's mnemonic, and this wallet holds none: they need a wallet made with a mnemonic");
        return false;
    }
    // Not when the wallet does not hold the seed its records name: what is ready cannot be
    // signed for. The seed is looked for in every descriptor, so a wallet whose active
    // descriptors were replaced (importdescriptors) still finds it. One that cannot be read in
    // a wallet that is not locked is not there. A locked wallet cannot tell, and hands out
    // what it has ready as any locked wallet does.
    if (m_meta && !m_storage.IsLocked(/*fForMixing=*/false) && !OwnMaster()) {
        error = _("The post-quantum addresses of this wallet belong to another seed: the wallet does not hold the seed they were made from, cannot sign for coins at them, and hands out none");
        return false;
    }
    return true;
}

void PQScriptPubKeyMan::RecordScheme()
{
    if (!m_meta || !m_load_committed) return;
    if (bilingual_str why; !MayMakeAddresses(why) && !std::exchange(m_scheme_warned, true)) {
        LogPrintf("PQScriptPubKeyMan: %s\n", why.original);
    }
}

bool PQScriptPubKeyMan::BuildEntry(Entry& entry, PQAddressType type)
{
    const PQKeyRecord& r{entry.record};
    std::vector<CScript> leaf_scripts;
    switch (type) {
    case PQAddressType::SHRINCS:
        leaf_scripts = {pqsig::AllOfLeafScript({r.shrincs})};
        break;
    case PQAddressType::SLHDSA:
        leaf_scripts = {pqsig::AllOfLeafScript({r.slhdsa})};
        break;
    case PQAddressType::HYBRID:
        leaf_scripts = {pqsig::AllOfLeafScript({r.ecdsa, r.shrincs})};
        break;
    case PQAddressType::FALLBACK:
        leaf_scripts = {pqsig::AllOfLeafScript({r.ecdsa}), pqsig::AllOfLeafScript({r.shrincs})};
        break;
    case PQAddressType::SHRINCS_SLHDSA:
        leaf_scripts = {pqsig::AllOfLeafScript({r.shrincs}), pqsig::AllOfLeafScript({r.slhdsa})};
        break;
    case PQAddressType::MLDSA:
        leaf_scripts = {pqsig::AllOfLeafScript({r.mldsa})};
        break;
    case PQAddressType::MLDSA_SLHDSA:
        leaf_scripts = {pqsig::AllOfLeafScript({r.mldsa}), pqsig::AllOfLeafScript({r.slhdsa})};
        break;
    }
    // Each key the address type has is a key of its scheme, and a record has an ML-DSA key
    // only if its address type has one
    const auto is_key{[](const pqsig::TypedPubKey& key, std::initializer_list<uint8_t> schemes) {
        return pqsig::IsValidTypedPubKey(key) && std::find(schemes.begin(), schemes.end(), key[0]) != schemes.end();
    }};
    if ((HasShrincs(type) && !is_key(r.shrincs, {pqsig::KEY_TYPE_SHRINCS})) || (HasSlhDsa(type) && !is_key(r.slhdsa, {pqsig::KEY_TYPE_SLHDSA_SHA2_128S})) ||
        (HasEcdsa(type) && !is_key(r.ecdsa, {pqsig::KEY_TYPE_ECDSA_EVEN, pqsig::KEY_TYPE_ECDSA_ODD})) ||
        (HasMlDsa(type) ? !is_key(r.mldsa, {pqsig::KEY_TYPE_MLDSA65}) : !r.mldsa.empty())) {
        return false;
    }
    const auto tree = pqsig::BuildScriptTree(leaf_scripts);
    if (!tree) return false;
    entry.leaves = tree->leaves;
    entry.script = pqsig::ScriptForMerkleRoot(tree->root);
    return true;
}

void PQScriptPubKeyMan::IndexEntry(const KeyId& id, const Entry& entry)
{
    // A wallet makes each key once, so each of these is new. Where a file holds a record a
    // second time under another index, the lowest index has the script and the keys, in
    // whatever order the records are read: a copy further up takes nothing over, and a
    // payment to the address does not carry the wallet's next index up to it.
    const auto lowest_has{[&id](auto& map, const auto& key) {
        const auto [it, is_new] = map.try_emplace(key, id);
        if (!is_new && id < it->second) it->second = id;
    }};
    lowest_has(m_scripts, entry.script);
    if (!entry.record.shrincs.empty()) lowest_has(m_typed_keys, entry.record.shrincs);
    if (!entry.record.slhdsa.empty()) lowest_has(m_typed_keys, entry.record.slhdsa);
    if (!entry.record.mldsa.empty()) lowest_has(m_typed_keys, entry.record.mldsa);
    if (!entry.record.ecdsa.empty()) lowest_has(m_ecdsa_keys, CPubKey{entry.record.ecdsa}.GetID());
}

void PQScriptPubKeyMan::LoadKey(PQAddressType type, uint32_t index, const PQKeyRecord& record)
{
    LOCK(m_wallet_mutex);
    if (index > PQ_MAX_KEY_INDEX) {
        // A script that is this wallet's has its record at the index its keys were made for.
        // A copy of that record at an index no wallet reaches would take the script from it,
        // and nothing could be signed for it there: left out, the coins stay with the record
        // that can sign.
        LogPrintf("PQScriptPubKeyMan: ignoring a key record for %s address %u: no wallet has that many addresses\n", FormatPQAddressType(type), index);
        return;
    }
    Entry entry;
    entry.record = record;
    if (!BuildEntry(entry, type)) {
        LogPrintf("PQScriptPubKeyMan: ignoring a malformed key record for %s address %u\n", FormatPQAddressType(type), index);
        return;
    }
    const KeyId id{type, index};
    IndexEntry(id, entry);
    m_entries[id] = std::move(entry);
}

void PQScriptPubKeyMan::LoadNextIndex(PQAddressType type, uint32_t next)
{
    LOCK(m_wallet_mutex);
    // (one past the last index says that none is left)
    m_next_index[type] = std::min(next, PQ_MAX_KEY_INDEX + 1);
}

void PQScriptPubKeyMan::LoadMeta(const PQMeta& meta)
{
    LOCK(m_wallet_mutex);
    m_meta = meta;
}

void PQScriptPubKeyMan::FinishLoad()
{
    LOCK(m_wallet_mutex);
    std::set<CScript> scripts;
    for (const auto& [id, entry] : m_entries) scripts.insert(entry.script);
    if (!scripts.empty()) m_storage.TopUpCallback(scripts, this);
}

bool PQScriptPubKeyMan::CommitLoad()
{
    LOCK(m_wallet_mutex);
    if (std::exchange(m_load_committed, true)) return true;
    // (every descriptor of the wallet is loaded now)
    m_cannot_sign.reset();
    RecordScheme();
    return true;
}

uint32_t PQScriptPubKeyMan::ReadyCount(PQAddressType type) const
{
    const auto next_it = m_next_index.find(type);
    const uint32_t next{next_it == m_next_index.end() ? 0 : next_it->second};
    uint32_t ready{0};
    while (m_entries.count({type, next + ready})) ++ready;
    return ready;
}

bool PQScriptPubKeyMan::GenerateKey(WalletBatch& batch, PQAddressType type, uint32_t index, bilingual_str& error)
{
    Entry entry;
    entry.record.create_time = GetTime();
    if (HasShrincs(type)) {
        auto secret = DeriveSecret(type, index, ROLE_SHRINCS);
        if (!secret) return false;
        shrincs::SecKey sk;
        shrincs::PubKey pk;
        const bool ok{shrincs::KeyGen(Span{*secret}.first(shrincs::SEED_SIZE), shrincs::SHAPE_UNBALANCED, PQ_WALLET_SHRINCS_DEPTH, sk, pk)};
        memory_cleanse(secret->data(), secret->size());
        memory_cleanse(sk.data(), sk.size());
        if (!ok) return false;
        entry.record.shrincs = pqsig::TypedShrincsPubKey(pk);
    }
    if (HasSlhDsa(type)) {
        auto secret = DeriveSecret(type, index, ROLE_SLHDSA);
        if (!secret) return false;
        pqsig::SlhDsaSecKey sk;
        pqsig::SlhDsaPubKey pk;
        const bool ok{pqsig::SlhDsaKeyGen(Span{*secret}.first(pqsig::SLHDSA_SEED_SIZE), sk, pk)};
        memory_cleanse(secret->data(), secret->size());
        memory_cleanse(sk.data(), sk.size());
        if (!ok) return false;
        entry.record.slhdsa = pqsig::TypedSlhDsaPubKey(pk);
    }
    if (HasMlDsa(type)) {
        auto secret = DeriveSecret(type, index, ROLE_MLDSA);
        if (!secret) return false;
        pqsig::MlDsa65SecKey sk;
        pqsig::MlDsa65PubKey pk;
        const bool ok{pqsig::MlDsa65KeyGen(Span{*secret}.first(pqsig::MLDSA65_SEED_SIZE), sk, pk)};
        memory_cleanse(secret->data(), secret->size());
        memory_cleanse(sk.data(), sk.size());
        if (!ok) return false;
        entry.record.mldsa = pqsig::TypedMlDsa65PubKey(pk);
    }
    if (HasEcdsa(type)) {
        auto secret = DeriveSecret(type, index, ROLE_ECDSA);
        if (!secret) return false;
        CKey key;
        key.Set(secret->begin(), secret->begin() + 32, /*fCompressedIn=*/true);
        memory_cleanse(secret->data(), secret->size());
        if (!key.IsValid()) {
            error = _("Derived an invalid secp256k1 key");
            return false;
        }
        entry.record.ecdsa = pqsig::TypedEcdsaPubKey(key.GetPubKey());
    }
    if (!BuildEntry(entry, type)) return false;
    if (!batch.WritePQKey(static_cast<uint8_t>(type), index, entry.record)) return false;
    const KeyId id{type, index};
    IndexEntry(id, entry);
    m_storage.TopUpCallback({entry.script}, this);
    m_entries[id] = std::move(entry);
    return true;
}

bool PQScriptPubKeyMan::TopUpType(PQAddressType type, unsigned int count, bilingual_str& error)
{
    LOCK(m_wallet_mutex);
    if (ReadyCount(type) >= count) return true;
    // While a wallet file is being loaded nothing is written for it. The wallet tops up when
    // the load has gone through.
    if (!m_load_committed) return false;
    RecordScheme();
    if (!EnsureMeta(error)) {
        if (!error.empty()) return false;
        // First use: bind the records to the seed
        uint256 seed_id;
        auto secret = DeriveSecret(PQAddressType::SHRINCS, 0, ROLE_SHRINCS, &seed_id);
        if (!secret) return false;
        memory_cleanse(secret->data(), secret->size());
        PQMeta meta;
        meta.seed_id = seed_id;
        meta.scheme = static_cast<uint8_t>(PQ_KEY_SCHEME_CURRENT);
        if (!WalletBatch(m_storage.GetDatabase()).WritePQMeta(meta)) {
            error = _("Failed to write to the wallet database");
            return false;
        }
        m_meta = meta;
    }
    // No key is made by a scheme other than the current one, and none in a wallet that has keys of another
    if (!MayMakeAddresses(error)) return false;
    WalletBatch batch(m_storage.GetDatabase());
    const uint32_t next{m_next_index.count(type) ? m_next_index[type] : 0};
    for (uint32_t index = next; ReadyCount(type) < count; ++index) {
        if (index > PQ_MAX_KEY_INDEX) {
            error = _("This wallet has made every post-quantum address of this type that it can");
            return false;
        }
        if (m_entries.count({type, index})) continue;
        if (!GenerateKey(batch, type, index, error)) {
            if (error.empty()) error = _("Failed to generate a post-quantum key");
            return false;
        }
    }
    return true;
}

bool PQScriptPubKeyMan::TopUp(unsigned int size)
{
    LOCK(m_wallet_mutex);
    // Not while the wallet file is being loaded: see TopUpType()
    if (!m_load_committed) return true;
    // This is called when the wallet is unlocked: the scheme of old records can be told now,
    // and whether the wallet holds the seed of its keys
    m_cannot_sign.reset();
    RecordScheme();
    bool ok{true};
    for (const PQAddressType type : PQ_ADDRESS_TYPES) {
        // Only types that are in use: generating keys nobody asked for costs time at every unlock.
        const bool in_use{m_next_index.count(type) > 0 ||
                          std::any_of(m_entries.begin(), m_entries.end(), [type](const auto& e) { return e.first.first == type; })};
        if (!in_use) continue;
        bilingual_str error;
        ok &= TopUpType(type, size > 0 ? size : m_keypool_size, error);
    }
    return ok;
}

util::Result<CTxDestination> PQScriptPubKeyMan::PeekPQDestination(PQAddressType type)
{
    LOCK(m_wallet_mutex);
    bilingual_str error;
    // Also not an address that is ready: this version may not be able to sign for it, or may
    // sign for it only so that coins can leave it
    if (m_meta && !MayMakeAddresses(error)) return util::Error{error};
    if (ReadyCount(type) == 0 && !TopUpType(type, 1, error)) {
        return util::Error{error.empty() ? _("Failed to generate a post-quantum key") : error};
    }
    const uint32_t index{m_next_index.count(type) ? m_next_index[type] : 0};
    const auto it = m_entries.find({type, index});
    if (it == m_entries.end()) return util::Error{_("No post-quantum address is ready")};
    CTxDestination dest;
    ExtractDestination(it->second.script, dest);
    return dest;
}

bool PQScriptPubKeyMan::KeepPQDestination(PQAddressType type, const CTxDestination& dest)
{
    LOCK(m_wallet_mutex);
    const uint32_t index{m_next_index.count(type) ? m_next_index[type] : 0};
    const auto it = m_entries.find({type, index});
    if (it == m_entries.end() || it->second.script != GetScriptForDestination(dest)) return false;
    if (!WalletBatch(m_storage.GetDatabase()).WritePQNextIndex(static_cast<uint8_t>(type), index + 1)) return false;
    m_next_index[type] = index + 1;
    // Refill while the seed is at hand. Failing to is not an error: the address is valid.
    bilingual_str error;
    TopUpType(type, m_keypool_size, error);
    return true;
}

util::Result<CTxDestination> PQScriptPubKeyMan::GetNewPQDestination(PQAddressType type)
{
    LOCK(m_wallet_mutex);
    auto dest = PeekPQDestination(type);
    if (!dest) return dest;
    if (!KeepPQDestination(type, *dest)) return util::Error{_("Failed to write to the wallet database")};
    return dest;
}

isminetype PQScriptPubKeyMan::IsMine(const CScript& script) const
{
    LOCK(m_wallet_mutex);
    return m_scripts.count(script) ? ISMINE_SPENDABLE : ISMINE_NO;
}

isminetype PQScriptPubKeyMan::IsMine(const CTxDestination& dest) const
{
    return IsMine(GetScriptForDestination(dest));
}

bool PQScriptPubKeyMan::CanProvide(const CScript& script, SignatureData& sigdata)
{
    return IsMine(script) == ISMINE_SPENDABLE;
}

std::unordered_set<CScript, SaltedSipHasher> PQScriptPubKeyMan::GetScriptPubKeys() const
{
    LOCK(m_wallet_mutex);
    std::unordered_set<CScript, SaltedSipHasher> out;
    for (const auto& [script, id] : m_scripts) out.insert(script);
    return out;
}

std::vector<WalletDestination> PQScriptPubKeyMan::MarkUnusedAddresses(WalletBatch& batch, const CScript& script, const std::optional<int64_t>& block_time)
{
    LOCK(m_wallet_mutex);
    std::vector<WalletDestination> result;
    const auto it = m_scripts.find(script);
    if (it == m_scripts.end()) return result;
    const auto [type, index] = it->second;
    const uint32_t next{m_next_index.count(type) ? m_next_index[type] : 0};
    if (index < next) return result;

    // An address beyond those handed out received coins: this wallet was restored from its seed,
    // or another copy of it is in use.
    LogPrintf("PQScriptPubKeyMan: %s address %u is in use, marking the addresses up to it as used\n", FormatPQAddressType(type), index);
    // (the keys this wallet has between the two, however far apart they are)
    for (auto entry_it = m_entries.lower_bound({type, next}); entry_it != m_entries.end() && entry_it->first.first == type && entry_it->first.second <= index; ++entry_it) {
        CTxDestination dest;
        ExtractDestination(entry_it->second.script, dest);
        result.push_back({dest, std::nullopt});
    }
    if (batch.WritePQNextIndex(static_cast<uint8_t>(type), index + 1)) m_next_index[type] = index + 1;
    bilingual_str error;
    if (!TopUpType(type, m_keypool_size, error) && m_load_committed) {
        LogPrintf("PQScriptPubKeyMan: could not make more %s addresses ready: %s\n", FormatPQAddressType(type), error.original);
    }
    return result;
}

std::vector<pqsig::LeafSpend> PQScriptPubKeyMan::SpendableLeaves(const KeyId& id) const
{
    const auto it = m_entries.find(id);
    if (it == m_entries.end()) return {};
    if (id.first == PQAddressType::FALLBACK && m_chain_state.freeze_locked_in) {
        // The ECDSA leaf of a coin worth more than 100 DASH stops working when the freeze
        // activates, and a transaction signed through it now may not confirm before then.
        return {it->second.leaves[1]};
    }
    if (id.first == PQAddressType::MLDSA_SLHDSA && m_avoid_mldsa) {
        // The hash-based leaf is why the address has two
        return {it->second.leaves[1]};
    }
    return it->second.leaves;
}

size_t PQScriptPubKeyMan::SignatureSize(Span<const unsigned char> typed_pubkey) const
{
    LOCK(m_wallet_mutex);
    const auto it = m_typed_keys.find(pqsig::TypedPubKey{typed_pubkey.begin(), typed_pubkey.end()});
    if (it == m_typed_keys.end()) return 0;
    if (typed_pubkey[0] == pqsig::KEY_TYPE_SLHDSA_SHA2_128S) return pqsig::SLHDSA_SIG_SIZE;
    if (typed_pubkey[0] == pqsig::KEY_TYPE_MLDSA65) return pqsig::MLDSA65_SIG_SIZE;
    return shrincs::SignatureSize(shrincs::SHAPE_UNBALANCED, PQ_WALLET_SHRINCS_DEPTH, /*state_ctr=*/std::nullopt);
}

std::optional<PQScriptPubKeyMan::SigningKey> PQScriptPubKeyMan::DeriveSigningKey(const pqsig::TypedPubKey& typed) const
{
    LOCK(m_wallet_mutex);
    const auto it = m_typed_keys.find(typed);
    if (it == m_typed_keys.end()) return std::nullopt;
    const KeyId id{it->second};
    const uint8_t key_type{typed[0]};

    const uint8_t role{key_type == pqsig::KEY_TYPE_SHRINCS ? ROLE_SHRINCS : key_type == pqsig::KEY_TYPE_MLDSA65 ? ROLE_MLDSA : ROLE_SLHDSA};
    auto secret = DeriveSecret(id.first, id.second, role);
    if (!secret) return std::nullopt;
    SigningKey seckey;
    bool matches{false};
    if (key_type == pqsig::KEY_TYPE_SHRINCS) {
        shrincs::SecKey sk;
        shrincs::PubKey pk;
        matches = shrincs::KeyGen(Span{*secret}.first(shrincs::SEED_SIZE), shrincs::SHAPE_UNBALANCED, PQ_WALLET_SHRINCS_DEPTH, sk, pk) &&
                  pqsig::TypedShrincsPubKey(pk) == typed;
        seckey.assign(sk.begin(), sk.end());
        memory_cleanse(sk.data(), sk.size());
    } else if (key_type == pqsig::KEY_TYPE_MLDSA65) {
        pqsig::MlDsa65SecKey sk;
        pqsig::MlDsa65PubKey pk;
        matches = pqsig::MlDsa65KeyGen(Span{*secret}.first(pqsig::MLDSA65_SEED_SIZE), sk, pk) && pqsig::TypedMlDsa65PubKey(pk) == typed;
        seckey.assign(sk.begin(), sk.end());
        memory_cleanse(sk.data(), sk.size());
    } else {
        pqsig::SlhDsaSecKey sk;
        pqsig::SlhDsaPubKey pk;
        matches = pqsig::SlhDsaKeyGen(Span{*secret}.first(pqsig::SLHDSA_SEED_SIZE), sk, pk) && pqsig::TypedSlhDsaPubKey(pk) == typed;
        seckey.assign(sk.begin(), sk.end());
        memory_cleanse(sk.data(), sk.size());
    }
    memory_cleanse(secret->data(), secret->size());
    if (!matches) {
        LogPrintf("PQScriptPubKeyMan: the wallet seed does not derive the key of %s address %u\n", FormatPQAddressType(id.first), id.second);
        return std::nullopt;
    }
    return seckey;
}

bool PQScriptPubKeyMan::GetEcdsaPubKey(const CKeyID& keyid, CPubKey& pubkey) const
{
    LOCK(m_wallet_mutex);
    const auto it = m_ecdsa_keys.find(keyid);
    if (it == m_ecdsa_keys.end()) return false;
    pubkey = CPubKey{m_entries.at(it->second).record.ecdsa};
    return true;
}

bool PQScriptPubKeyMan::GetEcdsaKey(const CKeyID& keyid, CKey& key) const
{
    LOCK(m_wallet_mutex);
    const auto it = m_ecdsa_keys.find(keyid);
    if (it == m_ecdsa_keys.end()) return false;
    auto secret = DeriveSecret(it->second.first, it->second.second, ROLE_ECDSA);
    if (!secret) return false;
    key.Set(secret->begin(), secret->begin() + 32, /*fCompressedIn=*/true);
    memory_cleanse(secret->data(), secret->size());
    return key.IsValid() && key.GetPubKey().GetID() == keyid;
}

std::unique_ptr<SigningProvider> PQScriptPubKeyMan::GetSolvingProvider(const CScript& script) const
{
    if (IsMine(script) != ISMINE_SPENDABLE) return nullptr;
    return std::make_unique<PQSigningProvider>(*this, /*with_secrets=*/false);
}

bool PQScriptPubKeyMan::SignTransaction(CMutableTransaction& tx, const std::map<COutPoint, Coin>& coins, int sighash, std::map<int, bilingual_str>& input_errors) const
{
    LOCK(m_wallet_mutex);
    const PQSigningProvider provider{*this, /*with_secrets=*/true};
    return ::SignTransaction(tx, &provider, coins, sighash, input_errors);
}

TransactionError PQScriptPubKeyMan::FillPSBT(PartiallySignedTransaction& psbtx, const PrecomputedTransactionData& txdata, int sighash_type, bool sign, bool bip32derivs, int* n_signed, bool finalize) const
{
    LOCK(m_wallet_mutex);
    if (n_signed) *n_signed = 0;
    const PQSigningProvider provider{*this, /*with_secrets=*/sign};
    for (unsigned int i = 0; i < psbtx.tx->vin.size(); ++i) {
        const CTxIn& txin = psbtx.tx->vin[i];
        PSBTInput& input = psbtx.inputs.at(i);
        if (PSBTInputSigned(input)) continue;
        if (!input.non_witness_utxo || txin.prevout.n >= input.non_witness_utxo->vout.size()) continue;
        if (IsMine(input.non_witness_utxo->vout[txin.prevout.n].scriptPubKey) != ISMINE_SPENDABLE) continue;
        if (sign && input.sighash_type != std::nullopt && *input.sighash_type != sighash_type) {
            return TransactionError::SIGHASH_MISMATCH;
        }
        // A post-quantum input is signed whole or not at all, so there is nothing to do
        // unless the result will be final.
        if (!sign || !finalize) {
            if (n_signed && !sign) (*n_signed)++;
            continue;
        }
        SignPSBTInput(provider, psbtx, i, &txdata, sighash_type, nullptr, finalize);
        if (n_signed && PSBTInputSigned(input)) (*n_signed)++;
    }
    return TransactionError::OK;
}

std::optional<PQAddressType> PQScriptPubKeyMan::TypeOfScript(const CScript& script) const
{
    LOCK(m_wallet_mutex);
    const auto it = m_scripts.find(script);
    if (it == m_scripts.end()) return std::nullopt;
    return it->second.first;
}

std::vector<std::string> PQScriptPubKeyMan::Warnings() const
{
    LOCK(m_wallet_mutex);
    std::vector<std::string> out;
    // A wallet without post-quantum addresses hears of them only once its chain has them active
    if (!m_meta && !m_chain_state.active) return out;
    if (bilingual_str why; !MayMakeAddresses(why)) out.push_back(why.original);
    return out;
}

void PQScriptPubKeyMan::SetChainState(const PQChainState& state)
{
    LOCK(m_wallet_mutex);
    m_chain_state = state;
}

PQChainState PQScriptPubKeyMan::GetChainState() const
{
    LOCK(m_wallet_mutex);
    return m_chain_state;
}

void PQScriptPubKeyMan::SetAvoidMlDsa(bool avoid)
{
    LOCK(m_wallet_mutex);
    m_avoid_mldsa = avoid;
}

bool PQScriptPubKeyMan::IsInUse() const
{
    LOCK(m_wallet_mutex);
    return !m_entries.empty();
}

std::vector<PQScriptPubKeyMan::AddressInfo> PQScriptPubKeyMan::ListAddresses() const
{
    LOCK(m_wallet_mutex);
    std::vector<AddressInfo> out;
    for (const auto& [id, entry] : m_entries) {
        AddressInfo info;
        info.type = id.first;
        info.index = id.second;
        info.script = entry.script;
        const auto next_it = m_next_index.find(id.first);
        info.handed_out = next_it != m_next_index.end() && id.second < next_it->second;
        out.push_back(std::move(info));
    }
    return out;
}

} // namespace wallet
