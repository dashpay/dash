// Copyright (c) 2014-2025 The Dash Core developers
// Distributed under the MIT/X11 software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_SPORK_H
#define BITCOIN_SPORK_H

#include <kernel/messagestartchars.h>
#include <key.h>
#include <pubkey.h>
#include <saltedhasher.h>
#include <serialize.h>
#include <sync.h>
#include <util/fs.h>
#include <util/time.h>

#include <array>
#include <memory>
#include <optional>
#include <stdint.h>
#include <string>
#include <string_view>
#include <type_traits>
#include <unordered_map>
#include <vector>

template<typename T>
class CFlatDB;
class uint256;
class CInv;

/*
    Don't ever reuse these IDs for other sporks
    - This would result in old clients getting confused about which spork is for what
*/
enum SporkId : int32_t {
    SPORK_2_INSTANTSEND_ENABLED                            = 10001,
    SPORK_17_QUORUM_DKG_ENABLED                            = 10016,
    SPORK_19_CHAINLOCKS_ENABLED                            = 10018,
    SPORK_21_QUORUM_ALL_CONNECTED                          = 10020,
    SPORK_23_QUORUM_POSE                                   = 10022,
    // SPORK_24_DEPRECATED = 10023,

    SPORK_INVALID                                          = -1,
};
template<> struct is_serializable_enum<SporkId> : std::true_type {};

using SporkValue = int64_t;
struct CSporkDef
{
    SporkId sporkId{SPORK_INVALID};
    SporkValue defaultValue{0};
    std::string_view name;
};

// Default values used on test chains (testnet, devnet, regtest) when no signed
// spork message has been received. Mainnet ignores these defaults and hardcodes
// all spork values in CSporkManager::GetSporkValue().
#define MAKE_SPORK_DEF(name, defaultValue) CSporkDef{name, defaultValue, #name}
[[maybe_unused]] static constexpr std::array<CSporkDef, 5> sporkDefs = {
    MAKE_SPORK_DEF(SPORK_2_INSTANTSEND_ENABLED,            4070908800ULL), // OFF
    MAKE_SPORK_DEF(SPORK_17_QUORUM_DKG_ENABLED,            4070908800ULL), // OFF
    MAKE_SPORK_DEF(SPORK_19_CHAINLOCKS_ENABLED,            4070908800ULL), // OFF
    MAKE_SPORK_DEF(SPORK_21_QUORUM_ALL_CONNECTED,          4070908800ULL), // OFF
    MAKE_SPORK_DEF(SPORK_23_QUORUM_POSE,                   4070908800ULL), // OFF
};
#undef MAKE_SPORK_DEF

/**
 * Sporks are test-chain-only network parameters (`testnet`, `devnet`, `regtest`)
 * used to toggle features during testing. On mainnet (`!Params().IsTestChain()`),
 * sporks are not used: CSporkManager::GetSporkValue() returns hardcoded values
 * (`SPORK_21_QUORUM_ALL_CONNECTED` = 1, all others = 0 / active), P2P `SPORK` and
 * `GETSPORKS` messages are ignored, and `sporkupdate` is rejected.
 *
 * We use 2 main classes to manage the spork system.
 *
 * SporkMessages - low-level constructs which contain the sporkID, value,
 *                 signature and a signature timestamp
 * SporkManager  - a higher-level construct which manages the naming, use of
 *                 sporks, signatures and verification, and which sporks are active according
 *                 to this node
 */

/**
 * CSporkMessage is a low-level class used to encapsulate Spork messages and
 * serialize them for transmission to other peers. This includes the internal
 * spork ID, value, spork signature and timestamp for the signature.
 */
class CSporkMessage
{
private:
    std::vector<unsigned char> vchSig;

public:
    SporkId nSporkID{0};
    SporkValue nValue{0};
    int64_t nTimeSigned{0};

    CSporkMessage(SporkId nSporkID, SporkValue nValue, NodeClock::time_point time_signed) :
        nSporkID(nSporkID),
        nValue(nValue),
        nTimeSigned(TicksSinceEpoch<std::chrono::seconds>(time_signed))
        {}

    CSporkMessage() = default;

    NodeSeconds TimeSigned() const { return NodeSeconds{std::chrono::seconds{nTimeSigned}}; }

    SERIALIZE_METHODS(CSporkMessage, obj)
    {
        READWRITE(obj.nSporkID, obj.nValue, obj.nTimeSigned,
                  LIMITED_VECTOR(obj.vchSig, CPubKey::COMPACT_SIGNATURE_SIZE));
    }

    /**
     * GetHash returns the double-sha256 hash of the serialized spork message.
     */
    uint256 GetHash() const;

    /**
     * GetSignatureHash returns the hash of the serialized spork message
     * without the signature included. The intent of this method is to get the
     * hash to be signed.
     */
    uint256 GetSignatureHash() const;

    /**
     * Sign will sign the spork message with the given key.
     */
    bool Sign(const CKey& key);

    /**
     * CheckSignature will ensure the spork signature matches the provided public
     * key hash.
     */
    bool CheckSignature(const CKeyID& pubKeyId) const;
};

class SporkStore
{
protected:
    static const std::string SERIALIZATION_VERSION_STRING;

    mutable Mutex cs;

    Uint256HashMap<CSporkMessage> mapSporksByHash GUARDED_BY(cs);
    std::unordered_map<SporkId, CSporkMessage> mapSporksActive GUARDED_BY(cs);

public:
    template<typename Stream>
    void Serialize(Stream &s) const EXCLUSIVE_LOCKS_REQUIRED(!cs)
    {
        // We don't serialize pubkey ids because pubkeys should be
        // hardcoded or be set with cmdline or options, should
        // not reuse pubkeys from previous dashd run.
        // We don't serialize private key to prevent its leakage.
        LOCK(cs);
        s << SERIALIZATION_VERSION_STRING << mapSporksByHash << mapSporksActive;
    }

    template<typename Stream>
    void Unserialize(Stream &s) EXCLUSIVE_LOCKS_REQUIRED(!cs)
    {
        LOCK(cs);
        std::string strVersion;
        s >> strVersion;
        if (strVersion != SERIALIZATION_VERSION_STRING) {
            return;
        }
        s >> mapSporksByHash >> mapSporksActive;
    }

    /**
     * Clear is used to clear all in-memory active spork messages. Since spork
     * public and private keys are set in init.cpp, we do not clear them here.
     *
     * This method was introduced along with the spork cache.
     */
    void Clear() EXCLUSIVE_LOCKS_REQUIRED(!cs);

    /**
     * ToString returns the string representation of the SporkManager.
     */
    std::string ToString() const EXCLUSIVE_LOCKS_REQUIRED(!cs);
};

/**
 * CSporkManager is a higher-level class which manages the node's spork
 * messages, rules for which sporks should be considered active/inactive, and
 * processing for certain sporks (e.g. spork 12).
 */
class CSporkManager : public SporkStore
{
private:
    using db_type = CFlatDB<SporkStore>;

private:
    const std::unique_ptr<db_type> m_db;
    const bool m_is_test_chain;
    bool is_valid{false};

    CKeyID sporkPubKeyID GUARDED_BY(cs);
    CKey sporkPrivKey GUARDED_BY(cs);

    /**
     * SporkValueIfActive returns the value of the active spork message for a
     * given Spork ID, if any.
     */
    std::optional<SporkValue> SporkValueIfActive(SporkId nSporkID) const EXCLUSIVE_LOCKS_REQUIRED(cs);

public:
    CSporkManager(const CSporkManager&) = delete;
    CSporkManager& operator=(const CSporkManager&) = delete;
    CSporkManager(const fs::path& data_dir, const MessageStartChars& message_start, bool is_test_chain);
    ~CSporkManager();

    bool LoadCache();

    bool IsValid() const { return is_valid; }

    /**
     * CheckAndRemove is defined to fulfill an interface as part of the on-disk
     * cache used to cache sporks between runs. If sporks that are restored
     * from cache do not have valid signatures when compared against the
     * current spork private keys, they are removed from in-memory storage.
     *
     * This method was introduced along with the spork cache.
     */
    void CheckAndRemove() EXCLUSIVE_LOCKS_REQUIRED(!cs);

    /**
     * IsValidSpork validates the signed time and the spork signature against the
     * spork key. Returns false if the spork is invalid (peer should be punished
     * in that case).
     */
    [[nodiscard]] bool IsValidSpork(const CSporkMessage& spork) const EXCLUSIVE_LOCKS_REQUIRED(!cs);
    /**
     * ProcessSpork adds the spork to local state. Returns true if the spork was new or
     * updated and should be relayed. The spork must have been validated previously
     * via IsValidSpork. `peer_log_suffix` is appended to log lines for
     * cross-referencing with the source peer (e.g. " peer=42").
     */
    [[nodiscard]] bool ProcessSpork(const CSporkMessage& spork, std::string_view peer_log_suffix = {})
        EXCLUSIVE_LOCKS_REQUIRED(!cs);

    /**
     * ActiveSporks returns a snapshot of currently active spork messages.
     * Used by net_processing to answer the 'getsporks' p2p message.
     */
    std::vector<CSporkMessage> ActiveSporks() const EXCLUSIVE_LOCKS_REQUIRED(!cs);

    /**
     * UpdateSpork is used by the spork RPC command to set a new spork value, sign
     * and return the spork message, ready for network relay.
     * It returns nullopt if nothing to relay
     */
    std::optional<CInv> UpdateSpork(SporkId nSporkID, SporkValue nValue) EXCLUSIVE_LOCKS_REQUIRED(!cs);

    /**
     * IsSporkActive returns a bool for time-based sporks, and should be used
     * to determine whether the spork can be considered active or not.
     * On mainnet this always returns true for all sporks (values are hardcoded).
     * For non-timestamp integer sporks, inspect GetSporkValue() instead.
     */
    bool IsSporkActive(SporkId nSporkID) const EXCLUSIVE_LOCKS_REQUIRED(!cs);

    /**
     * GetSporkValue returns the spork value given a Spork ID.
     * On mainnet, values are hardcoded (SPORK_21_QUORUM_ALL_CONNECTED = 1,
     * all others = 0) and dynamic spork messages are ignored. On test chains,
     * if no active spork message has yet been received by the node, it returns
     * the default value from sporkDefs.
     */
    SporkValue GetSporkValue(SporkId nSporkID) const EXCLUSIVE_LOCKS_REQUIRED(!cs);

    /**
     * GetSporkIDByName returns the internal Spork ID given the spork name.
     */
    static SporkId GetSporkIDByName(std::string_view strName);

    /**
     * GetSporkByHash returns a spork message given a hash of the spork message.
     *
     * This is used when a requesting peer sends a MSG_SPORK inventory message with
     * the hash, to quickly lookup and return the full spork message. We maintain a
     * hash-based index of sporks for this reason, and this function is the access
     * point into that index.
     */
    std::optional<CSporkMessage> GetSporkByHash(const uint256& hash) const EXCLUSIVE_LOCKS_REQUIRED(!cs);

    /**
     * SetSporkAddress is used to set the public key ID which will be used to
     * verify spork signatures.
     */
    bool SetSporkAddress(const std::string& strAddress) EXCLUSIVE_LOCKS_REQUIRED(!cs);

    /**
     * SetPrivKey is used to set the spork key to enable setting / signing of
     * spork values.
     *
     * This will return false if the private key does not match the spork
     * address (see SetSporkAddress).
     */
    bool SetPrivKey(const std::string& strPrivKey) EXCLUSIVE_LOCKS_REQUIRED(!cs);
};

#endif // BITCOIN_SPORK_H
