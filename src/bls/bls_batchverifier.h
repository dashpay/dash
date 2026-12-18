// Copyright (c) 2018-2025 The Dash Core developers
// Distributed under the MIT/X11 software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef DASH_CRYPTO_BLS_BATCHVERIFIER_H
#define DASH_CRYPTO_BLS_BATCHVERIFIER_H

#include <bls/bls.h>
#include <random.h>
#include <span.h>
#include <uint256.h>

#include <assert.h>
#include <initializer_list>
#include <map>
#include <set>
#include <stddef.h>
#include <vector>

#ifndef BUILD_BITCOIN_INTERNAL
//! Whether every signature is the one of its public key for its message hash, checked as a single weighted
//! batch. The signatures and the keys must be valid. Only for keys known to be owned: a rogue key is not detected.
inline bool VerifyWeightedBatchInsecure(Span<const CBLSSignature> sigs, Span<const CBLSPublicKey> pubKeys,
                                        Span<const uint256> msgHashes, FastRandomContext& rng)
{
    assert(!sigs.empty() && sigs.size() == pubKeys.size() && sigs.size() == msgHashes.size());
    const size_t n{sigs.size()};
    std::vector<const CBLSSignature*> sig_ptrs;
    std::vector<const CBLSPublicKey*> pk_ptrs;
    std::vector<const uint256*> hash_ptrs;
    sig_ptrs.reserve(n);
    pk_ptrs.reserve(n);
    hash_ptrs.reserve(n);
    for (size_t i = 0; i < n; ++i) {
        sig_ptrs.push_back(&sigs[i]);
        pk_ptrs.push_back(&pubKeys[i]);
        hash_ptrs.push_back(&msgHashes[i]);
    }
    return CBLSSignature::VerifyInsecureBatch(sig_ptrs, pk_ptrs, hash_ptrs, rng);
}

template<typename SourceId, typename MessageId>
class CBLSBatchVerifier
{
private:
    struct Message {
        MessageId msgId{};
        uint256 msgHash;
        CBLSSignature sig;
        CBLSPublicKey pubKey;
    };

    using MessageMap = std::map<MessageId, Message>;
    using MessageMapIterator = typename MessageMap::iterator;
    using MessagesBySourceMap = std::map<SourceId, std::vector<MessageMapIterator>>;

    bool secureVerification;
    bool perMessageFallback;

    MessageMap messages;
    MessagesBySourceMap messagesBySource;

    FastRandomContext rng;

public:
    std::set<SourceId> badSources;
    std::set<MessageId> badMessages;

public:
    CBLSBatchVerifier(bool _secureVerification, bool _perMessageFallback) :
            secureVerification(_secureVerification),
            perMessageFallback(_perMessageFallback)
    {
    }

    void PushMessage(const SourceId& sourceId, const MessageId& msgId, const uint256& msgHash, const CBLSSignature& sig, const CBLSPublicKey& pubKey)
    {
        assert(sig.IsValid() && pubKey.IsValid());

        auto [it, inserted] = messages.emplace(msgId, Message{msgId, msgHash, sig, pubKey});
        messagesBySource[sourceId].emplace_back(it);
    }

    void ClearMessages()
    {
        messages.clear();
        messagesBySource.clear();
    }

    size_t GetUniqueSourceCount() const
    {
        return messagesBySource.size();
    }

    void Verify()
    {
        // Signatures of the two curves cannot be summed: the messages of each curve are a batch of
        // their own, so that a source whose messages are of both is judged for each on its merits
        for (const bool bls24 : {false, true}) {
            VerifyCurve(bls24);
        }
    }

private:
    void VerifyCurve(const bool bls24)
    {
        std::map<uint256, std::vector<MessageMapIterator>> byMessageHash;

        for (auto it = messages.begin(); it != messages.end(); ++it) {
            if (it->second.sig.IsBls24() != bls24) continue;
            byMessageHash[it->second.msgHash].emplace_back(it);
        }

        if (VerifyBatch(byMessageHash)) {
            // full batch is valid
            return;
        }

        std::map<SourceId, std::vector<MessageMapIterator>> sources;
        for (const auto& [from, source_messages] : messagesBySource) {
            for (const auto& msgIt : source_messages) {
                if (msgIt->second.sig.IsBls24() == bls24) sources[from].emplace_back(msgIt);
            }
        }

        // revert to per-source verification
        for (const auto& [from, message_map] : sources) {
            bool batchValid = false;

            // no need to verify it again if there was just one source
            if (sources.size() != 1) {
                byMessageHash.clear();
                for (auto it = message_map.begin(); it != message_map.end(); ++it) {
                    byMessageHash[(*it)->second.msgHash].emplace_back(*it);
                }
                batchValid = VerifyBatch(byMessageHash);
            }
            if (!batchValid) {
                badSources.emplace(from);

                if (perMessageFallback) {
                    // revert to per-message verification
                    if (message_map.size() == 1) {
                        // no need to re-verify a single message
                        badMessages.emplace(message_map[0]->second.msgId);
                    } else {
                        for (const auto& msgIt : message_map) {
                            if (badMessages.count(msgIt->first)) {
                                // same message might be invalid from different source, so no need to re-verify it
                                continue;
                            }

                            const auto& msg = msgIt->second;
                            if (!msg.sig.VerifyInsecure(msg.pubKey, msg.msgHash)) {
                                badMessages.emplace(msg.msgId);
                            }
                        }
                    }
                }
            }
        }
    }

    // All Verify methods take ownership of the passed byMessageHash map and thus might modify the map. This is to avoid
    // unnecessary copies

    bool VerifyBatch(std::map<uint256, std::vector<MessageMapIterator>>& byMessageHash)
    {
        if (secureVerification) {
            return VerifyBatchSecure(byMessageHash);
        } else {
            return VerifyBatchInsecure(byMessageHash);
        }
    }

    bool VerifyBatchInsecure(const std::map<uint256, std::vector<MessageMapIterator>>& byMessageHash)
    {
        std::vector<const CBLSSignature*> sigs;
        std::vector<const CBLSPublicKey*> pubKeys;
        std::vector<const uint256*> msgHashes;
        std::set<MessageId> dups;

        sigs.reserve(messages.size());
        pubKeys.reserve(messages.size());
        msgHashes.reserve(messages.size());

        for (const auto& [msgHash, vec_message_it] : byMessageHash) {
            for (const auto& msgIt : vec_message_it) {
                const auto& msg = msgIt->second;

                if (!dups.emplace(msg.msgId).second) {
                    continue;
                }

                sigs.push_back(&msg.sig);
                pubKeys.push_back(&msg.pubKey);
                msgHashes.push_back(&msg.msgHash);
            }
        }

        return CBLSSignature::VerifyInsecureBatch(sigs, pubKeys, msgHashes, rng);
    }

    bool VerifyBatchSecure(std::map<uint256, std::vector<MessageMapIterator>>& byMessageHash)
    {
        // Loop until the byMessageHash map is empty, which means that all messages were verified
        // The secure form of verification will only aggregate one message for the same message hash, even if multiple
        // exist (signed with different keys). This avoids the rogue public key attack.
        // This is slower than the insecure form as it requires more pairings
        while (!byMessageHash.empty()) {
            if (!VerifyBatchSecureStep(byMessageHash)) {
                return false;
            }
        }
        return true;
    }

    bool VerifyBatchSecureStep(std::map<uint256, std::vector<MessageMapIterator>>& byMessageHash)
    {
        std::vector<const CBLSSignature*> sigs;
        std::vector<const CBLSPublicKey*> pubKeys;
        std::vector<const uint256*> msgHashes;
        std::set<MessageId> dups;

        sigs.reserve(byMessageHash.size());
        pubKeys.reserve(byMessageHash.size());
        msgHashes.reserve(byMessageHash.size());

        for (auto it = byMessageHash.begin(); it != byMessageHash.end(); ) {
            auto& messageIts = it->second;
            const auto& msg = messageIts.back()->second;

            if (dups.emplace(msg.msgId).second) {
                sigs.push_back(&msg.sig);
                pubKeys.push_back(&msg.pubKey);
                msgHashes.push_back(&msg.msgHash);
            }

            messageIts.pop_back();
            if (messageIts.empty()) {
                it = byMessageHash.erase(it);
            } else {
                ++it;
            }
        }

        assert(!sigs.empty());
        return CBLSSignature::VerifyInsecureBatch(sigs, pubKeys, msgHashes, rng);
    }
};
#endif

#endif //DASH_CRYPTO_BLS_BATCHVERIFIER_H
