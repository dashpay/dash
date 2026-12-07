// Copyright (c) 2018-2025 The Dash Core developers
// Distributed under the MIT/X11 software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef DASH_CRYPTO_BLS_BATCHVERIFIER_H
#define DASH_CRYPTO_BLS_BATCHVERIFIER_H

#include <bls/bls.h>
#include <random.h>

#include <algorithm>
#include <array>
#include <map>
#include <vector>

//! A secret random nonzero scalar of numBytes bytes (at most 16, so well below the group order). Weighting each
//! signature and its public key by one makes errors in several signatures unable to cancel out in an aggregate.
inline CBLSSecretKey MakeBatchVerificationWeight(FastRandomContext& rng, size_t numBytes = 16)
{
    assert(numBytes > 0 && numBytes <= 16);
    std::array<uint8_t, BLS_CURVE_SECKEY_SIZE> bytes{};
    do {
        const uint256 rand{rng.rand256()};
        std::copy(rand.begin(), rand.begin() + numBytes, bytes.end() - numBytes);
    } while (std::all_of(bytes.begin(), bytes.end(), [](uint8_t b) { return b == 0; }));
    return CBLSSecretKey{bytes};
}

template<typename SourceId, typename MessageId>
class CBLSBatchVerifier
{
private:
    struct Message {
        MessageId msgId;
        uint256 msgHash;
        CBLSSignature sig;
        CBLSPublicKey pubKey;
        //! Random 128-bit weight generated lazily when verifying multi-message batches
        CBLSSecretKey weight;
        //! Lazily populated weighted copies used only by VerifyBatchSecure
        CBLSSignature weightedSig;
        CBLSPublicKey weightedPubKey;
    };

    using MessageMap = std::map<MessageId, Message>;
    using MessageMapIterator = typename MessageMap::iterator;
    using MessagesBySourceMap = std::map<SourceId, std::vector<MessageMapIterator>>;

    bool secureVerification;
    bool perMessageFallback;
    size_t subBatchSize;

    MessageMap messages;
    MessagesBySourceMap messagesBySource;

    FastRandomContext rng;

public:
    std::set<SourceId> badSources;
    std::set<MessageId> badMessages;

public:
    CBLSBatchVerifier(bool _secureVerification, bool _perMessageFallback, size_t _subBatchSize = 0) :
            secureVerification(_secureVerification),
            perMessageFallback(_perMessageFallback),
            subBatchSize(_subBatchSize)
    {
    }

    void PushMessage(const SourceId& sourceId, const MessageId& msgId, const uint256& msgHash, const CBLSSignature& sig, const CBLSPublicKey& pubKey)
    {
        assert(sig.IsValid() && pubKey.IsValid());

        auto [it, inserted] = messages.emplace(msgId, Message{msgId, msgHash, sig, pubKey, {}, {}, {}});
        messagesBySource[sourceId].emplace_back(it);

        if (subBatchSize != 0 && messages.size() >= subBatchSize) {
            Verify();
            ClearMessages();
        }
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
        std::map<uint256, std::vector<MessageMapIterator>> byMessageHash;

        for (auto it = messages.begin(); it != messages.end(); ++it) {
            byMessageHash[it->second.msgHash].emplace_back(it);
        }

        if (VerifyBatch(byMessageHash)) {
            // full batch is valid
            return;
        }

        // revert to per-source verification
        for (const auto& [from, message_map] : messagesBySource) {
            bool batchValid = false;

            // no need to verify it again if there was just one source
            if (messagesBySource.size() != 1) {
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

private:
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
        std::vector<const CBLSSecretKey*> weights;
        std::set<MessageId> dups;

        sigs.reserve(messages.size());
        pubKeys.reserve(messages.size());
        msgHashes.reserve(messages.size());
        weights.reserve(messages.size());

        for (const auto& [msgHash, vec_message_it] : byMessageHash) {
            for (const auto& msgIt : vec_message_it) {
                auto& msg = msgIt->second;

                if (!dups.emplace(msg.msgId).second) {
                    continue;
                }

                sigs.push_back(&msg.sig);
                pubKeys.push_back(&msg.pubKey);
                msgHashes.push_back(&msg.msgHash);
                weights.push_back(&msg.weight);
            }
        }

        if (sigs.empty()) {
            return true;
        }
        if (sigs.size() == 1) {
            return sigs[0]->VerifyInsecure(*pubKeys[0], *msgHashes[0]);
        }

        for (const auto& [_, vec_message_it] : byMessageHash) {
            for (const auto& msgIt : vec_message_it) {
                if (!msgIt->second.weight.IsValid()) {
                    msgIt->second.weight = MakeBatchVerificationWeight(rng);
                }
            }
        }

        return CBLSSignature::VerifyInsecureWeightedBatch(sigs, pubKeys, msgHashes, weights, /*weight_nbits=*/128);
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
        std::vector<CBLSSignature> sigsToAggregate;
        std::vector<uint256> msgHashes;
        std::vector<CBLSPublicKey> pubKeys;
        std::set<MessageId> dups;

        msgHashes.reserve(messages.size());
        pubKeys.reserve(messages.size());
        sigsToAggregate.reserve(messages.size());

        std::vector<MessageMapIterator> selected;
        selected.reserve(byMessageHash.size());

        for (auto it = byMessageHash.begin(); it != byMessageHash.end(); ) {
            auto& messageIts = it->second;
            auto msgIt = messageIts.back();

            if (dups.emplace(msgIt->second.msgId).second) {
                selected.push_back(msgIt);
            }

            messageIts.pop_back();
            if (messageIts.empty()) {
                it = byMessageHash.erase(it);
            } else {
                ++it;
            }
        }

        assert(!selected.empty());
        if (selected.size() == 1) {
            const auto& msg = selected[0]->second;
            return msg.sig.VerifyInsecure(msg.pubKey, msg.msgHash);
        }

        for (const auto& msgIt : selected) {
            auto& msg = msgIt->second;
            if (!msg.weightedSig.IsValid()) {
                if (!msg.weight.IsValid()) {
                    msg.weight = MakeBatchVerificationWeight(rng);
                }
                msg.weightedSig = msg.sig;
                msg.weightedPubKey = msg.pubKey;
                msg.weightedSig.MulInsecure(msg.weight, /*nbits=*/128);
                msg.weightedPubKey.MulInsecure(msg.weight, /*nbits=*/128);
            }
            msgHashes.emplace_back(msg.msgHash);
            pubKeys.emplace_back(msg.weightedPubKey);
            sigsToAggregate.push_back(msg.weightedSig);
        }

        CBLSSignature aggSig = CBLSSignature::AggregateInsecure(sigsToAggregate);
        return aggSig.VerifyInsecureAggregated(pubKeys, msgHashes);
    }
};

#endif //DASH_CRYPTO_BLS_BATCHVERIFIER_H
