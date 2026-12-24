// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_LLMQ_BLSCHECK_H
#define BITCOIN_LLMQ_BLSCHECK_H

#include <bls/bls.h>
#include <bls/scheme.h>
#include <uint256.h>

#include <string>
#include <vector>

namespace llmq {
namespace utils {
//! A BLS signature check of a quorum commitment, run by a CCheckQueue
struct BlsCheck {
    CBLSSignature m_sig;
    std::vector<CBLSPublicKey> m_pubkeys;
    uint256 m_msg_hash;
    std::string m_id_string;
    BLSScheme m_scheme{BLSScheme::Basic};
    bool m_secure_aggregate{false};

public:
    BlsCheck();
    BlsCheck(CBLSSignature sig, std::vector<CBLSPublicKey> pubkeys, uint256 msg_hash, std::string id_string,
             BLSScheme scheme, bool secure_aggregate = false);
    ~BlsCheck();

    bool operator()();
    void swap(BlsCheck& obj) noexcept;
};
} // namespace utils
} // namespace llmq

#endif // BITCOIN_LLMQ_BLSCHECK_H
