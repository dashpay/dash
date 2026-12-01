// Copyright (c) 2018-2026 The Dash Core developers
// Distributed under the MIT/X11 software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_LLMQ_CONTEXT_H
#define BITCOIN_LLMQ_CONTEXT_H

#include <cstdint>
#include <memory>

class CBLSWorker;
template <typename T>
class CCheckQueue;
class ChainstateManager;
class PeerManager;

namespace llmq {
class CSigningManager;
namespace utils {
struct BlsCheck;
} // namespace utils
} // namespace llmq
namespace util {
struct DbWrapperParams;
} // namespace util

struct LLMQContext {
public:
    LLMQContext() = delete;
    LLMQContext(const LLMQContext&) = delete;
    LLMQContext& operator=(const LLMQContext&) = delete;
    explicit LLMQContext(const ChainstateManager& chainman, const util::DbWrapperParams& db_params,
                         int8_t bls_threads, int16_t worker_count, int64_t max_recsigs_age);
    ~LLMQContext();

    /** Guaranteed if LLMQContext is initialized then all members are valid too
     *
     *  Please note, that members here should not be re-ordered without careful consideration,
     *  because initialization some of them requires other member initialized.
     */
    const std::shared_ptr<CBLSWorker> bls_worker;
    //! Checks the BLS signatures of the quorum commitments every chainstate connects.
    const std::unique_ptr<CCheckQueue<llmq::utils::BlsCheck>> bls_check_queue;
    const std::unique_ptr<llmq::CSigningManager> sigman;
};

#endif // BITCOIN_LLMQ_CONTEXT_H
