// Copyright (c) 2018-2026 The Dash Core developers
// Distributed under the MIT/X11 software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <llmq/context.h>

#include <bls/bls_worker.h>
#include <checkqueue.h>
#include <llmq/signing.h>
#include <llmq/utils.h>
#include <logging.h>

#include <string>

LLMQContext::LLMQContext(const ChainstateManager& chainman, const util::DbWrapperParams& db_params,
                         int8_t bls_threads, int16_t worker_count, int64_t max_recsigs_age) :
    bls_worker{std::make_shared<CBLSWorker>()},
    bls_check_queue{std::make_unique<CCheckQueue<llmq::utils::BlsCheck>>(/*batch_size=*/4, bls_threads)},
    sigman{std::make_unique<llmq::CSigningManager>(chainman, db_params, max_recsigs_age)}
{
    LogPrintf("BLS verification uses %d additional threads\n", bls_threads);
    // Have to start it early to let VerifyDB check ChainLock signatures in coinbase
    bls_worker->Start(worker_count);
}

LLMQContext::~LLMQContext()
{
    bls_worker->Stop();
}
