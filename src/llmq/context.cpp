// Copyright (c) 2018-2026 The Dash Core developers
// Distributed under the MIT/X11 software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <llmq/context.h>

#include <llmq/signing.h>

#include <string>

LLMQContext::LLMQContext(const ChainstateManager& chainman, const util::DbWrapperParams& db_params,
                         int64_t max_recsigs_age) :
    sigman{std::make_unique<llmq::CSigningManager>(chainman, db_params, max_recsigs_age)}
{
}

LLMQContext::~LLMQContext() = default;
