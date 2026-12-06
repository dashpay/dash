// Copyright (c) 2017-2025 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <evo/cbtx.h>

#include <evo/specialtx.h>
#include <llmq/blockprocessor.h>
#include <llmq/commitment.h>
#include <llmq/quorumsman.h>
#include <llmq/utils.h>
#include <util/std23.h>

#include <chain.h>
#include <chainparams.h>
#include <consensus/merkle.h>
#include <consensus/validation.h>
#include <deploymentstatus.h>
#include <node/blockstorage.h>
#include <streams.h>
#include <util/time.h>

#include <algorithm>

bool CheckCbTx(const CCbTx& cbTx, const CBlockIndex* pindexPrev, bool is_v24_active, bool is_adaptive_blocksize_active,
               TxValidationState& state, bool is_bls24_active)
{
    // Version 5 exists where pqai can activate, version 6 where there are quorums on BLS24-509
    if (cbTx.nVersion == CCbTx::Version::INVALID || cbTx.nVersion >= CCbTx::Version::UNKNOWN ||
        (cbTx.nVersion == CCbTx::Version::BLOCK_SIZE_STATE && !CCbTx::BlockSizeFieldsExist()) ||
        (cbTx.nVersion == CCbTx::Version::CLSIG_SCHEME && !bls24::Enabled())) {
        return state.Invalid(TxValidationResult::TX_CONSENSUS, "bad-cbtx-version");
    }

    if (pindexPrev) {
        if (pindexPrev->nHeight + 1 != cbTx.nHeight) {
            return state.Invalid(TxValidationResult::TX_CONSENSUS, "bad-cbtx-height");
        }

        const bool fDIP0008Active{DeploymentActiveAt(*pindexPrev, Params().GetConsensus(), Consensus::DEPLOYMENT_DIP0008)};
        if (fDIP0008Active && cbTx.nVersion < CCbTx::Version::MERKLE_ROOT_QUORUMS) {
            return state.Invalid(TxValidationResult::TX_CONSENSUS, "bad-cbtx-version");
        }

        const bool isV20{DeploymentActiveAfter(pindexPrev, Params().GetConsensus(), Consensus::DEPLOYMENT_V20)};
        if ((isV20 && cbTx.nVersion < CCbTx::Version::CLSIG_AND_BALANCE) || (!isV20 && cbTx.nVersion >= CCbTx::Version::CLSIG_AND_BALANCE)) {
            return state.Invalid(TxValidationResult::TX_CONSENSUS, "bad-cbtx-version");
        }

        // From the activation of pqai2 a coinbase names the scheme of its ChainLock,
        // so that it can carry one of BLS24-509 once those are signed. The version that does has the
        // asset unlock commitment too, whether or not v24 is active: without v24 no block has an
        // unlock the commitment is over, and it is null.
        const bool requires_scheme{is_bls24_active && isV20};
        if (requires_scheme) {
            if (cbTx.nVersion != CCbTx::Version::CLSIG_SCHEME) {
                return state.Invalid(TxValidationResult::TX_CONSENSUS, "bad-cbtx-version");
            }
        } else {
            // The asset unlock commitment extends the version 3 fields, so it is only required once
            // both forks are active (tests may activate v24 on a chain where v20 never activates).
            const bool requires_unlock_root{is_v24_active && isV20};
            if ((requires_unlock_root && cbTx.nVersion < CCbTx::Version::MERKLE_ROOT_ASSETUNLOCKS) ||
                (!requires_unlock_root && cbTx.nVersion >= CCbTx::Version::MERKLE_ROOT_ASSETUNLOCKS) ||
                cbTx.nVersion >= CCbTx::Version::CLSIG_SCHEME) {
                return state.Invalid(TxValidationResult::TX_CONSENSUS, "bad-cbtx-version");
            }
            if (is_adaptive_blocksize_active != (cbTx.nVersion >= CCbTx::Version::BLOCK_SIZE_STATE)) {
                return state.Invalid(TxValidationResult::TX_CONSENSUS, "bad-cbtx-version");
            }
        }
        // Version 6 holds a block-size state where the adaptive rules are in force (CheckBlockSize)
        // and zeros elsewhere
        if (requires_scheme && !is_adaptive_blocksize_active &&
            (cbTx.blockSizeControl != 0 || cbTx.blockSizeBuffer != 0 || cbTx.blockSizeCounted != 0)) {
            return state.Invalid(TxValidationResult::TX_CONSENSUS, "bad-cbtx-blocksize-state");
        }
    }

    // The signature is deserialized lazily and is always basic. Get() resets the wrapper when
    // the bytes are not a basic point, which is what the eager parser did with bytes encoded
    // in the opposite scheme; bytes that decode in neither scheme made it throw, so they
    // are rejected here.
    if (cbTx.bestCLSignature.NativeScheme() == BLSScheme::Bls24) {
        // A proof of BLS24-509 is the encoding of a point of the group or the payload is invalid
        if (!cbTx.bestCLSignature.Get().IsValid()) {
            return state.Invalid(TxValidationResult::TX_CONSENSUS, "bad-cbtx-payload");
        }
    } else if (cbTx.nVersion >= CCbTx::Version::CLSIG_AND_BALANCE) {
        DataStream ss{};
        ss << BLSEncoded(cbTx.bestCLSignature, BLSScheme::Basic);
        if (!cbTx.bestCLSignature.Get().IsValid()) {
            try {
                CBLSSignature sig;
                ss >> sig;
            } catch (const std::ios_base::failure&) {
                return state.Invalid(TxValidationResult::TX_CONSENSUS, "bad-cbtx-payload");
            }
        }
    }

    return true;
}

using llmq::QcHashMap;

auto CalcHashCountFromQCHashes(const QcHashMap& qcHashes)
{
    return std23::ranges::fold_left(qcHashes, size_t{0}, [](size_t s, const auto& p) { return s + p.second.size(); });
}

bool CalcCbTxMerkleRootQuorums(const CBlock& block, const CBlockIndex* pindexPrev,
                               const llmq::CQuorumBlockProcessor& quorum_block_processor, uint256& merkleRootRet,
                               BlockValidationState& state)
{
    static SteadyClock::duration nTimeMined{};
    static SteadyClock::duration nTimeLoop{};
    static SteadyClock::duration nTimeMerkle{};

    const auto nTime1{SteadyClock::now()};

    auto retVal = quorum_block_processor.GetQcHashes(pindexPrev);
    if (!retVal) {
        return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "commitment-not-found");
    }
    // The returned quorums are in reversed order, so the most recent one is at index 0
    auto [qcHashes, qcIndexedHashes] = retVal.value();

    const auto nTime2{SteadyClock::now()}; nTimeMined += nTime2 - nTime1;
    LogPrint(BCLog::BENCHMARK, "            - GetQcHashes: %.2fms [%.2fs]\n", Ticks<MillisecondsDouble>(nTime2 - nTime1), Ticks<SecondsDouble>(nTimeMined));

    // now add the commitments from the current block, which are not returned by GetMinedAndActiveCommitmentsUntilBlock
    // due to the use of pindexPrev (we don't have the tip index here)
    for (size_t i = 1; i < block.vtx.size(); i++) {
        const auto& tx = block.vtx[i];

        if (tx->IsSpecialTxVersion() && tx->nType == TRANSACTION_QUORUM_COMMITMENT) {
            const auto opt_qc = quorum_block_processor.GetCommitmentTxPayload(*tx);
            if (!opt_qc) {
                return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "bad-qc-payload-calc-cbtx-quorummerkleroot");
            }
            if (opt_qc->commitment.IsNull()) {
                // having null commitments is ok but we don't use them here, move to the next tx
                continue;
            }
            const auto& llmq_params_opt = Params().GetLLMQ(opt_qc->commitment.llmqType);
            if (!llmq_params_opt.has_value()) {
                return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "bad-qc-commitment-type-calc-cbtx-quorummerkleroot");
            }
            const auto& llmq_params = llmq_params_opt.value();
            const auto qcHash = ::SerializeHash(opt_qc->commitment);
            if (llmq::IsQuorumRotationEnabled(llmq_params, pindexPrev)) {
                auto& map_indexed_hashes = qcIndexedHashes[opt_qc->commitment.llmqType];
                map_indexed_hashes[opt_qc->commitment.quorumIndex] = qcHash;
            } else {
                auto& vec_hashes = qcHashes[llmq_params.type];
                if (vec_hashes.size() == static_cast<size_t>(llmq_params.signingActiveQuorumCount)) {
                    // we pop the last entry, which is actually the oldest quorum as GetMinedAndActiveCommitmentsUntilBlock
                    // returned quorums in reversed order. This pop and later push can only work ONCE, but we rely on the
                    // fact that a block can only contain a single commitment for one LLMQ type
                    vec_hashes.pop_back();
                }
                vec_hashes.emplace_back(qcHash);
            }
        }
    }

    for (const auto& [llmqType, map_indexed_hashes] : qcIndexedHashes) {
        auto& vec_hashes = qcHashes[llmqType];
        for (const auto& [_, hash] : map_indexed_hashes) {
            vec_hashes.emplace_back(hash);
        }
    }

    std::vector<uint256> vec_hashes_final;
    vec_hashes_final.reserve(CalcHashCountFromQCHashes(qcHashes));

    for (const auto& [llmqType, vec_hashes] : qcHashes) {
        const auto& llmq_params_opt = Params().GetLLMQ(llmqType);
        assert(llmq_params_opt.has_value());
        if (vec_hashes.size() > static_cast<size_t>(llmq_params_opt->signingActiveQuorumCount)) {
            return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "excess-quorums-calc-cbtx-quorummerkleroot");
        }
        // Copy vec_hashes into vec_hashes_final
        std::copy(vec_hashes.begin(), vec_hashes.end(), std::back_inserter(vec_hashes_final));
    }
    std::sort(vec_hashes_final.begin(), vec_hashes_final.end());

    const auto nTime3{SteadyClock::now()}; nTimeLoop += nTime3 - nTime2;
    LogPrint(BCLog::BENCHMARK, "            - Loop: %.2fms [%.2fs]\n", Ticks<MillisecondsDouble>(nTime3 - nTime2), Ticks<SecondsDouble>(nTimeLoop));

    bool mutated = false;
    merkleRootRet = ComputeMerkleRoot(vec_hashes_final, &mutated);

    const auto nTime4{SteadyClock::now()}; nTimeMerkle += nTime4 - nTime3;
    LogPrint(BCLog::BENCHMARK, "            - ComputeMerkleRoot: %.2fms [%.2fs]\n", Ticks<MillisecondsDouble>(nTime4 - nTime3), Ticks<SecondsDouble>(nTimeMerkle));

    if (mutated) {
        return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "mutated-calc-cbtx-quorummerkleroot");
    }

    return true;
}

uint64_t CalcBlockSizeCounted(const CBlock& block)
{
    uint64_t counted{0};
    for (size_t i{1}; i < block.vtx.size(); ++i) {
        counted += GetTransactionVirtualSize(*block.vtx[i]);
    }
    return counted;
}

uint256 CalcCbTxMerkleRootAssetUnlocks(const CBlock& block)
{
    // Instance hashes cover the quorum signing info that the txids of these transactions - and
    // therefore the block's merkle root - exclude. Two instances of one withdrawal share a txid,
    // so duplicate leaves imply a duplicate transaction, which the block merkle-root check
    // (CheckMerkleRoot, run before this) already rejects; no mutated check is needed here.
    std::vector<uint256> instance_hashes;
    for (const auto& tx : block.vtx) {
        // The miner calls this while the coinbase slot is still an empty placeholder
        if (tx && IsAssetUnlockWithStableTxid(*tx)) {
            instance_hashes.push_back(tx->GetInstanceHash());
        }
    }
    return ComputeMerkleRoot(std::move(instance_hashes));
}

std::string CCbTx::ToString() const
{
    std::string str{strprintf("CCbTx(nVersion=%d, nHeight=%d, merkleRootMNList=%s, merkleRootQuorums=%s, bestCLHeightDiff=%d, bestCLSig=%s, creditPoolBalance=%d.%08d, merkleRootAssetUnlocks=%s",
        static_cast<uint16_t>(nVersion), nHeight, merkleRootMNList.ToString(), merkleRootQuorums.ToString(), bestCLHeightDiff, bestCLSignature.ToString(),
        creditPoolBalance / COIN, creditPoolBalance % COIN, merkleRootAssetUnlocks.ToString())};
    if (nVersion >= Version::BLOCK_SIZE_STATE && BlockSizeFieldsExist()) {
        str += strprintf(", blockSizeControl=%d, blockSizeBuffer=%d, blockSizeCounted=%d", blockSizeControl,
                         blockSizeBuffer, blockSizeCounted);
    }
    return str + ")";
}

std::optional<CCbTx> DecodeCbTxPayload(const CTransaction& tx)
{
    if (!tx.IsCoinBase()) return std::nullopt;
    return GetTxPayload<CCbTx>(tx, /*assert_type=*/false);
}

std::optional<std::pair<CBLSSignature, uint32_t>> GetNonNullCoinbaseChainlock(const node::BlockManager& blockman, const CBlockIndex* pindex)
{
    if (pindex == nullptr) {
        return std::nullopt;
    }

    // There's no CL in CbTx before v20 activation
    if (!DeploymentActiveAt(*pindex, Params().GetConsensus(), Consensus::DEPLOYMENT_V20)) {
        return std::nullopt;
    }

    CBlock block;
    if (!blockman.ReadBlockFromDisk(block, *pindex)) {
        return std::nullopt;
    }

    return GetNonNullCoinbaseChainlock(block, pindex->nHeight);
}

std::optional<std::pair<CBLSSignature, uint32_t>> GetNonNullCoinbaseChainlock(const CBlock& block, int32_t height)
{
    if (block.vtx.empty() || !block.vtx[0]->IsCoinBase() || block.vtx[0]->nType != TRANSACTION_COINBASE) {
        return std::nullopt;
    }
    const auto payload = GetTxPayload<CCbTx>(*block.vtx[0]);
    if (!payload || payload->nVersion < CCbTx::Version::CLSIG_AND_BALANCE || payload->nHeight != height ||
        !payload->bestCLSignature.Get().IsValid() || payload->bestCLHeightDiff >= static_cast<uint32_t>(height)) {
        return std::nullopt;
    }
    return std::make_pair(payload->bestCLSignature.Get(), payload->bestCLHeightDiff);
}
