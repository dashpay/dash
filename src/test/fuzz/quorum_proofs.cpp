// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <bls/bls.h>
#include <chainlock/clsig.h>
#include <chainparams.h>
#include <consensus/amount.h>
#include <consensus/merkle.h>
#include <evo/cbtx.h>
#include <evo/specialtx.h>
#include <hash.h>
#include <llmq/commitment.h>
#include <llmq/params.h>
#include <llmq/quorumproofdata.h>
#include <llmq/quorumproofs.h>
#include <llmq/signhash.h>
#include <primitives/block.h>
#include <primitives/transaction.h>
#include <script/script.h>
#include <span.h>
#include <streams.h>
#include <test/fuzz/FuzzedDataProvider.h>
#include <test/fuzz/fuzz.h>
#include <test/fuzz/util.h>
#include <test/fuzz/util_dash.h>
#include <uint256.h>
#include <univalue.h>
#include <util/chaintype.h>

#include <cassert>
#include <cstdint>
#include <exception>
#include <functional>
#include <stddef.h>
#include <stdexcept>
#include <utility>
#include <vector>

namespace {

void initialize_quorum_proofs() { SelectParams(ChainType::REGTEST); }

std::vector<unsigned char> SerializeCommitment(const llmq::CFinalCommitment& qc)
{
    DataStream ds{};
    ds << qc;
    return {UCharCast(ds.data()), UCharCast(ds.data()) + ds.size()};
}

llmq::CFinalCommitment MakeValidCommitment(Consensus::LLMQType kind, uint64_t tag, CBLSSecretKey& sk_out)
{
    sk_out = MakeDeterministicBLSSecretKey(tag);
    llmq::CFinalCommitment qc;
    qc.nVersion = llmq::CFinalCommitment::BASIC_BLS_NON_INDEXED_QUORUM_VERSION;
    qc.llmqType = kind;
    qc.quorumHash = HashFromTag(tag ^ 0x55555555ULL);
    qc.quorumIndex = 0;
    const size_t qsize = (kind == Consensus::LLMQType::LLMQ_400_60) ? 400 : 50;
    qc.signers.assign(qsize, true);
    qc.validMembers.assign(qsize, true);
    qc.quorumPublicKey = sk_out.GetPublicKey();
    qc.quorumVvecHash = HashFromTag(tag ^ 0x66666666ULL);
    qc.quorumSig = sk_out.Sign(qc.quorumHash);
    qc.membersSig = sk_out.Sign(qc.quorumVvecHash);
    return qc;
}

llmq::ProofCertificate SignCertificate(const llmq::CFinalCommitment& signer, const CBLSSecretKey& sk, uint32_t height,
                                       const CBlockHeader& header, Consensus::LLMQType kind)
{
    llmq::ProofCertificate cert;
    cert.height = height;
    cert.header = header;
    llmq::SignHash sh{kind, signer.quorumHash, chainlock::GenSigRequestId(static_cast<int32_t>(height)), header.GetHash()};
    cert.signature = sk.Sign(sh.Get());
    return cert;
}

} // namespace

FUZZ_TARGET(quorum_proof_chain_decode, .init = initialize_quorum_proofs)
{
    const std::vector<unsigned char> raw(buffer.begin(), buffer.end());
    llmq::QuorumProofChain decoded;
    try {
        decoded = llmq::QuorumProofChain::Decode(raw);
    } catch (const std::exception&) {
        return;
    }

    // Once raw decode succeeds, Encode() -> Decode() roundtrip must never throw or diverge
    const auto reencoded = decoded.Encode();
    const llmq::QuorumProofChain decoded2 = llmq::QuorumProofChain::Decode(reencoded);
    assert(decoded2.Encode() == reencoded);

    // Exercise Verify against decoded.anchor; if Verify succeeds, JSON roundtrip must succeed uncaught
    llmq::ProofState verified;
    try {
        verified = decoded.Verify(decoded.anchor);
    } catch (const std::runtime_error&) {
        return;
    }
    const UniValue j = verified.ToJson();
    const auto from_j = llmq::ProofState::FromJson(j);
    assert(from_j == verified);
}

FUZZ_TARGET(quorum_proof_chain_structured, .init = initialize_quorum_proofs)
{
    FuzzedDataProvider fuzzed_data_provider(buffer.data(), buffer.size());

    const uint8_t network = fuzzed_data_provider.ConsumeBool() ? 1
                                                               : 0; // 1 = testnet (LLMQ_50_60), 0 = mainnet (LLMQ_400_60)
    const Consensus::LLMQType kind = (network == 0) ? Consensus::LLMQType::LLMQ_400_60 : Consensus::LLMQType::LLMQ_50_60;
    const uint32_t min_height = (network == 0) ? 1987776U : 905100U;

    // 1. Build a valid seed commitment and anchor ProofState
    CBLSSecretKey cur_sk;
    llmq::CFinalCommitment cur_qc = MakeValidCommitment(kind,
                                                        fuzzed_data_provider.ConsumeIntegralInRange<uint64_t>(1, 100),
                                                        cur_sk);
    const auto seed_bytes = SerializeCommitment(cur_qc);

    const size_t num_quorum_leaves = fuzzed_data_provider.ConsumeIntegralInRange<size_t>(1, 4);
    const uint32_t seed_idx = fuzzed_data_provider.ConsumeIntegralInRange<uint32_t>(0, num_quorum_leaves - 1);
    std::vector<uint256> q_leaves(num_quorum_leaves);
    for (size_t i = 0; i < num_quorum_leaves; ++i) {
        q_leaves[i] = (i == seed_idx) ? Hash(seed_bytes) : HashFromTag(7000ULL + i);
    }

    llmq::QuorumProofChain chain;
    chain.anchor.network = network;
    chain.anchor.height = min_height + fuzzed_data_provider.ConsumeIntegralInRange<uint32_t>(0, 10000);
    chain.anchor.blockHash = HashFromTag(8000ULL);
    chain.anchor.masternodeRoot = HashFromTag(8001ULL);
    chain.anchor.quorumRoot = ComputeMerkleRoot(q_leaves);
    chain.seed = seed_bytes;
    chain.seedPath = llmq::ProofMerklePath::Build(q_leaves, seed_idx);

    uint32_t cur_height = chain.anchor.height;
    const size_t num_links = fuzzed_data_provider.ConsumeIntegralInRange<size_t>(0, 2);

    // 2. Build valid cryptographic links (mining tx + ancestor headers + BLS-signed ChainLock certificate)
    for (size_t l = 0; l < num_links; ++l) {
        const size_t num_ancestors = fuzzed_data_provider.ConsumeIntegralInRange<size_t>(0, 3);
        const uint32_t mining_height = cur_height + 1 + fuzzed_data_provider.ConsumeIntegralInRange<uint32_t>(0, 10);
        const uint32_t cert_height = mining_height + static_cast<uint32_t>(num_ancestors);

        CBLSSecretKey next_sk;
        llmq::CFinalCommitment next_qc = MakeValidCommitment(
            kind, 200ULL + l * 17 + fuzzed_data_provider.ConsumeIntegralInRange<uint64_t>(0, 15), next_sk);

        CMutableTransaction cb_tx;
        cb_tx.vin.resize(1);
        cb_tx.vin[0].scriptSig = CScript() << mining_height;
        cb_tx.vout.emplace_back(500 * COIN, CScript() << OP_TRUE);

        CMutableTransaction qc_tx;
        qc_tx.nVersion = 3;
        qc_tx.nType = TRANSACTION_QUORUM_COMMITMENT;
        llmq::CFinalCommitmentTxPayload qc_payload;
        qc_payload.nVersion = 1;
        qc_payload.nHeight = mining_height;
        qc_payload.commitment = next_qc;
        SetTxPayload(qc_tx, qc_payload);

        CBlock mining_block;
        mining_block.nVersion = 4;
        mining_block.hashPrevBlock = HashFromTag(9000ULL + l);
        mining_block.nTime = 1700000000 + mining_height;
        mining_block.vtx.push_back(MakeTransactionRef(std::move(cb_tx)));
        mining_block.vtx.push_back(MakeTransactionRef(std::move(qc_tx)));
        mining_block.hashMerkleRoot = BlockMerkleRoot(mining_block);

        llmq::ProofLink link;
        link.mining = llmq::ProofTransaction::Build(mining_block, 1);

        CBlockHeader prev_hdr = mining_block.GetBlockHeader();
        if (num_ancestors > 0) {
            link.ancestors.push_back(prev_hdr);
            for (size_t a = 1; a < num_ancestors; ++a) {
                CBlockHeader h;
                h.nVersion = 4;
                h.hashPrevBlock = prev_hdr.GetHash();
                h.nTime = prev_hdr.nTime + 150;
                link.ancestors.push_back(h);
                prev_hdr = h;
            }
            CBlockHeader cert_hdr;
            cert_hdr.nVersion = 4;
            cert_hdr.hashPrevBlock = prev_hdr.GetHash();
            cert_hdr.nTime = prev_hdr.nTime + 150;
            link.certificate = SignCertificate(cur_qc, cur_sk, cert_height, cert_hdr, kind);
        } else {
            link.certificate = SignCertificate(cur_qc, cur_sk, cert_height, prev_hdr, kind);
        }

        chain.links.push_back(std::move(link));
        cur_qc = std::move(next_qc);
        cur_sk = std::move(next_sk);
        cur_height = cert_height;
    }

    // 3. Build valid target block + coinbase CCbTx v3 + BLS-signed target certificate
    const uint32_t target_height = cur_height + 1 + fuzzed_data_provider.ConsumeIntegralInRange<uint32_t>(0, 10);
    const std::vector<unsigned char> proj_leaf = {'d', 'a', 's', 'h', '_', 'p', 'r', 'o', 'j'};
    const std::vector<uint256> target_q_leaves = {Hash(proj_leaf), HashFromTag(30003ULL)};
    const uint256 expected_mn_root = HashFromTag(30001ULL);
    const uint256 expected_quorum_root = ComputeMerkleRoot(target_q_leaves);

    CMutableTransaction target_cb;
    target_cb.nVersion = 3;
    target_cb.nType = TRANSACTION_COINBASE;
    target_cb.vin.resize(1);
    target_cb.vin[0].scriptSig = CScript() << target_height;
    target_cb.vout.emplace_back(500 * COIN, CScript() << OP_TRUE);
    CCbTx cb_payload;
    cb_payload.nVersion = CCbTx::Version::CLSIG_AND_BALANCE;
    cb_payload.nHeight = target_height;
    cb_payload.merkleRootMNList = expected_mn_root;
    cb_payload.merkleRootQuorums = expected_quorum_root;
    SetTxPayload(target_cb, cb_payload);

    CBlock target_block;
    target_block.nVersion = 4;
    target_block.hashPrevBlock = HashFromTag(30000ULL);
    target_block.nTime = 1700000000 + target_height;
    target_block.vtx.push_back(MakeTransactionRef(std::move(target_cb)));
    target_block.hashMerkleRoot = BlockMerkleRoot(target_block);

    chain.target = SignCertificate(cur_qc, cur_sk, target_height, target_block.GetBlockHeader(), kind);
    chain.coinbase = llmq::ProofTransaction::Build(target_block, 0);

    // 4. Verify the clean chain succeeds and roundtrips through Encode/Decode + EncodeBootstrap
    const auto encoded = chain.Encode();
    const auto decoded = llmq::QuorumProofChain::Decode(encoded);
    const llmq::ProofState verified = decoded.Verify(chain.anchor);
    assert(verified.network == network);
    assert(verified.height == target_height);
    assert(verified.blockHash == target_block.GetHash());
    assert(verified.masternodeRoot == expected_mn_root);
    assert(verified.quorumRoot == expected_quorum_root);

    llmq::ProofProjection projection;
    projection.kind = 0; // quorum projection
    projection.leaf = proj_leaf;
    projection.path = llmq::ProofMerklePath::Build(target_q_leaves, 0);
    const auto bootstrap = llmq::EncodeBootstrap(decoded, verified, {projection});
    {
        DataStream bs{bootstrap};
        uint32_t proof_len{0};
        bs >> proof_len;
        assert(proof_len == encoded.size());
        std::vector<unsigned char> proof_bytes(proof_len);
        bs.read(AsWritableBytes(Span{proof_bytes}));
        assert(proof_bytes == encoded);
        uint8_t proj_count{0};
        uint8_t proj_kind{255};
        uint32_t leaf_len{0};
        bs >> proj_count >> proj_kind >> leaf_len;
        assert(proj_count == 1);
        assert(proj_kind == projection.kind);
        assert(leaf_len == proj_leaf.size());
        std::vector<unsigned char> read_leaf(leaf_len);
        bs.read(AsWritableBytes(Span{read_leaf}));
        assert(read_leaf == proj_leaf);
    }

    // 5. Apply a fuzzer-chosen targeted mutation and verify Verify() rejects it (never crashes)
    llmq::QuorumProofChain mutated = decoded;
    bool expect_reject{true};
    switch (fuzzed_data_provider.ConsumeIntegralInRange<int>(0, 10)) {
    case 0:
        mutated.anchor.height -= 1;
        break;
    case 1:
        mutated.anchor.network = fuzzed_data_provider.ConsumeIntegralInRange<uint8_t>(2, 255);
        break;
    case 2:
        if (!mutated.seed.empty()) mutated.seed[0] ^= 0xff;
        break;
    case 3:
        mutated.seedPath.index ^= 1;
        break;
    case 4:
        mutated.target.height = cur_height; // not strictly increasing
        break;
    case 5:
        mutated.target.header.nNonce ^= 1; // breaks BLS signature + coinbase Merkle inclusion
        break;
    case 6:
        if (!mutated.coinbase.transaction.empty()) mutated.coinbase.transaction.back() ^= 1;
        break;
    case 7:
        mutated.coinbase.path.index = 1; // coinbase must be at index 0
        break;
    case 8:
        if (!mutated.links.empty()) {
            mutated.links[0].certificate.height = chain.anchor.height;
        } else {
            expect_reject = false;
        }
        break;
    case 9:
        if (!mutated.links.empty() && !mutated.links[0].ancestors.empty()) {
            mutated.links[0].ancestors[0].nNonce ^= 1;
        } else {
            expect_reject = false;
        }
        break;
    case 10:
        if (!mutated.links.empty()) {
            mutated.links[0].mining.path.index = 0; // mining tx cannot be at index 0
        } else {
            expect_reject = false;
        }
        break;
    }

    if (expect_reject) {
        bool threw{false};
        try {
            (void)mutated.Verify(chain.anchor);
        } catch (const std::runtime_error&) {
            threw = true;
        }
        assert(threw);
    }
}

FUZZ_TARGET(proof_merkle_path, .init = initialize_quorum_proofs)
{
    FuzzedDataProvider fuzzed_data_provider(buffer.data(), buffer.size());
    const size_t n = fuzzed_data_provider.ConsumeIntegralInRange<size_t>(1, 32);
    std::vector<uint256> leaves;
    leaves.reserve(n);
    for (size_t i = 0; i < n; ++i) {
        leaves.push_back(ConsumeUInt256(fuzzed_data_provider));
    }
    const uint32_t idx = fuzzed_data_provider.ConsumeIntegralInRange<uint32_t>(0, n - 1);
    bool mutated{false};
    const uint256 root = ComputeMerkleRoot(leaves, &mutated);
    llmq::ProofMerklePath path;
    if (mutated) {
        try {
            path = llmq::ProofMerklePath::Build(leaves, idx);
        } catch (const std::runtime_error&) {
            return;
        }
    } else {
        // Non-mutated Merkle trees must always produce a valid path without throwing
        path = llmq::ProofMerklePath::Build(leaves, idx);
    }
    assert(path.Verify(leaves[idx], root));
    // Mutated leaf must fail verification unless equal to original
    const uint256 other_leaf = ConsumeUInt256(fuzzed_data_provider);
    if (other_leaf != leaves[idx]) {
        assert(!path.Verify(other_leaf, root));
    }
}
