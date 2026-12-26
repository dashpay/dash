// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// Roundtrip (deserialize -> serialize -> in-place re-deserialize -> serialize)
// fuzz targets for Dash-specific types. Re-deserializing into an already
// populated object catches missing clear()/reset() calls in Unserialize().

#include <bls/bls_ies.h>
#include <chainlock/chainlock.h>
#include <coinjoin/coinjoin.h>
#include <evo/assetlocktx.h>
#include <evo/cbtx.h>
#include <evo/creditpool.h>
#include <evo/deterministicmns.h>
#include <evo/dmnstate.h>
#include <evo/mnauth.h>
#include <evo/mnhftx.h>
#include <evo/netinfo.h>
#include <evo/providertx.h>
#include <evo/simplifiedmns.h>
#include <evo/smldiff.h>
#include <governance/object.h>
#include <governance/vote.h>
#include <instantsend/lock.h>
#include <llmq/commitment.h>
#include <llmq/dkgmessages.h>
#include <llmq/quorumproofdata.h>
#include <llmq/quorumproofs.h>
#include <llmq/quorums.h>
#include <llmq/signing.h>
#include <llmq/signing_shares.h>
#include <llmq/snapshot.h>
#include <node/protocol_version.h>
#include <protocol_ser_params.h>
#include <span.h>
#include <streams.h>
#include <test/fuzz/fuzz.h>
#include <test/util/setup_common.h>

#include <cassert>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <functional>
#include <ios>
#include <memory>

namespace {

const BasicTestingSetup* g_setup;

struct dash_invalid_fuzzing_input_exception : public std::exception {
};

template <typename T>
void DashRoundtripFromFuzzingInput(FuzzBufferType buffer, T& obj)
{
    DataStream ds{buffer};
    try {
        ds >> obj;
    } catch (const std::ios_base::failure&) {
        throw dash_invalid_fuzzing_input_exception();
    }

    DataStream ds2{};
    ds2 << obj;
    assert(buffer.empty() || !ds2.empty());

    // Re-deserialize in-place into the already-populated object to catch missing clear()/reset().
    DataStream ds3{Span<const std::byte>{ds2}};
    try {
        ds3 >> obj;
    } catch (const std::ios_base::failure&) {
        assert(false);
    }

    DataStream ds4{};
    ds4 << obj;
    assert(MakeByteSpan(ds2) == MakeByteSpan(ds4));
}

template <typename T>
void DashRoundtripFromFuzzingInput(FuzzBufferType buffer)
{
    T obj;
    DashRoundtripFromFuzzingInput(buffer, obj);
}

template <typename T, typename P>
void DashRoundtripWithParams(FuzzBufferType buffer, T& obj, const P& params)
{
    DataStream ds{buffer};
    try {
        ds >> params(obj);
    } catch (const std::ios_base::failure&) {
        throw dash_invalid_fuzzing_input_exception();
    }

    DataStream ds2{};
    ds2 << params(obj);
    assert(buffer.empty() || !ds2.empty());

    DataStream ds3{Span<const std::byte>{ds2}};
    try {
        ds3 >> params(obj);
    } catch (const std::ios_base::failure&) {
        assert(false);
    }

    DataStream ds4{};
    ds4 << params(obj);
    assert(MakeByteSpan(ds2) == MakeByteSpan(ds4));
}

template <typename T>
void DashRoundtripProtocolVersioned(FuzzBufferType buffer, T& obj)
{
    DataStream ds{buffer};
    int version{PROTOCOL_VERSION};
    bool is_network{true};
    try {
        uint8_t flags{0};
        ds >> flags;
        is_network = (flags & 1) != 0;
        if ((flags & 2) != 0) {
            ds >> version;
        }
    } catch (const std::ios_base::failure&) {
        throw dash_invalid_fuzzing_input_exception();
    }
    const ProtocolSerParams params = is_network ? ProtocolSerParams::Network(version) : PROTOCOL_DISK;
    try {
        ds >> params(obj);
    } catch (const std::ios_base::failure&) {
        throw dash_invalid_fuzzing_input_exception();
    }

    DataStream ds2{};
    ds2 << params(obj);
    assert(buffer.empty() || !ds2.empty());

    DataStream ds3{Span<const std::byte>{ds2}};
    try {
        ds3 >> params(obj);
    } catch (const std::ios_base::failure&) {
        assert(false);
    }

    DataStream ds4{};
    ds4 << params(obj);
    assert(MakeByteSpan(ds2) == MakeByteSpan(ds4));
}

template <typename T>
void DashRoundtripProtocolVersioned(FuzzBufferType buffer)
{
    T obj;
    DashRoundtripProtocolVersioned(buffer, obj);
}

} // namespace

void initialize_roundtrip_dash()
{
    static const auto testing_setup = MakeNoLogFileContext<>();
    g_setup = testing_setup.get();
}

#define FUZZ_TARGET_DASH_ROUNDTRIP(name, code)                  \
    FUZZ_TARGET(name, .init = initialize_roundtrip_dash)        \
    {                                                           \
        try {                                                   \
            code                                                \
        } catch (const dash_invalid_fuzzing_input_exception&) { \
        }                                                       \
    }

// --- evo/ types ---

FUZZ_TARGET_DASH_ROUNDTRIP(dash_proreg_tx_roundtrip, { DashRoundtripFromFuzzingInput<CProRegTx>(buffer); })
FUZZ_TARGET_DASH_ROUNDTRIP(dash_proupserv_tx_roundtrip, { DashRoundtripFromFuzzingInput<CProUpServTx>(buffer); })
FUZZ_TARGET_DASH_ROUNDTRIP(dash_proupreg_tx_roundtrip, { DashRoundtripFromFuzzingInput<CProUpRegTx>(buffer); })
FUZZ_TARGET_DASH_ROUNDTRIP(dash_prouprev_tx_roundtrip, { DashRoundtripFromFuzzingInput<CProUpRevTx>(buffer); })
FUZZ_TARGET_DASH_ROUNDTRIP(dash_prodis_tx_roundtrip, { DashRoundtripFromFuzzingInput<CProDisTx>(buffer); })
FUZZ_TARGET_DASH_ROUNDTRIP(dash_proupshare_tx_roundtrip, { DashRoundtripFromFuzzingInput<CProUpShareTx>(buffer); })
FUZZ_TARGET_DASH_ROUNDTRIP(dash_proupsharedreg_tx_roundtrip, { DashRoundtripFromFuzzingInput<CProUpSharedRegTx>(buffer); })
FUZZ_TARGET_DASH_ROUNDTRIP(dash_asset_lock_payload_roundtrip, { DashRoundtripFromFuzzingInput<CAssetLockPayload>(buffer); })
FUZZ_TARGET_DASH_ROUNDTRIP(dash_asset_unlock_payload_roundtrip, { DashRoundtripFromFuzzingInput<CAssetUnlockPayload>(buffer); })
FUZZ_TARGET_DASH_ROUNDTRIP(dash_cbtx_roundtrip, { DashRoundtripFromFuzzingInput<CCbTx>(buffer); })
FUZZ_TARGET_DASH_ROUNDTRIP(dash_credit_pool_roundtrip, { DashRoundtripFromFuzzingInput<CCreditPool>(buffer); })
FUZZ_TARGET_DASH_ROUNDTRIP(dash_mn_netinfo_roundtrip, { DashRoundtripFromFuzzingInput<MnNetInfo>(buffer); })
FUZZ_TARGET_DASH_ROUNDTRIP(dash_ext_netinfo_roundtrip, { DashRoundtripFromFuzzingInput<ExtNetInfo>(buffer); })
FUZZ_TARGET_DASH_ROUNDTRIP(dash_deterministic_mn_roundtrip, {
    CDeterministicMN obj(0);
    DashRoundtripFromFuzzingInput(buffer, obj);
})
FUZZ_TARGET_DASH_ROUNDTRIP(dash_dmn_state_roundtrip, { DashRoundtripFromFuzzingInput<CDeterministicMNState>(buffer); })
FUZZ_TARGET_DASH_ROUNDTRIP(dash_dmn_state_diff_roundtrip, { DashRoundtripFromFuzzingInput<CDeterministicMNStateDiff>(buffer); })
FUZZ_TARGET_DASH_ROUNDTRIP(dash_smn_list_entry_roundtrip, { DashRoundtripProtocolVersioned<CSimplifiedMNListEntry>(buffer); })
FUZZ_TARGET_DASH_ROUNDTRIP(dash_get_smn_list_diff_roundtrip, { DashRoundtripFromFuzzingInput<CGetSimplifiedMNListDiff>(buffer); })
FUZZ_TARGET_DASH_ROUNDTRIP(dash_smn_list_diff_roundtrip, { DashRoundtripProtocolVersioned<CSimplifiedMNListDiff>(buffer); })
FUZZ_TARGET_DASH_ROUNDTRIP(dash_mnauth_roundtrip, { DashRoundtripFromFuzzingInput<CMNAuth>(buffer); })
FUZZ_TARGET_DASH_ROUNDTRIP(dash_mnhf_tx_payload_roundtrip, { DashRoundtripFromFuzzingInput<MNHFTxPayload>(buffer); })

// --- llmq/ types ---

FUZZ_TARGET_DASH_ROUNDTRIP(dash_final_commitment_roundtrip, { DashRoundtripFromFuzzingInput<llmq::CFinalCommitment>(buffer); })
FUZZ_TARGET_DASH_ROUNDTRIP(dash_final_commitment_tx_payload_roundtrip, { DashRoundtripFromFuzzingInput<llmq::CFinalCommitmentTxPayload>(buffer); })
FUZZ_TARGET_DASH_ROUNDTRIP(dash_dkg_contribution_roundtrip, { DashRoundtripFromFuzzingInput<llmq::CDKGContribution>(buffer); })
FUZZ_TARGET_DASH_ROUNDTRIP(dash_dkg_complaint_roundtrip, { DashRoundtripFromFuzzingInput<llmq::CDKGComplaint>(buffer); })
FUZZ_TARGET_DASH_ROUNDTRIP(dash_dkg_justification_roundtrip, { DashRoundtripFromFuzzingInput<llmq::CDKGJustification>(buffer); })
FUZZ_TARGET_DASH_ROUNDTRIP(dash_dkg_premature_commitment_roundtrip, { DashRoundtripFromFuzzingInput<llmq::CDKGPrematureCommitment>(buffer); })
FUZZ_TARGET_DASH_ROUNDTRIP(dash_recovered_sig_roundtrip, { DashRoundtripFromFuzzingInput<llmq::CRecoveredSig>(buffer); })
FUZZ_TARGET_DASH_ROUNDTRIP(dash_sig_share_roundtrip, { DashRoundtripFromFuzzingInput<llmq::CSigShare>(buffer); })
FUZZ_TARGET_DASH_ROUNDTRIP(dash_sig_ses_ann_roundtrip, { DashRoundtripFromFuzzingInput<llmq::CSigSesAnn>(buffer); })
FUZZ_TARGET_DASH_ROUNDTRIP(dash_sig_shares_inv_roundtrip, { DashRoundtripFromFuzzingInput<llmq::CSigSharesInv>(buffer); })
FUZZ_TARGET_DASH_ROUNDTRIP(dash_batched_sig_shares_roundtrip, { DashRoundtripFromFuzzingInput<llmq::CBatchedSigShares>(buffer); })
FUZZ_TARGET_DASH_ROUNDTRIP(dash_quorum_data_request_roundtrip, { DashRoundtripFromFuzzingInput<llmq::CQuorumDataRequest>(buffer); })
FUZZ_TARGET_DASH_ROUNDTRIP(dash_get_quorum_rotation_info_roundtrip, { DashRoundtripFromFuzzingInput<llmq::CGetQuorumRotationInfo>(buffer); })
FUZZ_TARGET_DASH_ROUNDTRIP(dash_quorum_snapshot_roundtrip, { DashRoundtripFromFuzzingInput<llmq::CQuorumSnapshot>(buffer); })
FUZZ_TARGET_DASH_ROUNDTRIP(dash_quorum_rotation_info_roundtrip, { DashRoundtripProtocolVersioned<llmq::CQuorumRotationInfo>(buffer); })
FUZZ_TARGET_DASH_ROUNDTRIP(dash_proof_merkle_path_roundtrip, { DashRoundtripFromFuzzingInput<llmq::ProofMerklePath>(buffer); })
FUZZ_TARGET_DASH_ROUNDTRIP(dash_proof_transaction_roundtrip, { DashRoundtripFromFuzzingInput<llmq::ProofTransaction>(buffer); })
FUZZ_TARGET_DASH_ROUNDTRIP(dash_proof_state_roundtrip, { DashRoundtripFromFuzzingInput<llmq::ProofState>(buffer); })

// --- instantsend/ & chainlock/ types ---

FUZZ_TARGET_DASH_ROUNDTRIP(dash_islock_roundtrip, { DashRoundtripFromFuzzingInput<instantsend::InstantSendLock>(buffer); })
FUZZ_TARGET_DASH_ROUNDTRIP(dash_clsig_roundtrip, { DashRoundtripFromFuzzingInput<chainlock::ChainLockSig>(buffer); })

// --- governance/ types ---

FUZZ_TARGET_DASH_ROUNDTRIP(dash_governance_object_roundtrip, {
    CGovernanceObject obj;
    DashRoundtripWithParams(buffer, obj, GOVERNANCE_NETWORK_LATTICE);
})

// --- bls/ types ---

FUZZ_TARGET_DASH_ROUNDTRIP(dash_bls_ies_encrypted_blob_roundtrip, { DashRoundtripFromFuzzingInput<CBLSIESEncryptedBlob>(buffer); })
FUZZ_TARGET_DASH_ROUNDTRIP(dash_bls_ies_multi_recipient_blobs_roundtrip, { DashRoundtripFromFuzzingInput<CBLSIESMultiRecipientBlobs>(buffer); })

// --- coinjoin/ types ---

FUZZ_TARGET_DASH_ROUNDTRIP(dash_coinjoin_status_update_roundtrip, { DashRoundtripFromFuzzingInput<CCoinJoinStatusUpdate>(buffer); })
FUZZ_TARGET_DASH_ROUNDTRIP(dash_coinjoin_accept_roundtrip, { DashRoundtripProtocolVersioned<CCoinJoinAccept>(buffer); })
FUZZ_TARGET_DASH_ROUNDTRIP(dash_coinjoin_entry_roundtrip, { DashRoundtripFromFuzzingInput<CCoinJoinEntry>(buffer); })
FUZZ_TARGET_DASH_ROUNDTRIP(dash_coinjoin_queue_roundtrip, { DashRoundtripFromFuzzingInput<CCoinJoinQueue>(buffer); })
FUZZ_TARGET_DASH_ROUNDTRIP(dash_coinjoin_broadcast_tx_roundtrip, { DashRoundtripFromFuzzingInput<CCoinJoinBroadcastTx>(buffer); })
