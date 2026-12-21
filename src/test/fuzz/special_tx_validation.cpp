// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <addresstype.h>
#include <bls/bls.h>
#include <bls/scheme.h>
#include <chain.h>
#include <chainparams.h>
#include <coins.h>
#include <consensus/amount.h>
#include <consensus/validation.h>
#include <core_io.h>
#include <evo/cbtx.h>
#include <evo/deterministicmns.h>
#include <evo/dmn_types.h>
#include <evo/dmnstate.h>
#include <evo/evochainstate.h>
#include <evo/mnhftx.h>
#include <evo/netinfo.h>
#include <evo/providertx.h>
#include <evo/sharedcollateral.h>
#include <evo/simplifiedmns.h>
#include <evo/specialtx.h>
#include <evo/specialtxman.h>
#include <evo/types.h>
#include <gsl/pointers.h>
#include <hash.h>
#include <key.h>
#include <messagesigner.h>
#include <primitives/block.h>
#include <primitives/transaction.h>
#include <pubkey.h>
#include <script/script.h>
#include <span.h>
#include <streams.h>
#include <sync.h>
#include <test/fuzz/FuzzedDataProvider.h>
#include <test/fuzz/fuzz.h>
#include <test/fuzz/util.h>
#include <test/fuzz/util_dash.h>
#include <test/util/mining.h>
#include <test/util/setup_common.h>
#include <uint256.h>
#include <univalue.h>
#include <validation.h>
#include <validationinterface.h>

#include <array>
#include <cassert>
#include <cstdint>
#include <functional>
#include <ios>
#include <memory>
#include <optional>
#include <stddef.h>
#include <string>
#include <utility>
#include <vector>

namespace {

const TestingSetup* g_setup;

void initialize_special_tx_validation()
{
    static const auto testing_setup = MakeNoLogFileContext<const TestingSetup>(
        ChainType::REGTEST, {"-dip3params=2:2", "-testactivationheight=v20@2", "-testactivationheight=mn_rr@2"});
    g_setup = testing_setup.get();
    for (int i = 0; i < 3; ++i) {
        MineBlock(g_setup->m_node, CScript() << OP_TRUE);
    }
    g_setup->m_node.validation_signals->SyncWithValidationInterfaceQueue();
}

void initialize_protx_trivial() { SelectParams(ChainType::REGTEST); }

CScript MakeP2PKH(uint64_t tag)
{
    const uint160 h = Uint160FromTag(tag);
    return CScript() << OP_DUP << OP_HASH160 << std::vector<unsigned char>(h.begin(), h.end()) << OP_EQUALVERIFY
                     << OP_CHECKSIG;
}

CMutableTransaction BuildCandidateSpecialTx(FuzzedDataProvider& fuzzed_data_provider)
{
    // 50%: raw deserialized transaction; 50%: structured ProTx/special transaction
    if (fuzzed_data_provider.ConsumeBool()) {
        const auto raw = ConsumeRandomLengthByteVector(fuzzed_data_provider, 4096);
        DataStream ds{raw};
        CMutableTransaction mtx;
        try {
            ds >> mtx;
            return mtx;
        } catch (const std::ios_base::failure&) {
        }
    }

    CMutableTransaction mtx;
    mtx.nVersion = 3;
    static constexpr std::array<uint16_t, 12> SPECIAL_TYPES{
        TRANSACTION_NORMAL,
        TRANSACTION_PROVIDER_REGISTER,
        TRANSACTION_PROVIDER_UPDATE_SERVICE,
        TRANSACTION_PROVIDER_UPDATE_REGISTRAR,
        TRANSACTION_PROVIDER_UPDATE_REVOKE,
        TRANSACTION_COINBASE,
        TRANSACTION_QUORUM_COMMITMENT,
        TRANSACTION_MNHF_SIGNAL,
        TRANSACTION_ASSET_LOCK,
        TRANSACTION_ASSET_UNLOCK,
        TRANSACTION_PROVIDER_DISSOLVE,
        TRANSACTION_PROVIDER_UPDATE_SHARE,
    };
    mtx.nType = fuzzed_data_provider.PickValueInArray(SPECIAL_TYPES);

    const size_t num_in = fuzzed_data_provider.ConsumeIntegralInRange<size_t>(0, 3);
    for (size_t i = 0; i < num_in; ++i) {
        mtx.vin.emplace_back(COutPoint(Txid::FromUint256(HashFromTag(100ULL + i)), 0));
    }
    const size_t num_out = fuzzed_data_provider.ConsumeIntegralInRange<size_t>(0, 4);
    for (size_t i = 0; i < num_out; ++i) {
        const CAmount val = fuzzed_data_provider.ConsumeBool()
                                ? (fuzzed_data_provider.ConsumeBool() ? 1000 * COIN : 4000 * COIN)
                                : fuzzed_data_provider.ConsumeIntegralInRange<CAmount>(0, 5000 * COIN);
        const CScript spk = fuzzed_data_provider.ConsumeBool() ? SharedCollateralScript() : MakeP2PKH(200ULL + i);
        mtx.vout.emplace_back(val, spk);
    }

    if (mtx.nType == TRANSACTION_PROVIDER_REGISTER && fuzzed_data_provider.ConsumeBool()) {
        CProRegTx ptx;
        ptx.nVersion = fuzzed_data_provider.ConsumeIntegralInRange<uint16_t>(1, 4);
        ptx.nType = fuzzed_data_provider.ConsumeBool() ? MnType::Evo : MnType::Regular;
        ptx.nMode = 0;
        ptx.collateralOutpoint = COutPoint(Txid(), 0);
        ptx.keyIDOwner = CKeyID(Uint160FromTag(1));
        ptx.keyIDVoting = CKeyID(Uint160FromTag(2));
        const CBLSSecretKey op_sk = MakeDeterministicBLSSecretKey(3);
        ptx.pubKeyOperator.Set(op_sk.GetPublicKey());
        ptx.nOperatorReward = fuzzed_data_provider.ConsumeIntegralInRange<uint16_t>(0, 10000);
        ptx.scriptPayout = MakeP2PKH(3);
        ptx.netInfo = NetInfoInterface::MakeNetInfo(ptx.nVersion);
        if (ptx.netInfo) {
            (void)ptx.netInfo->AddEntry(NetInfoPurpose::CORE_P2P, AddressFromTag(10));
        }
        ptx.inputsHash = CalcTxInputsHash(CTransaction(mtx));
        SetTxPayload(mtx, ptx);
    } else {
        mtx.vExtraPayload = fuzzed_data_provider.ConsumeBytes<uint8_t>(
            fuzzed_data_provider.ConsumeIntegralInRange<size_t>(0, 1024));
    }
    return mtx;
}

} // namespace

FUZZ_TARGET(special_tx_validation, .init = initialize_special_tx_validation)
{
    FuzzedDataProvider fuzzed_data_provider(buffer.data(), buffer.size());

    const CMutableTransaction mtx = BuildCandidateSpecialTx(fuzzed_data_provider);
    const CTransaction tx(mtx);

    SpecialTxRules rules;
    rules.v24 = fuzzed_data_provider.ConsumeBool();
    rules.evo_shares = fuzzed_data_provider.ConsumeBool();
    rules.ipv4_optional = fuzzed_data_provider.ConsumeBool();
    const bool check_sigs = fuzzed_data_provider.ConsumeBool();

    LOCK(cs_main);
    auto& active_cs = g_setup->m_node.chainman->ActiveChainstate();
    const CBlockIndex* tip = active_cs.m_chain.Tip();
    if (tip == nullptr) return;

    CCoinsViewCache view(&active_cs.CoinsTip());
    // Optionally seed a matching collateral coin in the overlay view so ProRegTx checks go deeper
    if (fuzzed_data_provider.ConsumeBool() && !tx.vin.empty()) {
        const CAmount collat = fuzzed_data_provider.ConsumeBool() ? 1000 * COIN : 4000 * COIN;
        view.AddCoin(tx.vin[0].prevout, Coin(CTxOut(collat, MakeP2PKH(42)), 1, false), /*possible_overwrite=*/true);
    }

    TxValidationState state;
    (void)active_cs.Evo().special_tx->CheckSpecialTx(tx, tip, rules, view, check_sigs, state);
}

FUZZ_TARGET(protx_trivial_validation, .init = initialize_protx_trivial)
{
    FuzzedDataProvider fuzzed_data_provider(buffer.data(), buffer.size());

    // 1. Fuzz shared masternode share-list, payout-list, and penalty rules directly
    {
        const size_t n_shares = fuzzed_data_provider.ConsumeIntegralInRange<size_t>(0, 12);
        CollateralShares shares;
        std::vector<CAmount> amounts;
        for (size_t i = 0; i < n_shares; ++i) {
            const CAmount amt = fuzzed_data_provider.ConsumeIntegralInRange<CAmount>(-COIN, 5000 * COIN);
            amounts.push_back(amt);
            const CScript refund = fuzzed_data_provider.ConsumeBool() ? MakeP2PKH(100ULL + i) : SharedCollateralScript();
            const CScript reward = fuzzed_data_provider.ConsumeBool() ? CScript() : MakeP2PKH(200ULL + i);
            const CKeyID owner(Uint160FromTag(fuzzed_data_provider.ConsumeIntegralInRange<uint64_t>(1, 16)));
            shares.emplace_back(amt, refund, reward, owner);
        }
        const CAmount required = fuzzed_data_provider.ConsumeBool() ? 4000 * COIN : 1000 * COIN;
        const uint32_t early_blocks = fuzzed_data_provider.ConsumeIntegralInRange<uint32_t>(0, 500000);
        const CAmount early_pen = fuzzed_data_provider.ConsumeIntegralInRange<CAmount>(-COIN, 2000 * COIN);
        const CKeyID voting(Uint160FromTag(fuzzed_data_provider.ConsumeIntegralInRange<uint64_t>(1, 16)));

        TxValidationState st1, st2, st3;
        (void)AreShareAmountsValid(amounts, required, st1);
        (void)IsEarlyPenaltyValid(early_blocks, early_pen, CCollateralShare::MIN_AMOUNT, st2);
        (void)IsShareListTriviallyValid(shares, early_blocks, early_pen, required, voting, st3);
        (void)IsShareListVotingKeySafe(shares, voting);
    }

    // 2. Fuzz all 7 ProTx payload IsTriviallyValid() entry points on deserialized bytes
    const uint8_t which = fuzzed_data_provider.ConsumeIntegralInRange<uint8_t>(0, 6);
    DataStream ds{fuzzed_data_provider.ConsumeRemainingBytes<uint8_t>()};
    try {
        TxValidationState state;
        switch (which) {
        case 0: {
            CProRegTx tx;
            ds >> tx;
            (void)tx.IsTriviallyValid(state);
            if (tx.netInfo) (void)tx.ToString();
            break;
        }
        case 1: {
            CProUpServTx tx;
            ds >> tx;
            (void)tx.IsTriviallyValid(state);
            if (tx.netInfo) (void)tx.ToString();
            break;
        }
        case 2: {
            CProUpRegTx tx;
            ds >> tx;
            (void)tx.IsTriviallyValid(state);
            (void)tx.ToString();
            break;
        }
        case 3: {
            CProUpRevTx tx;
            ds >> tx;
            (void)tx.IsTriviallyValid(state);
            (void)tx.ToString();
            break;
        }
        case 4: {
            CProDisTx tx;
            ds >> tx;
            (void)tx.IsTriviallyValid(state);
            (void)tx.ToString();
            break;
        }
        case 5: {
            CProUpShareTx tx;
            ds >> tx;
            (void)tx.IsTriviallyValid(state);
            (void)tx.ToString();
            break;
        }
        case 6: {
            CProUpSharedRegTx tx;
            ds >> tx;
            (void)tx.IsTriviallyValid(state);
            (void)tx.ToString();
            break;
        }
        }
    } catch (const std::ios_base::failure&) {
    }
}

FUZZ_TARGET(special_tx_signed_lifecycle, .init = initialize_special_tx_validation)
{
    FuzzedDataProvider fuzzed_data_provider(buffer.data(), buffer.size());

    LOCK(::cs_main);
    const auto& active_cs = g_setup->m_node.chainman->ActiveChainstate();
    const CBlockIndex* tip = active_cs.m_chain.Tip();
    if (!tip) {
        return;
    }

    CCoinsView coins_dummy;
    CCoinsViewCache coins(&coins_dummy);

    const bool is_v24 = fuzzed_data_provider.ConsumeBool();
    const bool basic_bls = fuzzed_data_provider.ConsumeBool();
    const uint16_t protx_ver = is_v24 ? ProTxVersion::ExtAddr
                                      : (basic_bls ? ProTxVersion::BasicBLS : ProTxVersion::LegacyBLS);

    // 1. Seed a real masternode with distinct owner, voting, collateral, payout ECDSA keys + BLS operator key
    const CKey owner_key = MakeDeterministicECDSAKey(101);
    const CKey voting_key = MakeDeterministicECDSAKey(102);
    const CKey coll_key = MakeDeterministicECDSAKey(103);
    const CBLSSecretKey op_sk = MakeDeterministicBLSSecretKey(104);
    const CKey payout_key = MakeDeterministicECDSAKey(105);
    const CKey op_payout_key = MakeDeterministicECDSAKey(106);
    const CKeyID owner_id = owner_key.GetPubKey().GetID();
    const CKeyID voting_id = voting_key.GetPubKey().GetID();
    const CKeyID coll_id = coll_key.GetPubKey().GetID();
    const CScript payout_script = GetScriptForDestination(PKHash(payout_key.GetPubKey().GetID()));
    const CScript op_payout_script = GetScriptForDestination(PKHash(op_payout_key.GetPubKey().GetID()));

    const MnType mn_type = fuzzed_data_provider.ConsumeBool() ? MnType::Evo : MnType::Regular;
    const CAmount coll_amt = (mn_type == MnType::Evo) ? 4000 * COIN : 1000 * COIN;

    // Seed UTXOs for base MN collateral, fresh external registration collateral, and funding input
    const COutPoint ext_coll(Txid::FromUint256(HashFromTag(5001ULL)), 0);
    const COutPoint fund_in(Txid::FromUint256(HashFromTag(5002ULL)), 0);
    const COutPoint reg_coll(Txid::FromUint256(HashFromTag(5003ULL)), 0);
    coins.AddCoin(ext_coll, Coin(CTxOut(coll_amt, GetScriptForDestination(PKHash(coll_id))), 1, false), false);
    coins.AddCoin(fund_in, Coin(CTxOut(10 * COIN, GetScriptForDestination(PKHash(owner_id))), 1, false), false);
    coins.AddCoin(reg_coll, Coin(CTxOut(coll_amt, GetScriptForDestination(PKHash(coll_id))), 1, false), false);

    // Build a base DMN list containing 1 active MN we own all keys for, and seed it at `tip`
    // so CheckSpecialTx(check_sigs=true) resolves base_mn through GetListForBlock(tip).
    CDeterministicMNList base_list(tip->GetBlockHash(), tip->nHeight, 0);
    auto base_mn = MakeMasternode(1, 10, tip->nHeight - 1, mn_type);
    {
        auto st = std::make_shared<CDeterministicMNState>(*base_mn->pdmnState);
        st->nVersion = protx_ver;
        st->keyIDOwner = owner_id;
        st->keyIDVoting = voting_id;
        st->pubKeyOperator.Set(op_sk.GetPublicKey());
        st->scriptPayout = payout_script;
        st->payouts = {MasternodePayoutShare{payout_script, MasternodePayoutShare::MAX_REWARD}};
        st->netInfo = NetInfoInterface::MakeNetInfo(protx_ver);
        if (st->netInfo) {
            (void)st->netInfo->AddEntry(NetInfoPurpose::CORE_P2P, AddressFromTag(10));
            if (mn_type == MnType::Evo && protx_ver >= ProTxVersion::ExtAddr) {
                (void)st->netInfo->AddEntry(NetInfoPurpose::PLATFORM_P2P, AddressFromTag(11));
                (void)st->netInfo->AddEntry(NetInfoPurpose::PLATFORM_HTTPS, AddressFromTag(12));
            }
        }
        auto editable = std::make_shared<CDeterministicMN>(*base_mn);
        editable->pdmnState = st;
        editable->collateralOutpoint = ext_coll;
        base_mn = editable;
    }
    base_list.AddMN(base_mn, /*fBumpTotalCount=*/true);
    active_cs.Evo().special_tx->DeterministicMNManager().SetListForBlockForTesting(base_list);

    // 2. Construct a block with 1..3 real cryptographically signed special txs + targeted mutations,
    // checking each tx with CheckSpecialTx(check_sigs=true) before exercising RebuildListFromBlock
    SpecialTxRules rules;
    rules.v24 = is_v24;
    rules.evo_shares = is_v24;
    rules.ipv4_optional = is_v24;
    rules.cbtx_version = CCbTx::Version::CLSIG_AND_BALANCE;
    rules.bls_scheme = (is_v24 || basic_bls) ? BLSScheme::Basic : BLSScheme::Legacy;

    CBlock block;
    block.nVersion = 4;
    block.hashPrevBlock = tip->GetBlockHash();
    block.nTime = tip->nTime + 150;

    // Coinbase CCbTx
    {
        CMutableTransaction cb;
        cb.nVersion = 3;
        cb.nType = TRANSACTION_COINBASE;
        cb.vin.resize(1);
        cb.vin[0].scriptSig = CScript() << (tip->nHeight + 1);
        cb.vout.emplace_back(500 * COIN, CScript() << OP_TRUE);
        CCbTx cbtx;
        cbtx.nVersion = CCbTx::Version::CLSIG_AND_BALANCE;
        cbtx.nHeight = tip->nHeight + 1;
        cbtx.merkleRootMNList = base_list.to_sml()->CalcMerkleRoot();
        SetTxPayload(cb, cbtx);
        const auto cb_ref = MakeTransactionRef(std::move(cb));
        UniValue u(UniValue::VOBJ);
        TxToUniv(*cb_ref, uint256(), u, /*include_hex=*/false);
        block.vtx.push_back(cb_ref);
    }

    const size_t n_txs = fuzzed_data_provider.ConsumeIntegralInRange<size_t>(1, 3);
    for (size_t i = 0; i < n_txs; ++i) {
        CMutableTransaction mtx;
        mtx.nVersion = 3;
        mtx.vin.emplace_back(fund_in);
        mtx.vout.emplace_back(9 * COIN, GetScriptForDestination(PKHash(owner_id)));

        const int kind = fuzzed_data_provider.ConsumeIntegralInRange<int>(0, 4);
        const bool corrupt_sig = fuzzed_data_provider.ConsumeBool();
        bool in_tx_coll{false};
        if (kind == 0) {
            // Cryptographically signed CProRegTx (external or in-tx collateral)
            mtx.nType = TRANSACTION_PROVIDER_REGISTER;
            in_tx_coll = fuzzed_data_provider.ConsumeBool();
            if (in_tx_coll) {
                mtx.vout.emplace_back(coll_amt, GetScriptForDestination(PKHash(coll_id)));
            }
            CProRegTx ptx;
            ptx.nVersion = protx_ver;
            ptx.nType = mn_type;
            ptx.nMode = 0;
            ptx.collateralOutpoint = in_tx_coll ? COutPoint(Txid(), 1) : reg_coll;
            const CKey new_owner = MakeDeterministicECDSAKey(200 + i);
            const CBLSSecretKey new_op = MakeDeterministicBLSSecretKey(300 + i);
            const CKey new_payout = MakeDeterministicECDSAKey(900 + i);
            const CScript new_payout_script = GetScriptForDestination(PKHash(new_payout.GetPubKey().GetID()));
            ptx.keyIDOwner = new_owner.GetPubKey().GetID();
            ptx.keyIDVoting = voting_id;
            ptx.pubKeyOperator.Set(new_op.GetPublicKey());
            ptx.nOperatorReward = fuzzed_data_provider.ConsumeIntegralInRange<uint16_t>(0, 10000);
            if (ptx.nVersion >= ProTxVersion::ExtAddr) {
                ptx.payouts = {MasternodePayoutShare{new_payout_script, MasternodePayoutShare::MAX_REWARD}};
            } else {
                ptx.scriptPayout = new_payout_script;
            }
            ptx.netInfo = NetInfoInterface::MakeNetInfo(ptx.nVersion);
            if (ptx.netInfo) {
                (void)ptx.netInfo->AddEntry(NetInfoPurpose::CORE_P2P, AddressFromTag(200 + i));
                if (mn_type == MnType::Evo && ptx.nVersion >= ProTxVersion::ExtAddr) {
                    (void)ptx.netInfo->AddEntry(NetInfoPurpose::PLATFORM_P2P, AddressFromTag(250 + i));
                    (void)ptx.netInfo->AddEntry(NetInfoPurpose::PLATFORM_HTTPS, AddressFromTag(280 + i));
                }
            }
            if (mn_type == MnType::Evo) {
                ptx.platformNodeID = Uint160FromTag(400 + i);
                if (ptx.nVersion < ProTxVersion::ExtAddr) {
                    ptx.platformP2PPort = 26656;
                    ptx.platformHTTPPort = 1443;
                }
            }
            ptx.inputsHash = CalcTxInputsHash(CTransaction(mtx));
            if (!in_tx_coll) {
                (void)CMessageSigner::SignMessage(ptx.MakeSignString(Params().GetConsensus().is_test_chain), ptx.vchSig,
                                                  coll_key);
                if (corrupt_sig && !ptx.vchSig.empty()) ptx.vchSig[0] ^= 1;
            }
            SetTxPayload(mtx, ptx);
        } else if (kind == 1) {
            // Cryptographically signed CProUpServTx
            mtx.nType = TRANSACTION_PROVIDER_UPDATE_SERVICE;
            CProUpServTx ptx;
            ptx.nVersion = protx_ver;
            ptx.nType = mn_type;
            ptx.proTxHash = base_mn->proTxHash;
            ptx.netInfo = NetInfoInterface::MakeNetInfo(ptx.nVersion);
            if (ptx.netInfo) {
                (void)ptx.netInfo->AddEntry(NetInfoPurpose::CORE_P2P, AddressFromTag(500 + i));
                if (mn_type == MnType::Evo && ptx.nVersion >= ProTxVersion::ExtAddr) {
                    (void)ptx.netInfo->AddEntry(NetInfoPurpose::PLATFORM_P2P, AddressFromTag(550 + i));
                    (void)ptx.netInfo->AddEntry(NetInfoPurpose::PLATFORM_HTTPS, AddressFromTag(580 + i));
                }
            }
            if (mn_type == MnType::Evo) {
                ptx.platformNodeID = Uint160FromTag(600 + i);
                if (ptx.nVersion < ProTxVersion::ExtAddr) {
                    ptx.platformP2PPort = 26656;
                    ptx.platformHTTPPort = 1443;
                }
            }
            ptx.scriptOperatorPayout = op_payout_script;
            ptx.inputsHash = CalcTxInputsHash(CTransaction(mtx));
            ptx.sig = op_sk.Sign(::SerializeSigHash(ptx));
            if (corrupt_sig) ptx.sig = CBLSSignature();
            SetTxPayload(mtx, ptx);
        } else if (kind == 2) {
            // Cryptographically signed CProUpRegTx
            mtx.nType = TRANSACTION_PROVIDER_UPDATE_REGISTRAR;
            CProUpRegTx ptx;
            ptx.nVersion = protx_ver;
            ptx.proTxHash = base_mn->proTxHash;
            ptx.nMode = 0;
            const CBLSSecretKey rotated_op = MakeDeterministicBLSSecretKey(700 + i);
            ptx.pubKeyOperator.Set(rotated_op.GetPublicKey());
            ptx.keyIDVoting = voting_id;
            if (ptx.nVersion >= ProTxVersion::ExtAddr) {
                ptx.payouts = {MasternodePayoutShare{payout_script, MasternodePayoutShare::MAX_REWARD}};
            } else {
                ptx.scriptPayout = payout_script;
            }
            ptx.inputsHash = CalcTxInputsHash(CTransaction(mtx));
            (void)CHashSigner::SignHash(::SerializeSigHash(ptx), owner_key, ptx.vchSig);
            if (corrupt_sig && !ptx.vchSig.empty()) ptx.vchSig[0] ^= 1;
            SetTxPayload(mtx, ptx);
        } else if (kind == 3) {
            // Cryptographically signed CProUpRevTx
            mtx.nType = TRANSACTION_PROVIDER_UPDATE_REVOKE;
            CProUpRevTx ptx;
            ptx.nVersion = protx_ver;
            ptx.proTxHash = base_mn->proTxHash;
            ptx.nReason = fuzzed_data_provider.ConsumeIntegralInRange<uint16_t>(0, CProUpRevTx::REASON_LAST + 1);
            ptx.inputsHash = CalcTxInputsHash(CTransaction(mtx));
            ptx.sig = op_sk.Sign(::SerializeSigHash(ptx));
            if (corrupt_sig) ptx.sig = CBLSSignature();
            SetTxPayload(mtx, ptx);
        } else {
            // MNHF signal special tx
            mtx.nType = TRANSACTION_MNHF_SIGNAL;
            MNHFTxPayload ptx;
            ptx.nVersion = 1;
            ptx.signal.versionBit = fuzzed_data_provider.ConsumeIntegralInRange<uint8_t>(0, 29);
            ptx.signal.quorumHash = HashFromTag(800 + i);
            ptx.signal.sig = op_sk.Sign(ptx.signal.quorumHash);
            SetTxPayload(mtx, ptx);
        }

        const auto tx_ref = MakeTransactionRef(std::move(mtx));
        TxValidationState tx_state;
        const bool sig_ok = active_cs.Evo().special_tx->CheckSpecialTx(*tx_ref, tip, rules, coins,
                                                                       /*check_sigs=*/true, tx_state);
        if (corrupt_sig && ((kind == 0 && !in_tx_coll) || kind == 1 || kind == 2 || kind == 3)) {
            assert(!sig_ok);
        }
        UniValue u(UniValue::VOBJ);
        TxToUniv(*tx_ref, uint256(), u, /*include_hex=*/false);
        block.vtx.push_back(tx_ref);
    }

    // 3. Exercise RebuildListFromBlock (full provider-tx state transitions without touching disk EvoDB)
    BlockValidationState bstate;
    CDeterministicMNList out_list;
    CDeterministicMNCPtr payee;
    (void)active_cs.Evo().special_tx->RebuildListFromBlock(block, tip, is_v24, base_list, coins, /*debugLogs=*/false,
                                                           bstate, out_list, &payee);
}
