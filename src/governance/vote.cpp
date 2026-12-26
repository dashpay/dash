// Copyright (c) 2014-2025 The Dash Core developers
// Distributed under the MIT/X11 software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <governance/vote.h>

#include <bls/bls.h>
#include <evo/deterministicmns.h>
#include <evo/dmn_types.h>
#include <messagesigner.h>
#include <pqmn/keys.h>
#include <pqmn/signing.h>
#include <pubkey.h>

#include <chainparams.h>
#include <evo/dmnstate.h>
#include <hash.h>
#include <logging.h>
#include <primitives/transaction.h>
#include <span.h>
#include <tinyformat.h>
#include <uint256.h>
#include <util/chaintype.h>
#include <util/string.h>
#include <util/time.h>

#include <compare>
#include <map>
#include <memory>
#include <utility>

static_assert(CGovernanceVote::COMPACT_SIG_SIZE == CPubKey::COMPACT_SIGNATURE_SIZE);
static_assert(CGovernanceVote::BLS_SIG_SIZE == CBLSSignature::SerSize);
static_assert(CGovernanceVote::LATTICE_VOTING_SIG_SIZE == pqmn::RoleSigSize(pqmn::Role::VOTING));
static_assert(CGovernanceVote::LATTICE_OPERATOR_SIG_SIZE == CGovernanceVote::BLS_SIG_SIZE + *pqmn::RoleSigSize(pqmn::Role::OPERATOR));

namespace {
//! Hash the inputs that determine the verification result. Dropping any of them
//! breaks the memo; see CGovernanceVote::SignatureMemo.
uint256 SignatureCacheKey(const CKeyID& key, const uint256& sigHash, const std::vector<unsigned char>& vchSig)
{
    HashWriter ss{};
    ss << key << sigHash << vchSig;
    return ss.GetHash();
}

//! The BLS verdict is basic, so the key is fingerprinted under that encoding. A legacy
//! encoding of P can equal the basic encoding of -P, so the bytes written here are the
//! basic ones the verifier used.
uint256 SignatureCacheKey(const CBLSPublicKey& key, const uint256& sigHash,
                          const std::vector<unsigned char>& vchSig)
{
    HashWriter ss{};
    const auto key_bytes = key.ToBytes();
    ss.write(MakeByteSpan(key_bytes));
    ss << sigHash << vchSig;
    return ss.GetHash();
}
} // namespace

std::optional<bool> CGovernanceVote::GetMemoisedVerdict(const CKeyID& keyID) const
{
    return m_sig_memo.Lookup(SignatureCacheKey(keyID, GetSignatureHash(), vchSig));
}

std::optional<bool> CGovernanceVote::GetMemoisedVerdict(const CBLSPublicKey& pubKey) const
{
    return m_sig_memo.Lookup(SignatureCacheKey(pubKey, GetSignatureHash(), vchSig));
}

std::string CGovernanceVoting::ConvertOutcomeToString(vote_outcome_enum_t nOutcome)
{
    static const std::map<vote_outcome_enum_t, std::string> mapOutcomeString = {
        { VOTE_OUTCOME_NONE, "none" },
        { VOTE_OUTCOME_YES, "yes" },
        { VOTE_OUTCOME_NO, "no" },
        { VOTE_OUTCOME_ABSTAIN, "abstain" } };

    const auto& it = mapOutcomeString.find(nOutcome);
    if (it == mapOutcomeString.end()) {
        LogPrintf("CGovernanceVoting::%s -- ERROR: Unknown outcome %d\n", __func__, nOutcome);
        return "error";
    }
    return it->second;
}

std::string CGovernanceVoting::ConvertSignalToString(vote_signal_enum_t nSignal)
{
    static const std::map<vote_signal_enum_t, std::string> mapSignalsString = {
        { VOTE_SIGNAL_FUNDING, "funding" },
        { VOTE_SIGNAL_VALID, "valid" },
        { VOTE_SIGNAL_DELETE, "delete" },
        { VOTE_SIGNAL_ENDORSED, "endorsed" } };

    const auto& it = mapSignalsString.find(nSignal);
    if (it == mapSignalsString.end()) {
        LogPrintf("CGovernanceVoting::%s -- ERROR: Unknown signal %d\n", __func__, nSignal);
        return "none";
    }
    return it->second;
}


vote_outcome_enum_t CGovernanceVoting::ConvertVoteOutcome(const std::string& strVoteOutcome)
{
    static const std::map<std::string, vote_outcome_enum_t> mapStringOutcome = {
        { "none", VOTE_OUTCOME_NONE },
        { "yes", VOTE_OUTCOME_YES },
        { "no", VOTE_OUTCOME_NO },
        { "abstain", VOTE_OUTCOME_ABSTAIN } };

    const auto& it = mapStringOutcome.find(strVoteOutcome);
    if (it == mapStringOutcome.end()) {
        LogPrintf("CGovernanceVoting::%s -- ERROR: Unknown outcome %s\n", __func__, strVoteOutcome);
        return VOTE_OUTCOME_NONE;
    }
    return it->second;

}

vote_signal_enum_t CGovernanceVoting::ConvertVoteSignal(const std::string& strVoteSignal)
{
    static const std::map<std::string, vote_signal_enum_t> mapStrVoteSignals = {
        {"funding", VOTE_SIGNAL_FUNDING},
        {"valid", VOTE_SIGNAL_VALID},
        {"delete", VOTE_SIGNAL_DELETE},
        {"endorsed", VOTE_SIGNAL_ENDORSED}};

    const auto& it = mapStrVoteSignals.find(strVoteSignal);
    if (it == mapStrVoteSignals.end()) {
        LogPrintf("CGovernanceVoting::%s -- ERROR: Unknown signal %s\n", __func__, strVoteSignal);
        return VOTE_SIGNAL_NONE;
    }
    return it->second;
}

CGovernanceVote::CGovernanceVote(const COutPoint& outpointMasternodeIn, const uint256& nParentHashIn,
                                 vote_signal_enum_t eVoteSignalIn, vote_outcome_enum_t eVoteOutcomeIn) :
    masternodeOutpoint(outpointMasternodeIn),
    nParentHash(nParentHashIn),
    nVoteOutcome(eVoteOutcomeIn),
    nVoteSignal(eVoteSignalIn),
    nTime(TicksSinceEpoch<std::chrono::seconds>(NodeClock::now()))
{
    UpdateHash();
}

std::string CGovernanceVote::ToString(const CDeterministicMNList& tip_mn_list) const
{
    auto dmn = tip_mn_list.GetMNByCollateral(masternodeOutpoint);
    int voteWeight = dmn != nullptr ? GetMnType(dmn->nType).voting_weight : 0;
    return strprintf("%s:%d:%s:%s:%d",
        masternodeOutpoint.ToStringShort(), nTime,
        CGovernanceVoting::ConvertOutcomeToString(GetOutcome()), CGovernanceVoting::ConvertSignalToString(GetSignal()),
        voteWeight);
}

void CGovernanceVote::UpdateHash() const
{
    // Note: doesn't match serialization

    HashWriter ss{};
    ss << masternodeOutpoint << uint8_t{} << 0xffffffff; // adding dummy values here to match old hashing format
    ss << nParentHash;
    ss << nVoteSignal;
    ss << nVoteOutcome;
    ss << nTime;
    *const_cast<uint256*>(&hash) = ss.GetHash();
}

uint256 CGovernanceVote::GetHash() const
{
    return hash;
}


bool CGovernanceVote::CheckSignature(const CKeyID& keyID) const
{
    const uint256 sigHash{GetSignatureHash()};
    const uint256 fingerprint{SignatureCacheKey(keyID, sigHash, vchSig)};
    if (const auto memoised{m_sig_memo.Lookup(fingerprint)}) {
        return *memoised;
    }

    std::string strError;
    bool valid{false};

    // Harden Spork6 so that it is active on testnet and no other networks
    if (Params().GetChainType() == ChainType::TESTNET) {
        valid = CHashSigner::VerifyHash(sigHash, keyID, vchSig, strError);
        if (!valid) {
            LogPrint(BCLog::GOBJECT, "CGovernanceVote::IsValid -- VerifyHash() failed, error: %s\n", strError);
        }
    } else {
        valid = CMessageSigner::VerifyMessage(keyID, vchSig, GetSignatureString(), strError);
        if (!valid) {
            LogPrint(BCLog::GOBJECT, "CGovernanceVote::IsValid -- VerifyMessage() failed, error: %s\n", strError);
        }
    }

    m_sig_memo.Store(fingerprint, valid);
    return valid;
}

bool CGovernanceVote::CheckSignature(const CBLSPublicKey& pubKey) const
{
    const uint256 sigHash{GetSignatureHash()};
    const uint256 fingerprint{SignatureCacheKey(pubKey, sigHash, vchSig)};
    if (const auto memoised{m_sig_memo.Lookup(fingerprint)}) {
        return *memoised;
    }

    CBLSSignature sig;
    sig.SetBytes(vchSig);
    const bool valid{sig.VerifyInsecure(pubKey, sigHash)};
    if (!valid) {
        LogPrint(BCLog::GOBJECT, "CGovernanceVote::CheckSignature -- VerifyInsecure() failed\n");
    }

    m_sig_memo.Store(fingerprint, valid);
    return valid;
}

bool CGovernanceVote::IsValid(const CDeterministicMNList& tip_mn_list, bool useVotingKey, CDeterministicMNManager* pq_keys) const
{
    const auto max_time{std::chrono::time_point_cast<std::chrono::seconds>(NodeClock::now() + 1h)};
    if (Time() > max_time) {
        LogPrint(BCLog::GOBJECT, "CGovernanceVote::IsValid -- vote is too far ahead of current time - %s - nTime %lli - Max Time %lli\n", GetHash().ToString(), nTime, TicksSinceEpoch<std::chrono::seconds>(max_time));
        return false;
    }

    if (nVoteSignal < VOTE_SIGNAL_NONE || nVoteSignal >= VOTE_SIGNAL_UNKNOWN) {
        LogPrint(BCLog::GOBJECT, "CGovernanceVote::IsValid -- Client attempted to vote on invalid signal(%d) - %s\n",
                 nVoteSignal, GetHash().ToString());
        return false;
    }

    if (nVoteOutcome < VOTE_OUTCOME_NONE || nVoteOutcome >= VOTE_OUTCOME_UNKNOWN) {
        LogPrint(BCLog::GOBJECT, "CGovernanceVote::IsValid -- Client attempted to vote on invalid outcome(%d) - %s\n",
                 nVoteOutcome, GetHash().ToString());
        return false;
    }

    auto dmn = tip_mn_list.GetMNByCollateral(masternodeOutpoint);
    if (!dmn) {
        LogPrint(BCLog::GOBJECT, "CGovernanceVote::IsValid -- Unknown Masternode - %s\n", masternodeOutpoint.ToStringShort());
        return false;
    }

    return IsSignedBy(*dmn, useVotingKey, pq_keys);
}

bool CGovernanceVote::IsSignedBy(const CDeterministicMN& dmn, bool useVotingKey, CDeterministicMNManager* pq_keys) const
{
    // Which key signs is decided by the masternode's entry, not by what the signature looks
    // like: with a lattice key in the entry, the key it stands next to signs no vote alone
    const pqmn::CMnState& pq{dmn.pdmnState->pq};
    if (useVotingKey) {
        if (pq.HasVotingKey()) return CheckLatticeSignature(dmn, pqmn::Role::VOTING, pq_keys);
        return CheckSignature(dmn.pdmnState->keyIDVoting);
    } else {
        if (pq.HasOperatorKey()) return CheckLatticeSignature(dmn, pqmn::Role::OPERATOR, pq_keys);
        return CheckSignature(dmn.pdmnState->pubKeyOperator.Get());
    }
}

bool CGovernanceVote::IsSignedForOtherKeys(const CDeterministicMNList& tip_mn_list, std::optional<bool> use_voting_key) const
{
    const auto dmn{tip_mn_list.GetMNByCollateral(masternodeOutpoint)};
    if (!dmn) return false;
    const pqmn::CMnState& pq{dmn->pdmnState->pq};
    const bool voting_key{use_voting_key.value_or(true)}, operator_key{!use_voting_key.value_or(false)};
    switch (vchSig.size()) {
    case COMPACT_SIG_SIZE:
        return voting_key && pq.HasVotingKey();
    case LATTICE_VOTING_SIG_SIZE:
        return voting_key && !pq.HasVotingKey();
    case BLS_SIG_SIZE:
        return operator_key && pq.HasOperatorKey();
    case LATTICE_OPERATOR_SIG_SIZE:
        return operator_key && !pq.HasOperatorKey();
    }
    return false;
}

bool CGovernanceVote::CheckLatticeSignature(const CDeterministicMN& dmn, pqmn::Role role, CDeterministicMNManager* pq_keys) const
{
    const bool with_bls{role == pqmn::Role::OPERATOR};
    const size_t bls_size{with_bls ? BLS_SIG_SIZE : 0};
    const auto lattice_size{pqmn::RoleSigSize(role)};
    if (!lattice_size || vchSig.size() != bls_size + *lattice_size) return false;

    const uint256& key_id{dmn.pdmnState->pq.KeyIdOf(role)};
    const uint256 sigHash{GetSignatureHash()};
    HashWriter fingerprint_writer{};
    fingerprint_writer << static_cast<uint8_t>(role) << key_id << dmn.proTxHash << sigHash << vchSig;
    if (with_bls) fingerprint_writer.write(MakeByteSpan(dmn.pdmnState->pubKeyOperator.Get().ToBytes()));
    const uint256 fingerprint{fingerprint_writer.GetHash()};
    if (const auto memoised{m_sig_memo.Lookup(fingerprint)}) {
        return *memoised;
    }

    const auto key{pq_keys != nullptr ? pq_keys->GetPqKey(key_id) : nullptr};
    if (key == nullptr) {
        // Not a verdict on the vote: the key is in a block this node has not read
        LogPrint(BCLog::GOBJECT, "CGovernanceVote::%s -- lattice key %s not known\n", __func__, key_id.ToString());
        return false;
    }

    const Span<const uint8_t> sig{vchSig};
    bool valid{pqmn::Verify(role, *key,
                            pqmn::VoteMessage(pqmn::ChainId(pq_keys->ConsensusParams()), role, dmn.proTxHash, sigHash),
                            sig.subspan(bls_size))};
    if (valid && with_bls) {
        CBLSSignature bls_sig;
        bls_sig.SetBytes(sig.first(BLS_SIG_SIZE));
        valid = bls_sig.VerifyInsecure(dmn.pdmnState->pubKeyOperator.Get(), sigHash);
    }
    if (!valid) {
        LogPrint(BCLog::GOBJECT, "CGovernanceVote::%s -- verification failed\n", __func__);
    }
    m_sig_memo.Store(fingerprint, valid);
    return valid;
}

bool CGovernanceVote::LacksLatticeKey(const CDeterministicMNList& tip_mn_list, CDeterministicMNManager* pq_keys) const
{
    const auto dmn{tip_mn_list.GetMNByCollateral(masternodeOutpoint)};
    if (!dmn || pq_keys == nullptr) return false;
    const pqmn::CMnState& pq{dmn->pdmnState->pq};
    return (pq.HasVotingKey() && pq_keys->GetPqKey(pq.votingKeyId) == nullptr) ||
           (pq.HasOperatorKey() && pq_keys->GetPqKey(pq.operatorKeyId) == nullptr);
}

bool CGovernanceVote::IsValidForUnknownParent(const CDeterministicMNList& tip_mn_list, CDeterministicMNManager* pq_keys) const
{
    if (nVoteSignal == VOTE_SIGNAL_FUNDING && IsValid(tip_mn_list, /*useVotingKey=*/true, pq_keys)) {
        return true;
    }
    return IsValid(tip_mn_list, /*useVotingKey=*/false, pq_keys);
}


bool operator==(const CGovernanceVote& vote1, const CGovernanceVote& vote2)
{
    bool fResult = ((vote1.masternodeOutpoint == vote2.masternodeOutpoint) &&
                    (vote1.nParentHash == vote2.nParentHash) &&
                    (vote1.nVoteOutcome == vote2.nVoteOutcome) &&
                    (vote1.nVoteSignal == vote2.nVoteSignal) &&
                    (vote1.nTime == vote2.nTime));
    return fResult;
}
