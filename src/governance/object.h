// Copyright (c) 2014-2025 The Dash Core developers
// Distributed under the MIT/X11 software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_GOVERNANCE_OBJECT_H
#define BITCOIN_GOVERNANCE_OBJECT_H

#include <consensus/amount.h>
#include <governance/common.h>
#include <governance/vote.h>
#include <governance/votedb.h>
#include <kernel/cs_main.h> // IWYU pragma: export
#include <primitives/transaction.h>
#include <serialize.h>
#include <sync.h>
#include <uint256.h>
#include <univalue.h>
#include <util/time.h>

#include <exception>
#include <ios>
#include <iosfwd>
#include <map>
#include <set>
#include <stddef.h>
#include <stdint.h>
#include <string>
#include <vector>

namespace governance {
class CollateralSource;
} // namespace governance
class CDeterministicMN;
class CDeterministicMNManager;
template <typename C>
class Span;

class CBLSPublicKey;
class CDeterministicMNList;
class ChainstateManager;
class ValidationSignals;
class CMasternodeMetaMan;
struct RPCResult;

enum governance_exception_type_enum_t {
    /// Default value, normally indicates no exception condition occurred
    GOVERNANCE_EXCEPTION_NONE = 0,
    /// Unusual condition requiring no caller action
    GOVERNANCE_EXCEPTION_WARNING = 1,
    /// Requested operation cannot be performed
    GOVERNANCE_EXCEPTION_PERMANENT_ERROR = 2,
    /// Requested operation not currently possible, may resubmit later
    GOVERNANCE_EXCEPTION_TEMPORARY_ERROR = 3,
    /// Unexpected error (ie. should not happen unless there is a bug in the code)
    GOVERNANCE_EXCEPTION_INTERNAL_ERROR = 4
};

std::ostream& operator<<(std::ostream& os, governance_exception_type_enum_t eType);

/**
 * A class which encapsulates information about a governance exception condition
 *
 * Derives from std::exception so is suitable for throwing
 * (ie. will be caught by a std::exception handler) but may also be used as a
 * normal object.
 */
class CGovernanceException : public std::exception
{
private:
    std::string strMessage;

    governance_exception_type_enum_t eType;

    int nNodePenalty;

public:
    explicit CGovernanceException(const std::string& strMessageIn = "",
        governance_exception_type_enum_t eTypeIn = GOVERNANCE_EXCEPTION_NONE,
        int nNodePenaltyIn = 0);

    ~CGovernanceException() noexcept override = default;

    const char* what() const noexcept override
    {
        return strMessage.c_str();
    }

    const std::string& GetMessage() const
    {
        return strMessage;
    }

    governance_exception_type_enum_t GetType() const
    {
        return eType;
    }

    int GetNodePenalty() const
    {
        return nNodePenalty;
    }
};

static constexpr double GOVERNANCE_FILTER_FP_RATE = 0.001;
static constexpr int64_t GOVERNANCE_FEE_CONFIRMATIONS = 6;
static constexpr int64_t GOVERNANCE_MIN_RELAY_FEE_CONFIRMATIONS = 1;
static constexpr std::chrono::hours GOVERNANCE_UPDATE_MIN{1};

// FOR SEEN MAP ARRAYS - GOVERNANCE OBJECTS AND VOTES
enum class SeenObjectStatus {
    Valid = 0,
    ErrorInvalid,
    Executed,
    Unknown
};

struct vote_instance_t {
    vote_outcome_enum_t eOutcome;
    NodeSeconds last_update;
    int64_t nCreationTime;

    explicit vote_instance_t(vote_outcome_enum_t eOutcomeIn = VOTE_OUTCOME_NONE, NodeSeconds last_update_in = {}, int64_t nCreationTimeIn = 0) :
        eOutcome(eOutcomeIn),
        last_update(last_update_in),
        nCreationTime(nCreationTimeIn)
    {
    }

    SERIALIZE_METHODS(vote_instance_t, obj)
    {
        int nOutcome;
        SER_WRITE(obj, nOutcome = int(obj.eOutcome));
        // Preserve the historical integer Unix-seconds representation on disk.
        READWRITE(nOutcome, Using<ChronoFormatter<int64_t>>(obj.last_update), obj.nCreationTime);
        SER_READ(obj, obj.eOutcome = vote_outcome_enum_t(nOutcome));
    }
};

using vote_instance_m_t = std::map<int, vote_instance_t>;

struct vote_rec_t {
    vote_instance_m_t mapInstances;

    SERIALIZE_METHODS(vote_rec_t, obj)
    {
        READWRITE(obj.mapInstances);
    }
};

/**
* Governance Object
*
*/

class CGovernanceObject
{
public: // Types
    using vote_m_t = std::map<COutPoint, vote_rec_t>;

public:
    /// critical section to protect the inner data structures
    mutable Mutex cs;

private:
    Governance::Object m_obj;

    /// time this object was marked for deletion
    int64_t nDeletionTime GUARDED_BY(cs){0};

    /// is valid by blockchain
    bool fCachedLocalValidity{false};
    std::string strLocalValidityError;

    // VARIOUS FLAGS FOR OBJECT / SET VIA MASTERNODE VOTING

    /// true == minimum network support has been reached for this object to be funded (doesn't mean it will for sure though)
    bool fCachedFunding GUARDED_BY(cs){false};

    /// true == minimum network has been reached flagging this object as a valid and understood governance object (e.g, the serialized data is correct format, etc)
    bool fCachedValid GUARDED_BY(cs){true};

    /// true == minimum network support has been reached saying this object should be deleted from the system entirely
    bool fCachedDelete GUARDED_BY(cs){false};

    /** true == minimum network support has been reached flagging this object as endorsed by an elected representative body
     * (e.g. business review board / technical review board /etc)
     */
    bool fCachedEndorsed GUARDED_BY(cs){false};

    /// object was updated and cached values should be updated soon
    bool fDirtyCache GUARDED_BY(cs){true};

    /// Object is no longer of interest
    bool fExpired GUARDED_BY(cs){false};

    /// Failed to parse object data
    bool fUnparsable{false};

    vote_m_t mapCurrentMNVotes GUARDED_BY(cs);

    CGovernanceObjectVoteFile fileVotes GUARDED_BY(cs);

public:
    CGovernanceObject();
    CGovernanceObject(const uint256& nHashParentIn, int nRevisionIn, int64_t nTime, const uint256& nCollateralHashIn, const std::string& strDataHexIn);
    CGovernanceObject(const uint256& nHashParentIn, int nRevisionIn, NodeClock::time_point time, const uint256& nCollateralHashIn, const std::string& strDataHexIn);
    CGovernanceObject(const CGovernanceObject& other);
    template <typename Stream>
    CGovernanceObject(deserialize_type, Stream& s) { s >> *this; }

    // Getters
    bool IsSetCachedFunding() const EXCLUSIVE_LOCKS_REQUIRED(!cs) { return WITH_LOCK(cs, return fCachedFunding); }
    bool IsSetCachedValid() const EXCLUSIVE_LOCKS_REQUIRED(!cs) { return WITH_LOCK(cs, return fCachedValid); }
    bool IsSetCachedDelete() const EXCLUSIVE_LOCKS_REQUIRED(!cs) { return WITH_LOCK(cs, return fCachedDelete); }
    bool IsSetCachedEndorsed() const EXCLUSIVE_LOCKS_REQUIRED(!cs) { return WITH_LOCK(cs, return fCachedEndorsed); }
    bool IsSetDirtyCache() const EXCLUSIVE_LOCKS_REQUIRED(!cs) { return WITH_LOCK(cs, return fDirtyCache); }
    bool IsSetExpired() const EXCLUSIVE_LOCKS_REQUIRED(!cs)
    {
        return WITH_LOCK(cs, return fExpired);
    }
    GovernanceObject GetObjectType() const { return m_obj.type; }
    NodeSeconds CreationTime() const { return NodeSeconds{std::chrono::seconds{m_obj.time}}; }
    int64_t GetCreationTime() const { return m_obj.time; }
    int64_t GetDeletionTime() const EXCLUSIVE_LOCKS_REQUIRED(!cs)
    {
        return WITH_LOCK(cs, return nDeletionTime);
    }

    const CGovernanceObjectVoteFile& GetVoteFile() const EXCLUSIVE_LOCKS_REQUIRED(cs)
    {
        AssertLockHeld(cs);
        return fileVotes;
    }
    const COutPoint& GetMasternodeOutpoint() const { return m_obj.masternodeOutpoint; }
    const Governance::Object& Object() const { return m_obj; }
    const uint256& GetCollateralHash() const { return m_obj.collateralHash; }

    // Setters
    void SetExpired() EXCLUSIVE_LOCKS_REQUIRED(!cs)
    {
        WITH_LOCK(cs, fExpired = true);
    }
    void SetMasternodeOutpoint(const COutPoint& outpoint);
    void SetSignature(Span<const uint8_t> sig);
    size_t GetSignatureSize() const { return m_obj.vchSig.size(); }

    // Signature related functions
    bool CheckSignature(const CBLSPublicKey& pubKey) const;
    /** For a masternode whose entry names a lattice operator key: the signature of its BLS
     *  key followed by the one of that key */
    bool CheckLatticeSignature(const CDeterministicMN& dmn, CDeterministicMNManager& pq_keys) const;
    /** Whether this is a trigger of a masternode whose lattice operator key this node does not
     *  have: it cannot be judged here, and whoever sent it did nothing wrong */
    bool LacksLatticeKey(const CDeterministicMNList& tip_mn_list, CDeterministicMNManager& pq_keys) const;
    /** Whether the operator keys that `dmn`'s entry names signed this trigger: the BLS key, and
     *  the lattice key as well where the entry has one. */
    bool IsSignedBy(const CDeterministicMN& dmn, CDeterministicMNManager& pq_keys) const;
    /** Whether this is a trigger whose signature has the size of both operator keys while its
     *  masternode's entry in `tip_mn_list` names no lattice key, or the reverse: it was signed a
     *  block before or after that key was registered, and whoever sent it did nothing wrong */
    bool IsSignedForOtherKeys(const CDeterministicMNList& tip_mn_list) const;
    /** Whether this trigger counts for a block that builds on `mn_list`: its masternode is in
     *  that list and the operator keys named there signed it. */
    bool IsSignedByMasternodeOf(const CDeterministicMNList& mn_list, CDeterministicMNManager& pq_keys) const;
    uint256 GetSignatureHash() const;

    // CORE OBJECT FUNCTIONS

    /// `collateral` is where proposal collateral is looked up when `fCheckCollateral` is set
    bool IsValidLocally(const CDeterministicMNList& tip_mn_list, const ChainstateManager& chainman,
                        const governance::CollateralSource* collateral, std::string& strError,
                        bool fCheckCollateral) const EXCLUSIVE_LOCKS_REQUIRED(::cs_main);

    bool IsValidLocally(const CDeterministicMNList& tip_mn_list, const ChainstateManager& chainman,
                        const governance::CollateralSource* collateral, std::string& strError,
                        bool& fMissingConfirmations, bool fCheckCollateral) const EXCLUSIVE_LOCKS_REQUIRED(::cs_main);

    /// Check the collateral transaction for the budget proposal/finalized budget
    bool IsCollateralValid(const governance::CollateralSource* collateral, const ChainstateManager& chainman,
                           std::string& strError, bool& fMissingConfirmations) const EXCLUSIVE_LOCKS_REQUIRED(::cs_main);

    void UpdateLocalValidity(const CDeterministicMNList& tip_mn_list, const ChainstateManager& chainman)
        EXCLUSIVE_LOCKS_REQUIRED(::cs_main);

    /** `signers`: see GetAbsoluteYesCount() */
    void UpdateSentinelVariables(const CDeterministicMNList& tip_mn_list, CDeterministicMNManager* signers = nullptr)
        EXCLUSIVE_LOCKS_REQUIRED(!cs);

    void PrepareDeletion(int64_t nDeletionTime_) EXCLUSIVE_LOCKS_REQUIRED(!cs)
    {
        LOCK(cs);
        MarkForDeletion(nDeletionTime_);
    }

    CAmount GetMinCollateralFee() const;

    UniValue GetJSONObject() const;

    uint256 GetHash() const;
    uint256 GetDataHash() const;

    // GET VOTE COUNT FOR SIGNAL

    /** `signers`: when given, a vote counts only if the keys its masternode has in
     *  `tip_mn_list` signed it (lattice keys are read from `signers`). That is how a tally
     *  that decides a block reads the list of the block's parent: it then depends on the votes
     *  the node holds and on that list, not on when a vote arrived or on whether the votes of
     *  a masternode whose keys changed have been cleaned up yet. */
    int GetAbsoluteYesCount(const CDeterministicMNList& tip_mn_list, vote_signal_enum_t eVoteSignalIn,
                            CDeterministicMNManager* signers = nullptr) const
        EXCLUSIVE_LOCKS_REQUIRED(!cs);
    int GetYesCount(const CDeterministicMNList& tip_mn_list, vote_signal_enum_t eVoteSignalIn) const
        EXCLUSIVE_LOCKS_REQUIRED(!cs);
    int GetNoCount(const CDeterministicMNList& tip_mn_list, vote_signal_enum_t eVoteSignalIn) const
        EXCLUSIVE_LOCKS_REQUIRED(!cs);
    int GetAbstainCount(const CDeterministicMNList& tip_mn_list, vote_signal_enum_t eVoteSignalIn) const
        EXCLUSIVE_LOCKS_REQUIRED(!cs);
    /** Whether the current vote of `dmn` for the signal has the outcome given and is signed by the keys its entry names */
    bool HasCurrentVoteSignedBy(const CDeterministicMN& dmn, vote_signal_enum_t eVoteSignalIn,
                                vote_outcome_enum_t eVoteOutcomeIn, CDeterministicMNManager& pq_keys) const
        EXCLUSIVE_LOCKS_REQUIRED(!cs);

    struct UniqueVoterCount {
        uint16_t m_regular{0};
        uint16_t m_evo{0};
    };
    UniqueVoterCount GetUniqueVoterCount(const CDeterministicMNList& tip_mn_list, vote_signal_enum_t eVoteSignalIn) const
        EXCLUSIVE_LOCKS_REQUIRED(!cs);

    bool GetCurrentMNVotes(const COutPoint& mnCollateralOutpoint, vote_rec_t& voteRecord) const
        EXCLUSIVE_LOCKS_REQUIRED(!cs);

    // FUNCTIONS FOR DEALING WITH DATA STRING

    std::string GetDataAsHexString() const;
    std::string GetDataAsPlainString() const;

    // SERIALIZER

    template<typename Stream>
    void Serialize(Stream& s) const EXCLUSIVE_LOCKS_REQUIRED(!cs)
    {
        // SERIALIZE DATA FOR SAVING/LOADING OR NETWORK FUNCTIONS
        s << m_obj;
        const GovernanceSerParams& params = s.template GetParams<GovernanceSerParams>();
        if (params.fmt == GovernanceSerParams::Format::Disk) {
            // Only include these for the disk file format
            LOCK(cs);
            s << nDeletionTime << fExpired << mapCurrentMNVotes << fileVotes;
        }
    }

    template<typename Stream>
    void Unserialize(Stream& s) EXCLUSIVE_LOCKS_REQUIRED(!cs)
    {
        const GovernanceSerParams& params = s.template GetParams<GovernanceSerParams>();
        if (params.fmt == GovernanceSerParams::Format::Disk || params.lattice) {
            m_obj.UnserializeWithLatticeSignature(s);
            // From the network only a trigger has the longer signature, and only at its one size
            if (params.fmt == GovernanceSerParams::Format::Network && m_obj.vchSig.size() > Governance::Object::MAX_SIGNATURE_SIZE &&
                (m_obj.type != GovernanceObject::TRIGGER ||
                 m_obj.vchSig.size() != Governance::Object::MAX_LATTICE_SIGNATURE_SIZE)) {
                throw std::ios_base::failure("bad governance object signature size");
            }
        } else {
            s >> m_obj;
        }
        if (params.fmt == GovernanceSerParams::Format::Disk) {
            // Only include these for the disk file format
            LOCK(cs);
            s >> nDeletionTime >> fExpired >> mapCurrentMNVotes >> fileVotes;
        }
        // AFTER DESERIALIZATION OCCURS, CACHED VARIABLES MUST BE CALCULATED MANUALLY
    }

    // JSON emitters/help
    [[nodiscard]] UniValue GetInnerJson() const;

    [[nodiscard]] static RPCResult GetStateJsonHelp(const std::string& key, bool optional, const std::string& local_valid_key);
    [[nodiscard]] UniValue GetStateJson(const ChainstateManager& chainman, const CDeterministicMNList& tip_mn_list, const std::string& local_valid_key) const
        EXCLUSIVE_LOCKS_REQUIRED(!cs);

    [[nodiscard]] static RPCResult GetVotesJsonHelp(const std::string& key, bool optional);
    [[nodiscard]] UniValue GetVotesJson(const CDeterministicMNList& tip_mn_list, vote_signal_enum_t signal) const
        EXCLUSIVE_LOCKS_REQUIRED(!cs);

    // FUNCTIONS FOR DEALING WITH DATA STRING
    void LoadData();
    void GetData(UniValue& objResult) const;

    bool ProcessVote(CMasternodeMetaMan& mn_metaman, ValidationSignals* signals, bool fRateChecksEnabled,
                     const CDeterministicMNList& tip_mn_list, const CGovernanceVote& vote, CGovernanceException& exception,
                     CDeterministicMNManager* pq_keys = nullptr, bool by_current_keys = false) EXCLUSIVE_LOCKS_REQUIRED(!cs);

    // Revalidate all votes from this MN and delete them if validation fails.
    // This is the case for DIP3 MNs that changed voting or operator keys and
    // also for MNs that were removed from the list completely.
    // Returns deleted vote hashes.
    std::set<uint256> RemoveInvalidVotes(const CDeterministicMNList& tip_mn_list, const COutPoint& mnOutpoint,
                                         CDeterministicMNManager* pq_keys = nullptr) EXCLUSIVE_LOCKS_REQUIRED(!cs);

private:
    int CountMatchingVotes(const CDeterministicMNList& tip_mn_list, vote_signal_enum_t eVoteSignalIn,
                           vote_outcome_enum_t eVoteOutcomeIn, CDeterministicMNManager* signers = nullptr) const
        EXCLUSIVE_LOCKS_REQUIRED(cs);
    //! Whether the vote recorded for `outpoint` on this object (`hash`) is signed by the keys `dmn`'s entry names
    bool IsRecordedVoteSignedBy(const CDeterministicMN& dmn, const COutPoint& outpoint, const uint256& hash,
                                vote_signal_enum_t eVoteSignalIn, vote_outcome_enum_t eVoteOutcomeIn, int64_t nCreationTime,
                                CDeterministicMNManager* signers) const EXCLUSIVE_LOCKS_REQUIRED(cs);

    void MarkForDeletion(int64_t nDeletionTime_) EXCLUSIVE_LOCKS_REQUIRED(cs)
    {
        fCachedDelete = true;
        if (nDeletionTime == 0) {
            nDeletionTime = nDeletionTime_;
        }
    }
};

namespace governance {
/**
 * Validate the serialized proposal data (hex-encoded JSON).
 * Returns true on success. On failure, returns false and fills strErrorOut
 * with a semicolon-delimited list of detected issues.
 */
bool ValidateProposal(const std::string& strDataHex, std::string& strErrorOut,
                      bool fCheckExpiration = true, bool fAllowScript = true);
} // namespace governance

#endif // BITCOIN_GOVERNANCE_OBJECT_H
