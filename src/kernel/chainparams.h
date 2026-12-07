// Copyright (c) 2010 Satoshi Nakamoto
// Copyright (c) 2009-2021 The Bitcoin Core developers
// Copyright (c) 2014-2025 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_KERNEL_CHAINPARAMS_H
#define BITCOIN_KERNEL_CHAINPARAMS_H

#include <consensus/params.h>
#include <kernel/messagestartchars.h>
#include <llmq/params.h>
#include <primitives/block.h>
#include <uint256.h>
#include <util/chaintype.h>
#include <util/hash_type.h>
#include <util/vector.h>

#include <cstdint>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <unordered_map>
#include <vector>

typedef std::map<int, uint256> MapCheckpoints;

struct CCheckpointData {
    MapCheckpoints mapCheckpoints;

    int GetHeight() const {
        const auto& final_checkpoint = mapCheckpoints.rbegin();
        return final_checkpoint->first /* height */;
    }
};

struct AssumeutxoHash : public BaseHash<uint256> {
    explicit AssumeutxoHash(const uint256& hash) : BaseHash(hash) {}
};

struct EvoSnapshotHash : public BaseHash<uint256> {
    explicit EvoSnapshotHash(const uint256& hash) : BaseHash(hash) {}
};

/**
 * Holds configuration for use during UTXO snapshot load and validation. The contents
 * here are security critical, since they dictate which UTXO snapshots are recognized
 * as valid.
 */
struct AssumeutxoData {
    int height;

    //! The expected hash of the deserialized UTXO set.
    AssumeutxoHash hash_serialized;

    //! The expected single-SHA256 hash of the canonical Dash evo section.
    EvoSnapshotHash evo_hash;

    //! Used to populate the nChainTx value, which is used during BlockManager::LoadBlockIndex().
    //!
    //! We need to hardcode the value here because this is computed cumulatively using block data,
    //! which we do not necessarily have at the time of snapshot load.
    unsigned int nChainTx;

    //! The hash of the base block for this snapshot. Used to refer to assumeutxo data
    //! prior to having a loaded blockindex.
    uint256 blockhash;
};

/**
 * Holds various statistics on transactions within a chain. Used to estimate
 * verification progress during chain sync.
 *
 * See also: CChainParams::TxData, GuessVerificationProgress.
 */
struct ChainTxData {
    int64_t nTime;
    int64_t nTxCount;
    double dTxRate;
};

/**
 * CChainParams defines various tweakable parameters of a given instance of the
 * Dash system.
 */
class CChainParams
{
public:
    enum Base58Type {
        PUBKEY_ADDRESS,
        SCRIPT_ADDRESS,
        SECRET_KEY,     // BIP16
        EXT_PUBLIC_KEY, // BIP32
        EXT_SECRET_KEY, // BIP32

        MAX_BASE58_TYPES
    };

    const Consensus::Params& GetConsensus() const { return consensus; }
    const MessageStartChars& MessageStart() const { return pchMessageStart; }
    uint16_t GetDefaultPort() const { return nDefaultPort; }
    uint16_t GetDefaultPlatformP2PPort() const { return nDefaultPlatformP2PPort; }
    uint16_t GetDefaultPlatformHTTPPort() const { return nDefaultPlatformHTTPPort; }

    const CBlock& GenesisBlock() const { return genesis; }
    const CBlock& DevNetGenesisBlock() const { return devnetGenesis; }
    /** Default value for -checkmempool and -checkblockindex argument */
    bool DefaultConsistencyChecks() const { return fDefaultConsistencyChecks; }
    /** Require addresses specified with "-externalip" parameter to be routable */
    bool RequireRoutableExternalIP() const { return fRequireRoutableExternalIP; }
    /** If this chain allows time to be mocked */
    bool IsMockableChain() const { return m_is_mockable_chain; }
    /** If this chain is exclusively used for testing */
    bool IsTestChain() const { return m_chain_type != ChainType::MAIN; }
    uint64_t PruneAfterHeight() const { return nPruneAfterHeight; }
    /** Block files containing a block-height within MinBlocksToKeep() of ActiveChain().Tip() will not be pruned. */
    int MinBlocksToKeep() const { return m_min_blocks_to_keep; }
    /** Minimum free space (in GB) needed for data directory */
    uint64_t AssumedBlockchainSize() const { return m_assumed_blockchain_size; }
    /** Minimum free space (in GB) needed for data directory when pruned; Does not include prune target*/
    uint64_t AssumedChainStateSize() const { return m_assumed_chain_state_size; }
    /** Whether it is possible to mine blocks on demand (no retargeting) */
    bool MineBlocksOnDemand() const { return consensus.fPowNoRetargeting; }
    /** Allow multiple addresses to be selected from the same network group (e.g. 192.168.x.x) */
    bool AllowMultipleAddressesFromGroup() const { return fAllowMultipleAddressesFromGroup; }
    /** How long to wait until we allow retrying of a LLMQ connection  */
    int LLMQConnectionRetryTimeout() const { return nLLMQConnectionRetryTimeout; }
    /** Return the chain type string */
    std::string GetChainTypeString() const { return ChainTypeToString(m_chain_type); }
    /** Return the chain type */
    ChainType GetChainType() const { return m_chain_type; }
    /** Return the list of hostnames to look up for DNS seeds */
    const std::vector<std::string>& DNSSeeds() const { return vSeeds; }
    const std::vector<unsigned char>& Base58Prefix(Base58Type type) const { return base58Prefixes[type]; }
    /** DIP-18 Platform address bech32m HRP: "dash" on mainnet, "tdash" on test chains */
    const std::string& Bech32PlatformHRP() const { return bech32_platform_hrp; }
    /** BIP 350 address HRP of Dash Core outputs: "ds" on mainnet, "tds" on testnet and devnets, "dsrt" on regtest.
     *  Must not begin with Bech32PlatformHRP(): strings that do are read as Platform addresses. */
    const std::string& Bech32HRP() const { return bech32_hrp; }
    int ExtCoinType() const { return nExtCoinType; }
    const std::vector<uint8_t>& FixedSeeds() const { return vFixedSeeds; }
    const CCheckpointData& Checkpoints() const { return checkpointData; }

    std::optional<AssumeutxoData> AssumeutxoForHeight(int height) const
    {
        return FindFirst(m_assumeutxo_data, [&](const auto& d) { return d.height == height; });
    }
    std::optional<AssumeutxoData> AssumeutxoForBlockhash(const uint256& blockhash) const
    {
        return FindFirst(m_assumeutxo_data, [&](const auto& d) { return d.blockhash == blockhash; });
    }

    const ChainTxData& TxData() const { return chainTxData; }
    void UpdateDIP3Parameters(int nActivationHeight, int nEnforcementHeight);
    void UpdateDIP8Parameters(int nActivationHeight);
    void UpdateBudgetParameters(int nMasternodePaymentsStartBlock, int nBudgetPaymentsStartBlock, int nSuperblockStartBlock);
    void UpdateLLMQInstantSend(Consensus::LLMQType llmqType);
    /**
     * Validate params for Masternodes EHF
     *
     * @param[in] nBit The version bit to update
     * @param[in] timePast The block time to validate if release is already time-outed
     * @return Whether params are legit and params are updated (if release is known)
     */
    bool IsValidMNActivation(int nBit, int64_t timePast) const;
    int PoolMinParticipants() const { return nPoolMinParticipants; }
    int PoolMaxParticipants() const { return nPoolMaxParticipants; }
    int FulfilledRequestExpireTime() const { return nFulfilledRequestExpireTime; }
    const std::string& SporkAddress() const { return strSporkAddress; }
    int CreditPoolPeriodBlocks() const { return nCreditPoolPeriodBlocks; }
    [[nodiscard]] std::optional<Consensus::LLMQParams> GetLLMQ(Consensus::LLMQType llmqType) const;
    /** Blocks before the tip at which the quorum that signs is chosen (llmq::SIGN_HEIGHT_OFFSET). */
    static constexpr int PQ_SIGN_HEIGHT_OFFSET{8};
    /**
     * The shortest grace period before ECDSA is retired that this chain's InstantSend quorums
     * allow: two of their DKG cycles, the mining window of a cycle and the signing offset.
     * The quorums of a cycle are in the chain by the end of its mining window, and a quorum is
     * chosen for a signature by the chain as it was that many blocks before the tip. With this
     * much between the event and the retirement, wherever in a cycle the event falls, the
     * quorums of two cycles that began at or after the event can be chosen at the last tip
     * before the first block for which ECDSA is retired, and no later than that: one failed
     * DKG does not leave a quorum from before the event signing locks when ECDSA is retired.
     * The number is exact, with nothing to spare.
     */
    [[nodiscard]] int MinPQRetirementGrace() const;

    /**
     * VersionBitsParameters holds activation parameters
     *
     * Dash extends the upstream struct with the additional (optional) BIP9
     * parameters accepted by -vbparams. A value of -1 means "keep the value
     * the chain already defines for this deployment".
     */
    struct VersionBitsParameters {
        int64_t start_time;
        int64_t timeout;
        int min_activation_height;
        int64_t window_size{-1};
        int64_t threshold_start{-1};
        int64_t threshold_min{-1};
        int64_t falloff_coeff{-1};
        int64_t use_ehf{-1};
    };

    /**
     * LLMQParameters holds the tweakable size and threshold of a test/devnet LLMQ
     */
    struct LLMQParameters {
        int size;
        int threshold;
    };

    /**
     * DIP3Parameters holds the DIP3 activation and enforcement heights
     */
    struct DIP3Parameters {
        int activation_height;
        int enforcement_height;
    };

    /**
     * BudgetParameters holds the masternode, budget and superblock start heights
     */
    struct BudgetParameters {
        int masternode_payments_start_block;
        int budget_payments_start_block;
        int superblock_start_block;
    };

    /**
     * AdaptiveBlockSizeOptions holds the regtest-only rates and ceiling of the adaptive block size
     * limit, so that a test can move the limit in a few blocks. The rules come into force with
     * DEPLOYMENT_PQAI on every chain.
     */
    struct AdaptiveBlockSizeOptions {
        std::optional<uint64_t> ceiling_bytes{};
        std::optional<uint64_t> gamma_reciprocal{};
        std::optional<uint64_t> theta_reciprocal{};

        //! Whether a chain can be built from these values
        [[nodiscard]] bool IsValid() const;
    };

    /**
     * PQOptions holds the post-quantum output settings a devnet or regtest can override.
     */
    struct PQOptions {
        std::optional<int> retirement_grace{};
        std::optional<int> masternode_payout_height{};
        std::optional<bool> masternode_payouts_with_retirement{};
        std::optional<std::vector<unsigned char>> test_tripwire_key{};
    };

    /**
     * Startup parameters of the quorums on BLS24-509, for the chains that can turn them on.
     */
    //! Regtest only, for tests that cannot run without them (no Platform or InstantSend quorum of the curve, the
    //! share of keys, the PoSe height of a type): every other network has the values of its own parameters
    struct Bls24Options {
        //! -testactivationheight=pqai2@<height>: active from that height, with no signal
        std::optional<int> pqai2_activation_height{};
        //! Share of the valid masternodes, in percent, that must hold a key on BLS24-509
        std::optional<int> min_key_percent{};
        //! Names of the BLS24-509 quorums that take over InstantSend and Platform, or "none" to leave the role
        //! with its BLS12-381 quorum
        std::optional<std::string> llmq_dip0024_instantsend{};
        std::optional<std::string> llmq_platform{};
        //! "<quorum name>:<height>" for each quorum type on BLS24-509 whose mined commitments penalise
        //! the members they leave out from that height, or not at all if the height is negative
        std::vector<std::string> dkg_pose{};
    };

    /**
     * DevNetOptions holds configurations for creating a devnet CChainParams.
     */
    struct DevNetOptions {
        //! Name of the devnet, it is part of the devnet genesis block
        std::string name{};
        std::optional<int> minimum_difficulty_blocks{};
        std::optional<int> high_subsidy_blocks{};
        std::optional<int> high_subsidy_factor{};
        std::optional<int64_t> pow_target_spacing{};
        //! Names of the LLMQs to use for the given purpose, resolved against the
        //! quorums this chain knows about
        std::optional<std::string> llmq_chainlocks{};
        std::optional<std::string> llmq_dip0024_instantsend{};
        std::optional<std::string> llmq_platform{};
        std::optional<std::string> llmq_mnhf{};
        std::optional<LLMQParameters> llmq_devnet_parameters{};
        PQOptions pq{};
    };

    /**
     * RegTestOptions holds configurations for creating a regtest CChainParams.
     */
    struct RegTestOptions {
        std::unordered_map<Consensus::DeploymentPos, VersionBitsParameters> version_bits_parameters{};
        std::unordered_map<Consensus::BuriedDeployment, int> activation_heights{};
        PQOptions pq{};
        bool fastprune{false};
        std::optional<DIP3Parameters> dip3_parameters{};
        std::optional<BudgetParameters> budget_parameters{};
        //! Size and threshold overrides for LLMQ_TEST, LLMQ_TEST_INSTANTSEND and LLMQ_TEST_PLATFORM
        std::unordered_map<Consensus::LLMQType, LLMQParameters> llmq_test_parameters{};
        //! Name of the LLMQ to use for InstantSend (DIP0024)
        std::optional<std::string> llmq_dip0024_instantsend{};
        std::optional<AdaptiveBlockSizeOptions> adaptive_blocksize{};
        Bls24Options bls24{};
        //! A checkpoint above the genesis block, for the rules that read the last checkpoint of a release
        std::optional<std::pair<int, uint256>> checkpoint{};
        //! Extra exact snapshot authorizations
        std::vector<AssumeutxoData> assumeutxo_data{};
    };

    static std::unique_ptr<const CChainParams> RegTest(const RegTestOptions& options);
    static std::unique_ptr<const CChainParams> DevNet(const DevNetOptions& options);
    static std::unique_ptr<const CChainParams> Main();
    static std::unique_ptr<const CChainParams> TestNet();

protected:
    CChainParams() {}

    void UpdateAdaptiveBlockSize(const std::optional<AdaptiveBlockSizeOptions>& opts);
    void ApplyPQOptions(const PQOptions& opts);
    /** Every chain but regtest refuses a grace period below MinPQRetirementGrace(). */
    void CheckPQRetirementGrace() const;

    Consensus::Params consensus;
    MessageStartChars pchMessageStart;
    uint16_t nDefaultPort;
    uint64_t nPruneAfterHeight;
    /// Four days of blocks (2304) on every network but regtest. Validation reads older blocks from disk:
    /// a credit pool is rebuilt from its newest daily snapshot, reading the block one withdrawal window
    /// before each block since it, and rotated LLMQ modifiers read the work block of earlier cycles.
    /// Regtest keeps Bitcoin Core's 288 for the upstream pruning tests.
    int m_min_blocks_to_keep{288};
    uint64_t m_assumed_blockchain_size;
    uint64_t m_assumed_chain_state_size;
    std::vector<std::string> vSeeds;
    std::vector<unsigned char> base58Prefixes[MAX_BASE58_TYPES];
    std::string bech32_platform_hrp;
    std::string bech32_hrp;
    int nExtCoinType;
    ChainType m_chain_type;
    CBlock genesis;
    CBlock devnetGenesis;
    std::vector<uint8_t> vFixedSeeds;
    bool fDefaultConsistencyChecks;
    bool fRequireRoutableExternalIP;
    bool fAllowMultipleAddressesFromGroup;
    bool m_is_mockable_chain;
    int nLLMQConnectionRetryTimeout;
    CCheckpointData checkpointData;
    std::vector<AssumeutxoData> m_assumeutxo_data;
    ChainTxData chainTxData;
    int nPoolMinParticipants;
    int nPoolMaxParticipants;
    int nFulfilledRequestExpireTime;
    std::string strSporkAddress;
    uint16_t nDefaultPlatformP2PPort;
    uint16_t nDefaultPlatformHTTPPort;
    /// The number of blocks the credit pool tracks; 576 (one day) on mainnet, reduced on regtest
    int nCreditPoolPeriodBlocks;

    void AddLLMQ(Consensus::LLMQType llmqType);
    //! Applies the test parameters of regtest
    void ApplyBls24Options(const Bls24Options& opts);
};

#endif // BITCOIN_KERNEL_CHAINPARAMS_H
