// Copyright (c) 2009-2022 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_CORE_IO_H
#define BITCOIN_CORE_IO_H

#include <consensus/amount.h>
#include <util/result.h>

#include <cstdint>
#include <string>
#include <vector>

class CBlock;
class CBlockHeader;
class CScript;
class CTransaction;
class SigningProvider;
class CTxUndo;
class uint256;
struct CMutableTransaction;
struct CSpentIndexTxInfo;
struct TransactionSerParams;
enum class MnType : uint16_t;

class UniValue;

/**
 * Verbose level for block's transaction
 */
enum class TxVerbosity {
    SHOW_TXID,                //!< Only TXID for each block's transaction
    SHOW_DETAILS,             //!< Include TXID, inputs, outputs, and other common block's transaction information
    SHOW_DETAILS_AND_PREVOUT  //!< The same as previous option with information about prevouts if available
};

// core_read.cpp
CScript ParseScript(const std::string& s);
std::string ScriptToAsmStr(const CScript& script, const bool fAttemptSighashDecode = false);
[[nodiscard]] bool DecodeHexTx(CMutableTransaction& tx, const std::string& hex_tx);
/**
 * As above, in the form that @p params name. Where they allow witnesses, a transaction is read in
 * the form with them, and in the form without where that is what the hex holds: a transaction
 * without inputs and with one output begins as the form with witnesses does.
 */
[[nodiscard]] bool DecodeHexTx(CMutableTransaction& tx, const std::string& hex_tx, const TransactionSerParams& params);
[[nodiscard]] bool DecodeHexBlk(CBlock&, const std::string& strHexBlk);
[[nodiscard]] bool DecodeHexBlk(CBlock&, const std::string& strHexBlk, const TransactionSerParams& params);
bool DecodeHexBlockHeader(CBlockHeader&, const std::string& hex_header);
/**
 * Parse a hex string into 256 bits
 * @param[in] strHex a hex-formatted, 64-character string
 * @param[out] result the result of the parsing
 * @returns true if successful, false if not
 *
 * @see ParseHashV for an RPC-oriented version of this
 */
bool ParseHashStr(const std::string& strHex, uint256& result);
[[nodiscard]] util::Result<int> SighashFromStr(const std::string& sighash);

// core_write.cpp
UniValue ValueFromAmount(const CAmount amount);
std::string FormatScript(const CScript& script);
std::string EncodeHexTx(const CTransaction& tx, bool without_witness = false);
std::string SighashToStr(unsigned char sighash_type);
void ScriptToUniv(const CScript& script, UniValue& out, bool include_hex = true, bool include_address = false, const SigningProvider* provider = nullptr);
/** What a decoded transaction shows of witnesses, which a chain has where it schedules them */
enum class TxWitnessView {
    //! As before witnesses
    NONE,
    //! vsize, weight, and witness_missing for an input whose witness the copy lacks
    SHOWN,
    //! The same, with the hex without witnesses (-rpcserialversion=0)
    SHOWN_HEX_WITHOUT,
};
void TxToUniv(const CTransaction& tx, const uint256& block_hash, UniValue& entry, bool include_hex = true, TxWitnessView witness_view = TxWitnessView::NONE, const CTxUndo* txundo = nullptr, TxVerbosity verbosity = TxVerbosity::SHOW_DETAILS, const CSpentIndexTxInfo* ptxSpentInfo = nullptr);

// evo/core_write.cpp
/** Reads network info reporting and appends data from legacy fields if applicable */
template <typename Obj>
UniValue GetNetInfoWithLegacyFields(const Obj& obj, const MnType& type);
/** Returns platform port based on purpose and network info version */
template <bool is_p2p, typename Obj>
int32_t GetPlatformPort(const Obj& obj);

#endif // BITCOIN_CORE_IO_H
