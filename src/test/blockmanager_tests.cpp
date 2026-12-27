// Copyright (c) 2022 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <chain.h>
#include <chainparams.h>
#include <clientversion.h>
#include <consensus/amount.h>
#include <consensus/consensus.h>
#include <consensus/merkle.h>
#include <hash.h>
#include <node/blockstorage.h>
#include <node/context.h>
#include <node/kernel_notifications.h>
#include <pow.h>
#include <primitives/block.h>
#include <script/script.h>
#include <script/solver.h>
#include <streams.h>
#include <test/util/random.h>
#include <tinyformat.h>
#include <undo.h>
#include <util/chaintype.h>
#include <util/fs.h>
#include <util/fs_helpers.h>
#include <util/obfuscation.h>
#include <util/zstd.h>
#include <validation.h>

#include <array>
#include <fstream>
#include <iterator>
#include <string>

#include <boost/test/unit_test.hpp>
#include <test/util/logging.h>
#include <test/util/setup_common.h>

#include <algorithm>
#include <cstddef>
#include <optional>
#include <vector>

using node::BLOCK_RECORD_COMPRESSED;
using node::BLOCK_RECORD_SIZE_MASK;
using node::BlockManager;
using node::KernelNotifications;
using node::MAX_BLOCKFILE_SIZE;
using node::STORAGE_HEADER_BYTES;
using node::SerializeWitnessRecord;

/** Size field of the record whose payload starts at pos */
static uint32_t ReadSizeField(const BlockManager& blockman, const FlatFilePos& pos)
{
    AutoFile file{blockman.OpenBlockFile(FlatFilePos{pos.nFile, pos.nPos - sizeof(uint32_t)}, true)};
    uint32_t size_field;
    file >> size_field;
    return size_field;
}

/** Size field of the undo record whose payload starts at pos */
static uint32_t ReadUndoSizeField(const fs::path& blocks_dir, const FlatFilePos& pos)
{
    AutoFile file{fsbridge::fopen(blocks_dir / fs::PathFromString(strprintf("rev%05u.dat", pos.nFile)), "rb")};
    file.seek(pos.nPos - sizeof(uint32_t), SEEK_SET);
    uint32_t size_field;
    file >> size_field;
    return size_field;
}

// use BasicTestingSetup here for the data directory configuration, setup, and cleanup
BOOST_FIXTURE_TEST_SUITE(blockmanager_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(blockmanager_find_block_pos)
{
    const auto params {CreateChainParams(ArgsManager{}, ChainType::MAIN)};
    KernelNotifications notifications{*Assert(m_node.shutdown), m_node.exit_status};
    const BlockManager::Options blockman_opts{
        .chainparams = *params,
        .blocks_dir = m_args.GetBlocksDirPath(),
        .notifications = notifications,
    };
    BlockManager blockman{*Assert(m_node.shutdown), blockman_opts};
    // simulate adding a genesis block normally
    BOOST_CHECK_EQUAL(blockman.SaveBlockToDisk(params->GenesisBlock(), 0).nPos, STORAGE_HEADER_BYTES);
    // simulate what happens during reindex
    // simulate a well-formed genesis block being found at offset 8 in the blk00000.dat file
    // the block is found at offset 8 because there is an 8 byte serialization header
    // consisting of 4 magic bytes + 4 length bytes before each block in a well-formed blk file.
    const FlatFilePos pos{0, STORAGE_HEADER_BYTES};
    blockman.UpdateBlockInfo(params->GenesisBlock(), 0, pos);
    // now simulate what happens after reindex for the first new block processed
    // the actual block contents don't matter, just that it's a block.
    // verify that the write position is right after the stored genesis record.
    // this is a check to make sure that https://github.com/bitcoin/bitcoin/issues/21379 does not recur
    // 8 bytes (for serialization header) + the stored (possibly compressed) genesis block
    // add another 8 bytes for the second block's serialization header
    const uint32_t stored_genesis_size{ReadSizeField(blockman, pos) & BLOCK_RECORD_SIZE_MASK};
    BOOST_CHECK(stored_genesis_size <= ::GetSerializeSize(TX_NO_WITNESS(params->GenesisBlock())));
    FlatFilePos actual{blockman.SaveBlockToDisk(params->GenesisBlock(), 1)};
    BOOST_CHECK_EQUAL(actual.nPos, STORAGE_HEADER_BYTES + stored_genesis_size + STORAGE_HEADER_BYTES);

    // reindex can replay a block of an earlier file after one of a later file
    // (e.g. a snapshot chainstate's blocks), which must not move the write
    // position back to the earlier file
    blockman.UpdateBlockInfo(params->GenesisBlock(), 2, FlatFilePos{1, STORAGE_HEADER_BYTES});
    blockman.UpdateBlockInfo(params->GenesisBlock(), 3, pos);
    BOOST_CHECK_EQUAL(blockman.SaveBlockToDisk(params->GenesisBlock(), 4).nFile, 1);
}

BOOST_AUTO_TEST_CASE(blockmanager_compressed_record)
{
    if (!util::ZstdAvailable()) return;
    const auto params{CreateChainParams(ArgsManager{}, ChainType::REGTEST)};
    KernelNotifications notifications{*Assert(m_node.shutdown), m_node.exit_status};
    const BlockManager::Options blockman_opts{
        .chainparams = *params,
        .block_compression = 3,
        .blocks_dir = m_args.GetBlocksDirPath(),
        .notifications = notifications,
    };
    BlockManager blockman{*Assert(m_node.shutdown), blockman_opts};

    // a block whose coinbase carries 20 KB of repeated bytes, so that it compresses
    CBlock block{params->GenesisBlock()};
    CMutableTransaction coinbase{*block.vtx[0]};
    coinbase.vout[0].scriptPubKey = CScript() << OP_RETURN << std::vector<unsigned char>(20000, 0x42);
    block.vtx[0] = MakeTransactionRef(coinbase);
    block.hashMerkleRoot = BlockMerkleRoot(block);
    while (!CheckProofOfWork(block.GetHash(), block.nBits, params->GetConsensus())) ++block.nNonce;
    const auto serialized_size{static_cast<unsigned int>(::GetSerializeSize(block))};
    DataStream serialized;
    serialized << block;
    const auto is_raw_block = [&](const std::optional<std::vector<std::byte>>& data) {
        return data && std::ranges::equal(*data, serialized);
    };

    const FlatFilePos pos{blockman.SaveBlockToDisk(block, 1)};
    BOOST_REQUIRE(!pos.IsNull());
    const uint32_t size_field{ReadSizeField(blockman, pos)};
    BOOST_CHECK(size_field & BLOCK_RECORD_COMPRESSED);
    BOOST_CHECK((size_field & BLOCK_RECORD_SIZE_MASK) < serialized_size);
    BOOST_CHECK(blockman.m_have_compressed_records);

    CBlock read_block;
    BOOST_CHECK(blockman.ReadBlockFromDisk(read_block, pos) == block.GetHash());
    BOOST_CHECK_EQUAL(read_block.vtx.size(), 1U);
    BOOST_CHECK(*read_block.vtx[0] == *block.vtx[0]);
    BOOST_CHECK(is_raw_block(blockman.ReadRawBlockFromDisk(pos)));

    // reindex accounts for the stored record, not the serialized block
    const uint64_t size_after_write{blockman.GetBlockFileInfo(0)->nSize};
    BOOST_CHECK_EQUAL(size_after_write, pos.nPos + (size_field & BLOCK_RECORD_SIZE_MASK));
    BlockManager replay{*Assert(m_node.shutdown), blockman_opts};
    replay.UpdateBlockInfo(block, 1, pos);
    BOOST_CHECK_EQUAL(replay.GetBlockFileInfo(0)->nSize, size_after_write);
    BOOST_CHECK(replay.m_have_compressed_records);

    // a compressed record that decompresses to more than the largest valid block is not read
    CBlock oversized{block};
    CMutableTransaction oversized_coinbase{coinbase};
    oversized_coinbase.vout[0].scriptPubKey = CScript() << OP_RETURN << std::vector<unsigned char>(Consensus::AdaptiveBlockSizeParams::MAX_CEILING_BYTES + 1000000, 0x42);
    oversized.vtx[0] = MakeTransactionRef(oversized_coinbase);
    oversized.hashMerkleRoot = BlockMerkleRoot(oversized);
    while (!CheckProofOfWork(oversized.GetHash(), oversized.nBits, params->GetConsensus())) ++oversized.nNonce;
    const FlatFilePos oversized_pos{blockman.SaveBlockToDisk(oversized, 2)};
    BOOST_REQUIRE(ReadSizeField(blockman, oversized_pos) & BLOCK_RECORD_COMPRESSED);
    BOOST_CHECK(!blockman.ReadBlockFromDisk(read_block, oversized_pos));
    BOOST_CHECK(!blockman.ReadRawBlockFromDisk(oversized_pos));

    // compression disabled: the record holds the serialized block (written from the start of the block file again)
    const BlockManager::Options plain_opts{
        .chainparams = *params,
        .block_compression = 0,
        .blocks_dir = m_args.GetBlocksDirPath(),
        .notifications = notifications,
    };
    BlockManager plain_blockman{*Assert(m_node.shutdown), plain_opts};
    const FlatFilePos plain_pos{plain_blockman.SaveBlockToDisk(block, 2)};
    BOOST_CHECK_EQUAL(ReadSizeField(plain_blockman, plain_pos), serialized_size);
    BOOST_CHECK(plain_blockman.ReadBlockFromDisk(read_block, plain_pos) == block.GetHash());
    BOOST_CHECK(is_raw_block(plain_blockman.ReadRawBlockFromDisk(plain_pos)));

    // a record written by software without compression support is still readable
    FlatFilePos legacy_pos{0, plain_blockman.GetBlockFileInfo(0)->nSize};
    {
        AutoFile file{plain_blockman.OpenBlockFile(legacy_pos, /*fReadOnly=*/false)};
        file << params->MessageStart() << serialized_size;
        legacy_pos.nPos = file.tell();
        file << block;
    }
    BOOST_CHECK(plain_blockman.ReadBlockFromDisk(read_block, legacy_pos) == block.GetHash());
}

BOOST_AUTO_TEST_CASE(blockmanager_compressed_undo_record)
{
    if (!util::ZstdAvailable()) return;
    const auto params{CreateChainParams(ArgsManager{}, ChainType::REGTEST)};
    const fs::path blocks_dir{m_args.GetBlocksDirPath()};
    KernelNotifications notifications{*Assert(m_node.shutdown), m_node.exit_status};
    const BlockManager::Options blockman_opts{
        .chainparams = *params,
        .use_xor = false, // the raw undo file accesses below do not apply any XOR
        .block_compression = 3,
        .blocks_dir = blocks_dir,
        .notifications = notifications,
    };
    BlockManager blockman{*Assert(m_node.shutdown), blockman_opts};
    // undo data goes next to the block file, so block file 0 has to exist
    BOOST_REQUIRE(!blockman.SaveBlockToDisk(params->GenesisBlock(), 0).IsNull());

    // undo data of 8000 spent outputs, half random so that it compresses to several zstd chunks
    CBlockUndo undo;
    undo.vtxundo.emplace_back();
    for (int i{0}; i < 8000; ++i) {
        const CScript script{CScript() << ToByteVector(InsecureRand256()) << std::vector<unsigned char>(32, 0x42)};
        undo.vtxundo.back().vprevout.emplace_back(CTxOut{i * COIN, script}, /*nHeightIn=*/100, /*fCoinBaseIn=*/false);
    }
    const auto serialized_size{::GetSerializeSize(undo)};

    const uint256 prev_hash{params->GenesisBlock().GetHash()};
    CBlockIndex prev{params->GenesisBlock()};
    prev.phashBlock = &prev_hash;
    const auto write_undo{[&](BlockManager& manager, CBlockIndex& index, const CBlockUndo& data) {
        LOCK(::cs_main);
        index.pprev = &prev;
        index.nFile = 0;
        BlockValidationState state;
        BOOST_REQUIRE(manager.WriteUndoDataForBlock(data, state, index));
        return index.GetUndoPos();
    }};
    const auto check_read{[&](const BlockManager& manager, const CBlockIndex& index, const CBlockUndo& expected) {
        CBlockUndo read_undo;
        BOOST_CHECK(manager.UndoReadFromDisk(read_undo, index));
        BOOST_CHECK(SerializeHash(read_undo) == SerializeHash(expected));
    }};

    CBlockIndex index{params->GenesisBlock()};
    const FlatFilePos pos{write_undo(blockman, index, undo)};
    const uint32_t size_field{ReadUndoSizeField(blocks_dir, pos)};
    BOOST_CHECK(size_field & BLOCK_RECORD_COMPRESSED);
    BOOST_CHECK((size_field & BLOCK_RECORD_SIZE_MASK) < serialized_size);
    // the undo file accounts for the stored record followed by its checksum
    BOOST_CHECK_EQUAL(blockman.GetBlockFileInfo(0)->nUndoSize, pos.nPos + (size_field & BLOCK_RECORD_SIZE_MASK) + uint256::size());
    check_read(blockman, index, undo);

    // compression enabled, but the record does not shrink: it is stored plain
    const CBlockUndo empty_undo;
    CBlockIndex empty_index{params->GenesisBlock()};
    const FlatFilePos empty_pos{write_undo(blockman, empty_index, empty_undo)};
    BOOST_CHECK_EQUAL(ReadUndoSizeField(blocks_dir, empty_pos), ::GetSerializeSize(empty_undo));
    BOOST_CHECK_EQUAL(blockman.GetBlockFileInfo(0)->nUndoSize, empty_pos.nPos + ::GetSerializeSize(empty_undo) + uint256::size());
    check_read(blockman, empty_index, empty_undo);

    // a frame followed by bytes the decompressor never needs (here a 200 KB skippable frame) still finds its checksum
    DataStream undo_data;
    undo_data << undo;
    std::vector<std::byte> payload{util::ZstdCompress(MakeByteSpan(undo_data), 3)};
    DataStream skippable;
    skippable << uint32_t{0x184D2A50} << uint32_t{200000};
    payload.insert(payload.end(), skippable.begin(), skippable.end());
    payload.resize(payload.size() + 200000);
    HashWriter hasher{};
    hasher << prev_hash;
    hasher.write(MakeByteSpan(undo_data));
    CBlockIndex trailing_index{params->GenesisBlock()};
    {
        AutoFile file{fsbridge::fopen(blocks_dir / "rev00000.dat", "rb+")};
        file.seek(blockman.GetBlockFileInfo(0)->nUndoSize, SEEK_SET);
        file << params->MessageStart() << (static_cast<uint32_t>(payload.size()) | BLOCK_RECORD_COMPRESSED);
        LOCK(::cs_main);
        trailing_index.pprev = &prev;
        trailing_index.nFile = 0;
        trailing_index.nUndoPos = file.tell();
        trailing_index.nStatus |= BLOCK_HAVE_UNDO;
        file.write(payload);
        file << hasher.GetHash();
    }
    check_read(blockman, trailing_index, undo);

    // compression disabled: the record holds the serialized undo data (written from the start of the undo file again)
    const BlockManager::Options plain_opts{
        .chainparams = *params,
        .block_compression = 0,
        .blocks_dir = blocks_dir,
        .notifications = notifications,
    };
    BlockManager plain_blockman{*Assert(m_node.shutdown), plain_opts};
    BOOST_REQUIRE(!plain_blockman.SaveBlockToDisk(params->GenesisBlock(), 0).IsNull());
    CBlockIndex plain_index{params->GenesisBlock()};
    BOOST_CHECK_EQUAL(ReadUndoSizeField(blocks_dir, write_undo(plain_blockman, plain_index, undo)), serialized_size);
    check_read(plain_blockman, plain_index, undo);
}

BOOST_FIXTURE_TEST_CASE(blockmanager_undo_without_assumed_cursor, TestChain100Setup)
{
    // A snapshot loaded at runtime makes blocks at or above its base use the
    // assumed blockfile cursor, which FindNextBlockPos() creates only when it stores
    // such a block. A block stored before the load can connect first.
    BlockManager& blockman{m_node.chainman->m_blockman};
    LOCK(::cs_main);
    CBlockIndex& block{*Assert(m_node.chainman->ActiveChain().Tip())};
    blockman.m_snapshot_height = block.nHeight;
    block.nStatus &= ~BLOCK_HAVE_UNDO;
    BlockValidationState state;
    BOOST_CHECK(blockman.WriteUndoDataForBlock(CBlockUndo{}, state, block));
    BOOST_CHECK(block.nStatus & BLOCK_HAVE_UNDO);
    blockman.m_snapshot_height.reset();
}

BOOST_FIXTURE_TEST_CASE(blockmanager_read_by_index_checks_header, TestChain100Setup)
{
    const auto& blockman{m_node.chainman->m_blockman};
    CBlockIndex* const tip{WITH_LOCK(::cs_main, return m_node.chainman->ActiveChain().Tip())};
    const FlatFilePos pos{WITH_LOCK(::cs_main, return tip->GetBlockPos())};
    CBlock block;
    BOOST_CHECK(blockman.ReadBlockFromDiskTrustingIndex(block, *tip));
    BOOST_CHECK(block.GetHash() == tip->GetBlockHash());
    BOOST_CHECK(blockman.ReadBlockFromDiskTrustingIndex(block, *tip->GetAncestor(0)));

    // a changed byte anywhere in the stored header
    DataStream header{};
    header << tip->GetBlockHeader();
    const auto write_byte{[&](unsigned int offset, std::byte value) {
        AutoFile file{blockman.OpenBlockFile({pos.nFile, pos.nPos + offset}, /*fReadOnly=*/false)};
        file << value;
    }};
    for (unsigned int i{0}; i < header.size(); ++i) {
        write_byte(i, header[i] ^ std::byte{0x01});
        BOOST_CHECK(!blockman.ReadBlockFromDiskTrustingIndex(block, *tip));
        write_byte(i, header[i]);
    }
    BOOST_CHECK(blockman.ReadBlockFromDiskTrustingIndex(block, *tip));

    // an index entry with the hash of another block: only the read that does not trust the entry finds it
    const uint256* const hash{tip->phashBlock};
    tip->phashBlock = tip->pprev->phashBlock;
    BOOST_CHECK(!blockman.ReadBlockFromDisk(block, *tip));
    BOOST_CHECK(blockman.ReadBlockFromDiskTrustingIndex(block, *tip));
    tip->phashBlock = hash;
    BOOST_CHECK(blockman.ReadBlockFromDisk(block, *tip));

    // another valid block in its place
    WITH_LOCK(::cs_main, tip->nDataPos = tip->pprev->nDataPos);
    BOOST_CHECK(!blockman.ReadBlockFromDiskTrustingIndex(block, *tip));
    BOOST_CHECK(!blockman.ReadBlockFromDisk(block, *tip));
}

BOOST_FIXTURE_TEST_CASE(blockmanager_scan_unlink_already_pruned_files, TestChain100Setup)
{
    // Cap last block file size, and mine new block in a new block file.
    auto& chainman{*Assert(m_node.chainman)};
    auto& blockman{chainman.m_blockman};
    const CBlockIndex* old_tip{WITH_LOCK(chainman.GetMutex(), return chainman.ActiveChain().Tip())};
    WITH_LOCK(chainman.GetMutex(), blockman.GetBlockFileInfo(old_tip->GetBlockPos().nFile)->nSize = MAX_BLOCKFILE_SIZE);
    CreateAndProcessBlock({}, GetScriptForRawPubKey(coinbaseKey.GetPubKey()));

    // Prune the older block file, but don't unlink it
    int file_number;
    {
        LOCK(chainman.GetMutex());
        file_number = old_tip->GetBlockPos().nFile;
        blockman.PruneOneBlockFile(file_number);
    }

    const FlatFilePos pos(file_number, 0);

    // Check that the file is not unlinked after ScanAndUnlinkAlreadyPrunedFiles
    // if m_have_pruned is not yet set
    WITH_LOCK(chainman.GetMutex(), blockman.ScanAndUnlinkAlreadyPrunedFiles());
    BOOST_CHECK(!blockman.OpenBlockFile(pos, true).IsNull());

    // Check that the file is unlinked after ScanAndUnlinkAlreadyPrunedFiles
    // once m_have_pruned is set
    blockman.m_have_pruned = true;
    WITH_LOCK(chainman.GetMutex(), blockman.ScanAndUnlinkAlreadyPrunedFiles());
    BOOST_CHECK(blockman.OpenBlockFile(pos, true).IsNull());

    // Check that calling with already pruned files doesn't cause an error
    WITH_LOCK(chainman.GetMutex(), blockman.ScanAndUnlinkAlreadyPrunedFiles());

    // Check that the new tip file has not been removed
    const CBlockIndex* new_tip{WITH_LOCK(chainman.GetMutex(), return chainman.ActiveChain().Tip())};
    BOOST_CHECK_NE(old_tip, new_tip);
    const int new_file_number{WITH_LOCK(chainman.GetMutex(), return new_tip->GetBlockPos().nFile)};
    const FlatFilePos new_pos(new_file_number, 0);
    BOOST_CHECK(!blockman.OpenBlockFile(new_pos, true).IsNull());
}

BOOST_FIXTURE_TEST_CASE(blockmanager_witness_records, TestChain100Setup)
{
    auto& chainman{*Assert(m_node.chainman)};
    BlockManager& blockman{chainman.m_blockman};
    LOCK(::cs_main);
    CBlockIndex& tip{*Assert(chainman.ActiveChain().Tip())};
    CBlockIndex& parent{*Assert(tip.pprev)};
    const auto entries_of{[](const CBlockIndex& block, std::vector<unsigned char> item) {
        std::vector<TxWitnessEntry> entries(block.nTx);
        entries.back().witnesses.resize(2);
        entries.back().witnesses[1].stack = {std::move(item), {0xd1}};
        return entries;
    }};
    const auto bytes{[](const std::vector<TxWitnessEntry>& entries) {
        DataStream ss;
        ss << entries;
        return ss.str();
    }};
    const auto read{[&](const CBlockIndex& block, size_t first = 0, size_t count = std::numeric_limits<size_t>::max())
                        EXCLUSIVE_LOCKS_REQUIRED(::cs_main) {
        return blockman.ReadWitnesses(block.GetWitnessPos(), block.GetBlockHash(), first, count);
    }};
    // A record for the parent, with its checksums, as the sender of a transaction can put it in a witness
    const std::vector<std::byte> forged{SerializeWitnessRecord(chainman.GetParams().MessageStart(), parent.GetBlockHash(),
                                                               std::vector<TxWitnessEntry>(parent.nTx))};
    const std::string forged_record{reinterpret_cast<const char*>(forged.data()), forged.size()};
    const std::vector<TxWitnessEntry> tip_entries{entries_of(tip, {forged_record.begin(), forged_record.end()})};
    const std::vector<TxWitnessEntry> parent_entries{entries_of(parent, std::vector<unsigned char>(300, 2))};
    BOOST_CHECK(!read(tip));
    const fs::path file{m_args.GetBlocksDirPath() / fs::PathFromString(strprintf("wit%05u.dat", tip.nFile))};
    std::array<std::byte, Obfuscation::KEY_SIZE> key{};
    AutoFile{fsbridge::fopen(m_args.GetBlocksDirPath() / "xor.dat", "rb")} >> key;
    const Obfuscation obfuscation{key};

    // A record of two parts at the start of the file: the first three entries come to more than 4,000,000 bytes
    CBlockIndex& grandparent{*Assert(parent.pprev)};
    const auto heavy{[](unsigned char fill) {
        TxWitnessEntry entry;
        entry.witnesses.resize(1);
        entry.witnesses[0].stack = {std::vector<unsigned char>(1'500'000, fill)};
        return entry;
    }};
    const std::vector<TxWitnessEntry> parts{heavy(1), heavy(2), heavy(3), entries_of(grandparent, {0x04}).back()};
    const uint64_t usage_without_witnesses{blockman.CalculateCurrentUsage()};
    BlockValidationState state;
    BOOST_REQUIRE(blockman.WriteWitnesses(grandparent, parts, state));

    // One record a block, read whole or as a run of transactions; between the two records the start of
    // one that a crash cut short
    BOOST_REQUIRE(blockman.WriteWitnesses(tip, tip_entries, state));
    {
        AutoFile f{fsbridge::fopen(file, "rb+"), obfuscation};
        f.seek(0, SEEK_END);
        f << chainman.GetParams().MessageStart() << uint32_t{100} << parent.GetBlockHash() << uint16_t{0};
    }
    BOOST_REQUIRE(blockman.WriteWitnesses(parent, parent_entries, state));
    // What reached the witness file counts toward the disk space of -prune, the record cut short too
    BOOST_CHECK_EQUAL(blockman.CalculateCurrentUsage(), usage_without_witnesses + fs::file_size(file));
    BOOST_CHECK(tip.nStatus & BLOCK_HAVE_WITNESSES);
    BOOST_CHECK_EQUAL(bytes(*Assert(read(tip))), bytes(tip_entries));
    BOOST_CHECK_EQUAL(bytes(*Assert(read(parent))), bytes(parent_entries));
    BOOST_CHECK_EQUAL(bytes(*Assert(read(tip, tip.nTx - 1, 5))), bytes({tip_entries.back()}));
    BOOST_CHECK(Assert(read(tip, tip.nTx, 1))->empty());
    // a block keeps the record it has, and only a stored block gets one
    const uint64_t tip_pos{tip.nWitnessPos};
    BOOST_CHECK(blockman.WriteWitnesses(tip, parent_entries, state));
    BOOST_CHECK_EQUAL(tip.nWitnessPos, tip_pos);
    BOOST_CHECK_EQUAL(bytes(*Assert(read(tip))), bytes(tip_entries));
    CDiskBlockIndex not_stored{&parent};
    not_stored.nStatus &= ~(BLOCK_HAVE_DATA | BLOCK_HAVE_WITNESSES);
    BOOST_CHECK(!blockman.WriteWitnesses(not_stored, parent_entries, state));
    BOOST_CHECK_EQUAL(state.GetRejectReason(), "block not stored");
    // A witness file that cannot be written is a fatal error, as for block and undo data, and the block gets no record
    CDiskBlockIndex unwritable{&parent};
    unwritable.nStatus = BLOCK_HAVE_DATA;
    unwritable.nFile = 50;
    const fs::path unwritable_file{m_args.GetBlocksDirPath() / "wit00050.dat"};
    fs::create_directories(unwritable_file);
    m_node.notifications->m_shutdown_on_fatal_error = false;
    {
        ASSERT_DEBUG_LOG("Failed to write witness data");
        BlockValidationState fatal;
        BOOST_CHECK(!blockman.WriteWitnesses(unwritable, parent_entries, fatal));
        BOOST_CHECK(fatal.IsError());
    }
    BOOST_CHECK(!(unwritable.nStatus & BLOCK_HAVE_WITNESSES));
    fs::remove(unwritable_file);

    // The flag and the position are kept in the block index, the position after the other fields
    DataStream ss;
    ss << CDiskBlockIndex{&tip};
    CDiskBlockIndex disk;
    ss >> disk;
    BOOST_CHECK(ss.empty());
    BOOST_CHECK_EQUAL(disk.nWitnessPos, tip.nWitnessPos);
    BOOST_CHECK(disk.nStatus & BLOCK_HAVE_WITNESSES);
    DataStream position;
    position << VARINT(tip.nWitnessPos);
    DataStream with;
    with << CDiskBlockIndex{&tip};
    BOOST_CHECK(with.str().ends_with(position.str()));
    // A version that does not know the flag keeps it and writes the record without the position, which
    // then reads as that of a block without stored witnesses
    DataStream older{MakeByteSpan(with.str().substr(0, with.size() - position.size()))};
    CDiskBlockIndex downgraded;
    older >> downgraded;
    BOOST_CHECK(!(downgraded.nStatus & BLOCK_HAVE_WITNESSES));
    BOOST_CHECK_EQUAL(downgraded.nStatus, tip.nStatus & ~BLOCK_HAVE_WITNESSES);
    BOOST_CHECK(downgraded.ConstructBlockHash() == tip.GetBlockHash());

    // -reindex finds the records from the start of the file up to the one cut short, and only them: not the
    // record for the parent in the witness of the tip, nor the parent's own after the record cut short
    const uint64_t parent_pos{parent.nWitnessPos};
    // The file is cut off after the last record found; it is put back here for what follows
    const auto cut_at{[&]() EXCLUSIVE_LOCKS_REQUIRED(::cs_main) {
        const fs::path copy{m_args.GetBlocksDirPath() / "copy.dat"};
        fs::copy_file(file, copy, fs::copy_options::overwrite_existing);
        blockman.FindWitnessRecords();
        const uint64_t size{fs::file_size(file)};
        fs::copy_file(copy, file, fs::copy_options::overwrite_existing);
        return size;
    }};
    const uint64_t tip_record_size{SerializeWitnessRecord(chainman.GetParams().MessageStart(), tip.GetBlockHash(), tip_entries).size()};
    BOOST_CHECK_EQUAL(cut_at(), tip_pos - STORAGE_HEADER_BYTES + tip_record_size);
    BOOST_CHECK((tip.nStatus & BLOCK_HAVE_WITNESSES) && tip.nWitnessPos == tip_pos);
    BOOST_CHECK(!(parent.nStatus & BLOCK_HAVE_WITNESSES));
    // A size field that takes the end of the tip's record to the record in its witness: neither is taken
    const auto set_size{[&](uint32_t size) {
        AutoFile f{fsbridge::fopen(file, "rb+"), obfuscation};
        f.seek(tip_pos - sizeof(size), SEEK_SET);
        f << size;
    }};
    std::vector<std::byte> plain(fs::file_size(file));
    AutoFile{fsbridge::fopen(file, "rb"), obfuscation} >> Span{plain};
    const std::string whole{reinterpret_cast<const char*>(plain.data()), plain.size()};
    const size_t forged_pos{whole.find(forged_record)};
    BOOST_REQUIRE(forged_pos != std::string::npos);
    {
        std::ifstream raw{file, std::ios::binary};
        const std::string on_disk{std::istreambuf_iterator<char>{raw}, {}};
        BOOST_REQUIRE(obfuscation);
        BOOST_CHECK(on_disk.find(forged_record) == std::string::npos);
    }
    set_size(forged_pos - tip_pos);
    BOOST_CHECK_EQUAL(cut_at(), tip_pos - STORAGE_HEADER_BYTES);
    BOOST_CHECK(!(tip.nStatus & BLOCK_HAVE_WITNESSES));
    BOOST_CHECK(!(parent.nStatus & BLOCK_HAVE_WITNESSES));
    set_size(tip_record_size - STORAGE_HEADER_BYTES);
    tip.nStatus |= BLOCK_HAVE_WITNESSES;
    tip.nWitnessPos = tip_pos;
    parent.nStatus |= BLOCK_HAVE_WITNESSES;
    parent.nWitnessPos = parent_pos;
    BOOST_CHECK_EQUAL(bytes(*Assert(read(tip))), bytes(tip_entries));

    // A damaged record, or the record of another block, cannot be read, and the caller drops it
    {
        AutoFile f{fsbridge::fopen(file, "rb+"), obfuscation};
        f.seek(tip_pos + 40, SEEK_SET);
        f << uint8_t{0xff};
    }
    {
        ASSERT_DEBUG_LOG("cannot read the witnesses of block " + tip.GetBlockHash().ToString());
        BOOST_CHECK(!read(tip));
    }
    blockman.DropWitnesses(tip);
    BOOST_CHECK(!(tip.nStatus & BLOCK_HAVE_WITNESSES));
    BOOST_CHECK(!read(tip));
    BOOST_CHECK(!blockman.ReadWitnesses(parent.GetWitnessPos(), tip.GetBlockHash()));
    BOOST_CHECK_EQUAL(bytes(*Assert(read(parent))), bytes(parent_entries));

    // A record in parts of at most 4,000,000 bytes of entries, each with its checksum: a run is read from the
    // parts that hold it, as many entries as max_bytes hold and one at least, and damage to another part does
    // not keep it from being read
    const auto read_up_to{[&](size_t first, size_t count, uint64_t max_bytes) EXCLUSIVE_LOCKS_REQUIRED(::cs_main) {
        return blockman.ReadWitnesses(grandparent.GetWitnessPos(), grandparent.GetBlockHash(), first, count, max_bytes);
    }};
    BOOST_CHECK_EQUAL(bytes(*Assert(read(grandparent))), bytes(parts));
    BOOST_CHECK_EQUAL(bytes(*Assert(read(grandparent, 1, 2))), bytes({parts[1], parts[2]}));
    const uint64_t two{::GetSerializeSize(parts[0]) + ::GetSerializeSize(parts[1])};
    BOOST_CHECK_EQUAL(bytes(*Assert(read_up_to(0, 4, two))), bytes({parts[0], parts[1]}));
    BOOST_CHECK_EQUAL(bytes(*Assert(read_up_to(0, 4, two - 1))), bytes({parts[0]}));
    BOOST_CHECK_EQUAL(bytes(*Assert(read_up_to(1, 4, 1))), bytes({parts[1]}));
    BOOST_CHECK_EQUAL(bytes(*Assert(read_up_to(1, 4, ::GetSerializeSize(parts[1]) + ::GetSerializeSize(parts[2])))), bytes({parts[1], parts[2]}));
    BOOST_CHECK(Assert(read_up_to(4, 1, two))->empty());
    const auto flip{[&](uint64_t pos) {
        AutoFile f{fsbridge::fopen(file, "rb+"), obfuscation};
        f.seek(pos, SEEK_SET);
        uint8_t byte;
        f >> byte;
        f.seek(pos, SEEK_SET);
        f << uint8_t(byte ^ 0xff);
    }};
    const uint64_t grandparent_pos{grandparent.nWitnessPos};
    flip(grandparent_pos + 1000);
    BOOST_CHECK_EQUAL(bytes(*Assert(read(grandparent, 2, 2))), bytes({parts[2], parts[3]}));
    BOOST_CHECK(!read(grandparent, 1, 1));
    BOOST_CHECK(!read(grandparent));
    BOOST_CHECK_EQUAL(bytes(*Assert(read_up_to(2, 2, 1))), bytes({parts[2]}));
    flip(grandparent_pos + 1000);
    // nor does damage to a part after the run, also where the run ends at the bytes it may have
    const uint64_t grandparent_end{grandparent_pos +
                                   SerializeWitnessRecord(chainman.GetParams().MessageStart(), grandparent.GetBlockHash(), parts).size() -
                                   STORAGE_HEADER_BYTES};
    flip(grandparent_end - 10);
    BOOST_CHECK_EQUAL(bytes(*Assert(read(grandparent, 0, 2))), bytes({parts[0], parts[1]}));
    BOOST_CHECK_EQUAL(bytes(*Assert(read_up_to(0, 4, two))), bytes({parts[0], parts[1]}));
    for (const uint64_t max_bytes : {uint64_t{::GetSerializeSize(parts[1])}, node::MAX_WITNESS_PART_BYTES - ::GetSerializeSize(parts[0])}) {
        BOOST_CHECK_EQUAL(bytes(*Assert(read_up_to(1, 4, max_bytes))), bytes({parts[1]}));
    }
    BOOST_CHECK(!read(grandparent, 1, 2));
    flip(grandparent_end - 10);
    flip(grandparent_pos + 1000);
    // -reindex takes a record only where every part of it is whole: the search ends at the damaged one, and
    // the block index names none behind it, as it did here before
    BOOST_REQUIRE((parent.nStatus & BLOCK_HAVE_WITNESSES) && (grandparent.nStatus & BLOCK_HAVE_WITNESSES));
    BOOST_CHECK_EQUAL(cut_at(), 0U);
    BOOST_CHECK(!(grandparent.nStatus & BLOCK_HAVE_WITNESSES));
    BOOST_CHECK(!(parent.nStatus & BLOCK_HAVE_WITNESSES));
    flip(grandparent_pos + 1000);
    blockman.FindWitnessRecords();
    BOOST_CHECK((grandparent.nStatus & BLOCK_HAVE_WITNESSES) && grandparent.nWitnessPos == grandparent_pos);
    BOOST_CHECK(!(tip.nStatus & BLOCK_HAVE_WITNESSES));
    // so that a record written after it is found by the next one
    BOOST_REQUIRE(blockman.WriteWitnesses(parent, parent_entries, state));
    blockman.FindWitnessRecords();
    BOOST_CHECK_EQUAL(bytes(*Assert(read(parent))), bytes(parent_entries));

    // Bytes that the block manager did not write are counted once the sizes are read from the files, as on startup
    {
        AutoFile f{fsbridge::fopen(file, "rb+"), obfuscation};
        f.seek(0, SEEK_END);
        f << uint8_t{0};
    }
    BOOST_CHECK_EQUAL(blockman.CalculateCurrentUsage(), usage_without_witnesses + fs::file_size(file) - 1);
    blockman.LoadWitnessFileSizes();
    BOOST_CHECK_EQUAL(blockman.CalculateCurrentUsage(), usage_without_witnesses + fs::file_size(file));

    // -prune drops the witnesses of a block with the block, and frees the witness file with the block file
    const CBlockFileInfo block_file{*Assert(blockman.GetBlockFileInfo(parent.nFile))};
    blockman.PruneOneBlockFile(parent.nFile);
    BOOST_CHECK(!(parent.nStatus & BLOCK_HAVE_WITNESSES));
    BOOST_CHECK_EQUAL(parent.nWitnessPos, 0U);
    BOOST_CHECK_EQUAL(blockman.CalculateCurrentUsage(), usage_without_witnesses - block_file.nSize - block_file.nUndoSize);
    BOOST_REQUIRE(fs::exists(file));
    blockman.UnlinkPrunedFiles({tip.nFile});
    BOOST_CHECK(!fs::exists(file));
    // the witness file of a pruned block file is not synced, which would create it again
    BOOST_CHECK(blockman.WriteBlockIndexDB());
    BOOST_CHECK(!fs::exists(file));
    // and -reindex with -prune removes every witness file, as it removes the undo files; a witness file left
    // for a pruned block file is not counted
    { AutoFile{fsbridge::fopen(file, "wb")} << uint8_t{0}; }
    blockman.LoadWitnessFileSizes();
    BOOST_CHECK_EQUAL(blockman.CalculateCurrentUsage(), usage_without_witnesses - block_file.nSize - block_file.nUndoSize);
    blockman.CleanupBlockRevFiles();
    BOOST_CHECK(!fs::exists(file));
}

BOOST_AUTO_TEST_CASE(blockmanager_flush_block_file)
{
    KernelNotifications notifications{*Assert(m_node.shutdown), m_node.exit_status};
    node::BlockManager::Options blockman_opts{
        .chainparams = Params(),
        .blocks_dir = m_args.GetBlocksDirPath(),
        .notifications = notifications,
    };
    BlockManager blockman{*Assert(m_node.shutdown), blockman_opts};

    // Test blocks with no transactions, not even a coinbase
    CBlock block1;
    block1.nVersion = 1;
    CBlock block2;
    block2.nVersion = 2;
    CBlock block3;
    block3.nVersion = 3;

    // They are 80 bytes header + 1 byte 0x00 for vtx length
    constexpr int TEST_BLOCK_SIZE{81};

    // Blockstore is empty
    BOOST_CHECK_EQUAL(blockman.CalculateCurrentUsage(), 0);

    // Write the first block to a new location.
    FlatFilePos pos1{blockman.SaveBlockToDisk(block1, /*nHeight=*/1)};

    // Write second block
    FlatFilePos pos2{blockman.SaveBlockToDisk(block2, /*nHeight=*/2)};

    // Two blocks in the file
    BOOST_CHECK_EQUAL(blockman.CalculateCurrentUsage(), (TEST_BLOCK_SIZE + STORAGE_HEADER_BYTES) * 2);

    // First two blocks are written as expected
    // Errors are expected because block data is junk, thrown AFTER successful read
    CBlock read_block;
    BOOST_CHECK_EQUAL(read_block.nVersion, 0);
    {
        ASSERT_DEBUG_LOG("Errors in block header");
        BOOST_CHECK(!blockman.ReadBlockFromDisk(read_block, pos1));
        BOOST_CHECK_EQUAL(read_block.nVersion, 1);
    }
    {
        ASSERT_DEBUG_LOG("Errors in block header");
        BOOST_CHECK(!blockman.ReadBlockFromDisk(read_block, pos2));
        BOOST_CHECK_EQUAL(read_block.nVersion, 2);
    }

    // During reindex, the flat file block storage will not be written to.
    // UpdateBlockInfo will, however, update the blockfile metadata.
    // Verify this behavior by attempting (and failing) to write block 3 data
    // to block 2 location.
    CBlockFileInfo* block_data = blockman.GetBlockFileInfo(0);
    BOOST_CHECK_EQUAL(block_data->nBlocks, 2);
    blockman.UpdateBlockInfo(block3, /*nHeight=*/3, /*pos=*/pos2);
    // Metadata is updated...
    BOOST_CHECK_EQUAL(block_data->nBlocks, 3);
    // ...but there are still only two blocks in the file
    BOOST_CHECK_EQUAL(blockman.CalculateCurrentUsage(), (TEST_BLOCK_SIZE + STORAGE_HEADER_BYTES) * 2);

    // Block 2 was not overwritten:
    blockman.ReadBlockFromDisk(read_block, pos2);
    BOOST_CHECK_EQUAL(read_block.nVersion, 2);
}

BOOST_FIXTURE_TEST_CASE(blockmanager_block_data_availability, TestChain100Setup)
{
    // The goal of the function is to return the first not pruned block in the range [upper_block, lower_block].
    LOCK(::cs_main);
    auto& chainman = m_node.chainman;
    auto& blockman = chainman->m_blockman;
    const CBlockIndex& tip = *chainman->ActiveTip();

    // Function to prune all blocks from 'last_pruned_block' down to the genesis block
    const auto& func_prune_blocks = [&](CBlockIndex* last_pruned_block)
    {
        LOCK(::cs_main);
        CBlockIndex* it = last_pruned_block;
        while (it != nullptr && it->nStatus & BLOCK_HAVE_DATA) {
            it->nStatus &= ~BLOCK_HAVE_DATA;
            it = it->pprev;
        }
    };

    // 1) Return genesis block when all blocks are available
    BOOST_CHECK_EQUAL(blockman.GetFirstBlock(tip, BLOCK_HAVE_DATA), chainman->ActiveChain()[0]);
    BOOST_CHECK(blockman.CheckBlockDataAvailability(tip, *chainman->ActiveChain()[0]));

    // 2) Check lower_block when all blocks are available
    CBlockIndex* lower_block = chainman->ActiveChain()[tip.nHeight / 2];
    BOOST_CHECK(blockman.CheckBlockDataAvailability(tip, *lower_block));

    // Prune half of the blocks
    int height_to_prune = tip.nHeight / 2;
    CBlockIndex* first_available_block = chainman->ActiveChain()[height_to_prune + 1];
    CBlockIndex* last_pruned_block = first_available_block->pprev;
    func_prune_blocks(last_pruned_block);

    // 3) The last block not pruned is in-between upper-block and the genesis block
    BOOST_CHECK_EQUAL(blockman.GetFirstBlock(tip, BLOCK_HAVE_DATA), first_available_block);
    BOOST_CHECK(blockman.CheckBlockDataAvailability(tip, *first_available_block));
    BOOST_CHECK(!blockman.CheckBlockDataAvailability(tip, *last_pruned_block));
}

BOOST_AUTO_TEST_SUITE_END()
