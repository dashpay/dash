// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <pqsig/pqscript.h>

#include <algorithm>

#include <primitives/transaction.h>

#include <script/interpreter.h>

namespace pqsig {

namespace {
TypedPubKey PrefixKeyType(uint8_t key_type, Span<const uint8_t> pubkey)
{
    TypedPubKey out{key_type};
    out.insert(out.end(), pubkey.begin(), pubkey.end());
    return out;
}
} // namespace

TypedPubKey TypedShrincsPubKey(const shrincs::PubKey& pubkey) { return PrefixKeyType(KEY_TYPE_SHRINCS, pubkey); }
TypedPubKey TypedSlhDsaPubKey(const SlhDsaPubKey& pubkey) { return PrefixKeyType(KEY_TYPE_SLHDSA_SHA2_128S, pubkey); }
TypedPubKey TypedMlDsa44PubKey(const MlDsa44PubKey& pubkey) { return PrefixKeyType(KEY_TYPE_MLDSA44, pubkey); }
TypedPubKey TypedMlDsa65PubKey(const MlDsa65PubKey& pubkey) { return PrefixKeyType(KEY_TYPE_MLDSA65, pubkey); }

TypedPubKey TypedEcdsaPubKey(const CPubKey& pubkey)
{
    return pubkey.IsCompressed() ? TypedPubKey{pubkey.begin(), pubkey.end()} : TypedPubKey{};
}

bool IsEcdsaKeyType(uint8_t key_type)
{
    return key_type == KEY_TYPE_ECDSA_EVEN || key_type == KEY_TYPE_ECDSA_ODD;
}

bool IsValidTypedPubKey(Span<const unsigned char> typed_pubkey)
{
    if (typed_pubkey.empty()) return false;
    switch (typed_pubkey[0]) {
    case KEY_TYPE_SHRINCS:
        return typed_pubkey.size() == 1 + shrincs::PUBKEY_SIZE;
    case KEY_TYPE_ECDSA_EVEN:
    case KEY_TYPE_ECDSA_ODD:
        return typed_pubkey.size() == CPubKey::COMPRESSED_SIZE;
    case KEY_TYPE_SLHDSA_SHA2_128S:
        return typed_pubkey.size() == 1 + SLHDSA_PUBKEY_SIZE;
    case KEY_TYPE_MLDSA44:
        return typed_pubkey.size() == 1 + MLDSA44_PUBKEY_SIZE;
    case KEY_TYPE_MLDSA65:
        return typed_pubkey.size() == 1 + MLDSA65_PUBKEY_SIZE;
    }
    return false;
}

CScript AllOfLeafScript(const std::vector<TypedPubKey>& keys)
{
    CScript script;
    for (size_t i = 0; i < keys.size(); ++i) {
        script << keys[i] << (i + 1 == keys.size() ? OP_CHECKSIG : OP_CHECKSIGVERIFY);
    }
    return script;
}

std::optional<std::vector<TypedPubKey>> ParseAllOfLeafScript(const CScript& script)
{
    std::vector<TypedPubKey> keys;
    CScript::const_iterator pc{script.begin()};
    while (pc < script.end()) {
        opcodetype opcode;
        std::vector<unsigned char> key;
        if (!script.GetOp(pc, opcode, key) || opcode > OP_PUSHDATA2 || !IsValidTypedPubKey(key)) return std::nullopt;
        if (!script.GetOp(pc, opcode)) return std::nullopt;
        const bool last{pc == script.end()};
        if (opcode != (last ? OP_CHECKSIG : OP_CHECKSIGVERIFY)) return std::nullopt;
        keys.push_back(std::move(key));
    }
    if (keys.empty() || AllOfLeafScript(keys) != script) return std::nullopt;
    return keys;
}

std::optional<ScriptTree> BuildScriptTree(const std::vector<CScript>& leaf_scripts)
{
    if (leaf_scripts.empty()) return std::nullopt;

    struct Node {
        uint256 hash;
        std::vector<size_t> leaves; //!< leaves below this node
    };
    ScriptTree tree;
    std::vector<Node> level;
    for (size_t i = 0; i < leaf_scripts.size(); ++i) {
        tree.leaves.push_back({leaf_scripts[i], {static_cast<unsigned char>(PQ_LEAF_VERSION | 1)}});
        level.push_back({ComputePQLeafHash(PQ_LEAF_VERSION, leaf_scripts[i]), {i}});
    }
    while (level.size() > 1) {
        std::vector<Node> next;
        for (size_t i = 0; i + 1 < level.size(); i += 2) {
            Node& a{level[i]};
            Node& b{level[i + 1]};
            for (const size_t leaf : a.leaves) tree.leaves[leaf].control.insert(tree.leaves[leaf].control.end(), b.hash.begin(), b.hash.end());
            for (const size_t leaf : b.leaves) tree.leaves[leaf].control.insert(tree.leaves[leaf].control.end(), a.hash.begin(), a.hash.end());
            Node parent{ComputePQBranchHash(a.hash, b.hash), std::move(a.leaves)};
            parent.leaves.insert(parent.leaves.end(), b.leaves.begin(), b.leaves.end());
            next.push_back(std::move(parent));
        }
        if (level.size() % 2 == 1) next.push_back(std::move(level.back()));
        level = std::move(next);
    }
    tree.root = level[0].hash;
    for (const LeafSpend& leaf : tree.leaves) {
        if ((leaf.control.size() - PQ_CONTROL_BASE_SIZE) / PQ_CONTROL_NODE_SIZE > PQ_CONTROL_MAX_NODE_COUNT) return std::nullopt;
    }
    return tree;
}

CScript ScriptForMerkleRoot(const uint256& root)
{
    return CScript() << OP_2 << std::vector<unsigned char>(root.begin(), root.end());
}

} // namespace pqsig
