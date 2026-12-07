// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <pqsig/shrincs.h>

#include <crypto/common.h>
#include <crypto/hmac_sha256.h>
#include <crypto/sha256.h>
#include <support/cleanse.h>

#include <algorithm>
#include <cassert>
#include <cstring>

namespace shrincs {
namespace {

constexpr size_t N{16};

constexpr unsigned WOTS_CHAIN_BITS{4};
constexpr unsigned WOTS_CHAIN_MAX{(1U << WOTS_CHAIN_BITS) - 1};
constexpr unsigned SPHX_LAYER_COUNT{5};
constexpr unsigned SPHX_XMSS_HEIGHT{9};
constexpr unsigned SPHX_FORS_HEIGHT{13};
constexpr unsigned SPHX_FORS_COUNT{10};
constexpr unsigned FXMSS_INDEX_BITS{64};

constexpr unsigned WOTS_TW_CHAIN_COUNT1{32};
constexpr unsigned WOTS_TW_CHECKSUM_MAX{WOTS_TW_CHAIN_COUNT1 * WOTS_CHAIN_MAX};
constexpr unsigned WOTS_TW_CHAIN_COUNT2{3};
constexpr unsigned WOTS_TW_CHAIN_COUNT{WOTS_TW_CHAIN_COUNT1 + WOTS_TW_CHAIN_COUNT2};
constexpr size_t WOTS_TW_CHAINS_SIZE{WOTS_TW_CHAIN_COUNT * N};
constexpr unsigned WOTS_C_CHAIN_COUNT{32};
constexpr size_t WOTS_C_CHAINS_SIZE{WOTS_C_CHAIN_COUNT * N};
constexpr unsigned WOTS_C_CONSTANT_SUM{240};
constexpr size_t WOTS_C_SIG_SIZE{2 + WOTS_C_CHAINS_SIZE};

constexpr size_t SPHX_XMSS_SIGNATURE_SIZE{WOTS_TW_CHAINS_SIZE + N * SPHX_XMSS_HEIGHT};
constexpr size_t HYPERTREE_SIGNATURE_SIZE{SPHX_LAYER_COUNT * SPHX_XMSS_SIGNATURE_SIZE};
constexpr size_t FORS_DIGEST_SIZE{17};
constexpr size_t FORS_SIGNATURE_SIZE{N * SPHX_FORS_COUNT * (SPHX_FORS_HEIGHT + 1)};
constexpr unsigned SPHX_TREE_INDEX_BITS{SPHX_XMSS_HEIGHT * (SPHX_LAYER_COUNT - 1)};
constexpr size_t SPHX_DIGEST_TREE_INDEX_SIZE{5};
constexpr size_t SPHX_DIGEST_LEAF_INDEX_SIZE{2};
constexpr size_t SPHX_SIGNATURE_SIZE{N + FORS_SIGNATURE_SIZE + HYPERTREE_SIGNATURE_SIZE};

static_assert(WOTS_TW_CHECKSUM_MAX == 480);
static_assert(1 + SPHX_SIGNATURE_SIZE == STATELESS_SIG_SIZE);
static_assert(1 + N + 1 + WOTS_C_SIG_SIZE + N == STATEFUL_SIG_SIZE_MIN);
static_assert(1 + N + 8 + WOTS_C_SIG_SIZE + N * FXMSS_HEIGHT == STATEFUL_SIG_SIZE_MAX);
static_assert(FORS_DIGEST_SIZE == (SPHX_FORS_COUNT * SPHX_FORS_HEIGHT + 7) / 8);
static_assert(SPHX_DIGEST_TREE_INDEX_SIZE == (SPHX_TREE_INDEX_BITS + 7) / 8);

enum AdrsType : uint8_t {
    SL_WOTS_TW_HASH = 0,
    SL_WOTS_TW_PK = 1,
    SL_XMSS_TREE = 2,
    SL_FORS_TREE = 3,
    SL_FORS_ROOTS = 4,
    SL_WOTS_TW_PRF = 5,
    SL_FORS_PRF = 6,
    SF_WOTS_C_HASH = 16,
    SF_WOTS_C_PK = 17,
    SF_FXMSS_TREE = 18,
    SF_WOTS_C_PRF = 21,
    SF_WOTS_C_GRIND = 22,
};

using Node = std::array<uint8_t, N>;

/** A 22-byte tweak: height (1) | index (8) | type (1) | three 32-bit words, all big-endian. */
struct Adrs {
    uint8_t b[22];

    Adrs(uint8_t height, uint64_t index, AdrsType type, uint32_t w1 = 0, uint32_t w2 = 0, uint32_t w3 = 0)
    {
        b[0] = height;
        WriteBE64(b + 1, index);
        b[9] = type;
        WriteBE32(b + 10, w1);
        WriteBE32(b + 14, w2);
        WriteBE32(b + 18, w3);
    }
};

/** Tweaked hashes sharing the prefix pk_seed | 48 zero bytes, which is one SHA-256 block. */
class Hasher
{
    CSHA256 m_base;

public:
    explicit Hasher(const uint8_t* pk_seed)
    {
        uint8_t block[64]{};
        std::memcpy(block, pk_seed, N);
        m_base.Write(block, sizeof(block));
    }

    Node Tweak(const Adrs& adrs, const uint8_t* msg, size_t len) const
    {
        uint8_t full[CSHA256::OUTPUT_SIZE];
        CSHA256 h{m_base};
        h.Write(adrs.b, sizeof(adrs.b)).Write(msg, len).Finalize(full);
        Node out;
        std::memcpy(out.data(), full, N);
        return out;
    }

    Node F(const Adrs& adrs, const Node& in) const { return Tweak(adrs, in.data(), N); }

    Node H(const Adrs& adrs, const Node& left, const Node& right) const
    {
        uint8_t m[2 * N];
        std::memcpy(m, left.data(), N);
        std::memcpy(m + N, right.data(), N);
        return Tweak(adrs, m, sizeof(m));
    }

    Node Grind(const Adrs& adrs, const uint8_t digest[32], uint16_t counter) const
    {
        uint8_t tail[10]{};
        WriteBE16(tail + 8, counter);
        uint8_t full[CSHA256::OUTPUT_SIZE];
        CSHA256 h{m_base};
        h.Write(adrs.b, 10).Write(digest, 32).Write(tail, sizeof(tail)).Finalize(full);
        Node out;
        std::memcpy(out.data(), full, N);
        return out;
    }
};

Node ReadNode(const uint8_t* p)
{
    Node n;
    std::memcpy(n.data(), p, N);
    return n;
}

void Append(std::vector<uint8_t>& out, const Node& n) { out.insert(out.end(), n.begin(), n.end()); }

/** Split the leading out_len * bits bits of x into big-endian groups; missing bits read as zero. */
template <size_t COUNT>
std::array<uint16_t, COUNT> Base2b(const uint8_t* x, size_t x_len, unsigned bits)
{
    std::array<uint16_t, COUNT> out{};
    size_t j{0};
    unsigned have{0};
    uint32_t total{0};
    for (size_t i = 0; i < COUNT; ++i) {
        while (have < bits) {
            total = (total << 8) | (j < x_len ? x[j] : 0);
            ++j;
            have += 8;
        }
        have -= bits;
        out[i] = static_cast<uint16_t>(total >> have);
        total &= (1U << have) - 1;
    }
    return out;
}

void HMsgSl(const uint8_t* R, const uint8_t* pk_seed, const uint8_t* sl_root, Span<const uint8_t> M, uint8_t out[32])
{
    uint8_t inner[32];
    CSHA256().Write(R, N).Write(pk_seed, N).Write(sl_root, N).Write(M.data(), M.size()).Finalize(inner);
    const uint8_t zeros[4]{};
    CSHA256().Write(R, N).Write(pk_seed, N).Write(inner, 32).Write(zeros, 4).Finalize(out);
}

void HMsgSf(const uint8_t* R, const uint8_t* pk_seed, const uint8_t* sf_root, uint8_t leaf_height, uint64_t leaf_index,
            Span<const uint8_t> M, uint8_t out[32])
{
    uint8_t leaf[9];
    leaf[0] = leaf_height;
    WriteBE64(leaf + 1, leaf_index);
    uint8_t inner[32];
    CSHA256().Write(R, N).Write(pk_seed, N).Write(sf_root, N).Write(leaf, 9).Write(M.data(), M.size()).Finalize(inner);
    CSHA256().Write(R, N).Write(pk_seed, N).Write(inner, 32).Write(leaf, 9).Finalize(out);
}

Node PrfMsgSl(const uint8_t* sk_prf, const uint8_t* opt_rand, Span<const uint8_t> M)
{
    uint8_t full[32];
    CHMAC_SHA256(sk_prf, N).Write(opt_rand, N).Write(M.data(), M.size()).Finalize(full);
    Node out = ReadNode(full);
    memory_cleanse(full, sizeof(full));
    return out;
}

Node PrfMsgSf(const uint8_t* sk_prf, const uint8_t* pk_seed, uint8_t leaf_height, uint64_t leaf_index,
              Span<const uint8_t> M)
{
    uint8_t key[64];
    std::memcpy(key, sk_prf, N);
    std::memset(key + N, 0xFF, 48);
    uint8_t leaf[9];
    leaf[0] = leaf_height;
    WriteBE64(leaf + 1, leaf_index);
    uint8_t full[32];
    CHMAC_SHA256(key, sizeof(key)).Write(pk_seed, N).Write(leaf, 9).Write(M.data(), M.size()).Finalize(full);
    Node out = ReadNode(full);
    memory_cleanse(key, sizeof(key));
    memory_cleanse(full, sizeof(full));
    return out;
}

//
// WOTS-TW (stateless path)
//

Node WotsTwChain(const Hasher& hs, Node node, unsigned start, unsigned stop, uint8_t layer, uint64_t tree,
                 uint32_t keypair, uint32_t chain)
{
    for (unsigned j = start; j < stop; ++j) {
        node = hs.F(Adrs(layer, tree, SL_WOTS_TW_HASH, keypair, chain, j), node);
    }
    return node;
}

std::array<uint16_t, WOTS_TW_CHAIN_COUNT> WotsTwIndexes(const Node& message)
{
    const auto msg = Base2b<WOTS_TW_CHAIN_COUNT1>(message.data(), N, WOTS_CHAIN_BITS);
    unsigned sum{0};
    std::array<uint16_t, WOTS_TW_CHAIN_COUNT> out{};
    for (unsigned i = 0; i < WOTS_TW_CHAIN_COUNT1; ++i) {
        out[i] = msg[i];
        sum += msg[i];
    }
    const unsigned checksum{WOTS_TW_CHECKSUM_MAX - sum};
    for (unsigned i = 0; i < WOTS_TW_CHAIN_COUNT2; ++i) {
        out[WOTS_TW_CHAIN_COUNT - 1 - i] = (checksum >> (WOTS_CHAIN_BITS * i)) & WOTS_CHAIN_MAX;
    }
    return out;
}

Node WotsTwPubKeyGen(const Hasher& hs, const uint8_t* sk_seed, uint8_t layer, uint64_t tree, uint32_t keypair)
{
    uint8_t tips[WOTS_TW_CHAINS_SIZE]{};
    for (unsigned i = 0; i < WOTS_TW_CHAIN_COUNT; ++i) {
        Node sk = hs.Tweak(Adrs(layer, tree, SL_WOTS_TW_PRF, keypair, i), sk_seed, N);
        const Node tip = WotsTwChain(hs, sk, 0, WOTS_CHAIN_MAX, layer, tree, keypair, i);
        std::memcpy(tips + i * N, tip.data(), N);
        memory_cleanse(sk.data(), N);
    }
    return hs.Tweak(Adrs(layer, tree, SL_WOTS_TW_PK, keypair), tips, sizeof(tips));
}

void WotsTwSign(const Hasher& hs, const Node& message, const uint8_t* sk_seed, uint8_t layer, uint64_t tree,
                uint32_t keypair, std::vector<uint8_t>& out)
{
    const auto indexes = WotsTwIndexes(message);
    for (unsigned i = 0; i < WOTS_TW_CHAIN_COUNT; ++i) {
        Node sk = hs.Tweak(Adrs(layer, tree, SL_WOTS_TW_PRF, keypair, i), sk_seed, N);
        Append(out, WotsTwChain(hs, sk, 0, indexes[i], layer, tree, keypair, i));
        memory_cleanse(sk.data(), N);
    }
}

Node WotsTwPubKeyFromSig(const Hasher& hs, const uint8_t* sig, const Node& message, uint8_t layer, uint64_t tree,
                         uint32_t keypair)
{
    const auto indexes = WotsTwIndexes(message);
    uint8_t tips[WOTS_TW_CHAINS_SIZE]{};
    for (unsigned i = 0; i < WOTS_TW_CHAIN_COUNT; ++i) {
        const Node tip = WotsTwChain(hs, ReadNode(sig + i * N), indexes[i], WOTS_CHAIN_MAX, layer, tree, keypair, i);
        std::memcpy(tips + i * N, tip.data(), N);
    }
    return hs.Tweak(Adrs(layer, tree, SL_WOTS_TW_PK, keypair), tips, sizeof(tips));
}

//
// WOTS+C (stateful path)
//

Node WotsCChain(const Hasher& hs, Node node, unsigned start, unsigned stop, uint8_t height, uint64_t index,
                uint32_t chain)
{
    for (unsigned j = start; j < stop; ++j) {
        node = hs.F(Adrs(height, index, SF_WOTS_C_HASH, 0, chain, j), node);
    }
    return node;
}

Adrs WotsCPrfAdrs(uint8_t height, uint64_t index, bool balanced, uint8_t depth, uint32_t chain)
{
    return Adrs(height, index, SF_WOTS_C_PRF, (uint32_t{balanced} << 24) | (uint32_t{depth} << 16), chain);
}

/** The constant-sum chain indexes counter yields for digest, if it yields any. */
std::optional<std::array<uint16_t, WOTS_C_CHAIN_COUNT>> WotsCMapDigest(const Hasher& hs, const uint8_t digest[32],
                                                                       uint8_t height, uint64_t index,
                                                                       uint16_t counter)
{
    const Node hashed = hs.Grind(Adrs(height, index, SF_WOTS_C_GRIND), digest, counter);
    const auto indexes = Base2b<WOTS_C_CHAIN_COUNT>(hashed.data(), N, WOTS_CHAIN_BITS);
    unsigned sum{0};
    for (const uint16_t v : indexes) sum += v;
    if (sum != WOTS_C_CONSTANT_SUM) return std::nullopt;
    return indexes;
}

Node WotsCPubKeyGen(const Hasher& hs, const uint8_t* sk_seed, uint8_t height, uint64_t index, bool balanced,
                    uint8_t depth)
{
    uint8_t tips[WOTS_C_CHAINS_SIZE]{};
    for (unsigned i = 0; i < WOTS_C_CHAIN_COUNT; ++i) {
        Node sk = hs.Tweak(WotsCPrfAdrs(height, index, balanced, depth, i), sk_seed, N);
        const Node tip = WotsCChain(hs, sk, 0, WOTS_CHAIN_MAX, height, index, i);
        std::memcpy(tips + i * N, tip.data(), N);
        memory_cleanse(sk.data(), N);
    }
    return hs.Tweak(Adrs(height, index, SF_WOTS_C_PK), tips, sizeof(tips));
}

bool WotsCSign(const Hasher& hs, const uint8_t digest[32], const uint8_t* sk_seed, uint8_t height, uint64_t index,
               bool balanced, uint8_t depth, std::vector<uint8_t>& out)
{
    for (uint32_t counter = 0; counter < 65536; ++counter) {
        const auto indexes = WotsCMapDigest(hs, digest, height, index, static_cast<uint16_t>(counter));
        if (!indexes) continue;
        uint8_t ctr[2];
        WriteBE16(ctr, static_cast<uint16_t>(counter));
        out.insert(out.end(), ctr, ctr + 2);
        for (unsigned i = 0; i < WOTS_C_CHAIN_COUNT; ++i) {
            Node sk = hs.Tweak(WotsCPrfAdrs(height, index, balanced, depth, i), sk_seed, N);
            Append(out, WotsCChain(hs, sk, 0, (*indexes)[i], height, index, i));
            memory_cleanse(sk.data(), N);
        }
        return true;
    }
    return false;
}

std::optional<Node> WotsCPubKeyFromSig(const Hasher& hs, const uint8_t* sig, const uint8_t digest[32], uint8_t height,
                                       uint64_t index)
{
    const auto indexes = WotsCMapDigest(hs, digest, height, index, ReadBE16(sig));
    if (!indexes) return std::nullopt;
    uint8_t tips[WOTS_C_CHAINS_SIZE]{};
    for (unsigned i = 0; i < WOTS_C_CHAIN_COUNT; ++i) {
        const Node tip = WotsCChain(hs, ReadNode(sig + 2 + i * N), (*indexes)[i], WOTS_CHAIN_MAX, height, index, i);
        std::memcpy(tips + i * N, tip.data(), N);
    }
    return hs.Tweak(Adrs(height, index, SF_WOTS_C_PK), tips, sizeof(tips));
}

//
// XMSS and hypertree (stateless path)
//

Node XmssNode(const Hasher& hs, const uint8_t* sk_seed, uint32_t node_index, uint32_t node_height, uint8_t layer,
              uint64_t tree)
{
    if (node_height == 0) return WotsTwPubKeyGen(hs, sk_seed, layer, tree, node_index);
    const Node l = XmssNode(hs, sk_seed, node_index << 1, node_height - 1, layer, tree);
    const Node r = XmssNode(hs, sk_seed, (node_index << 1) + 1, node_height - 1, layer, tree);
    return hs.H(Adrs(layer, tree, SL_XMSS_TREE, 0, node_height, node_index), l, r);
}

Node XmssPubKeyFromSig(const Hasher& hs, uint32_t keypair, const uint8_t* sig, const Node& message, uint8_t layer,
                       uint64_t tree)
{
    Node node = WotsTwPubKeyFromSig(hs, sig, message, layer, tree, keypair);
    const uint8_t* auth{sig + WOTS_TW_CHAINS_SIZE};
    for (unsigned k = 0; k < SPHX_XMSS_HEIGHT; ++k) {
        const Adrs parent(layer, tree, SL_XMSS_TREE, 0, k + 1, keypair >> (k + 1));
        const Node sibling = ReadNode(auth + k * N);
        node = ((keypair >> k) & 1) ? hs.H(parent, sibling, node) : hs.H(parent, node, sibling);
    }
    return node;
}

void HypertreeSign(const Hasher& hs, Node message, const uint8_t* sk_seed, uint64_t tree, uint32_t leaf,
                   std::vector<uint8_t>& out)
{
    for (unsigned j = 0; j < SPHX_LAYER_COUNT; ++j) {
        const size_t start{out.size()};
        WotsTwSign(hs, message, sk_seed, j, tree, leaf, out);
        for (unsigned h = 0; h < SPHX_XMSS_HEIGHT; ++h) {
            Append(out, XmssNode(hs, sk_seed, (leaf >> h) ^ 1, h, j, tree));
        }
        message = XmssPubKeyFromSig(hs, leaf, out.data() + start, message, j, tree);
        leaf = tree & ((1U << SPHX_XMSS_HEIGHT) - 1);
        tree >>= SPHX_XMSS_HEIGHT;
    }
}

bool HypertreeVerify(const Hasher& hs, Node message, const uint8_t* sig, uint64_t tree, uint32_t leaf,
                     const uint8_t* sl_root)
{
    for (unsigned j = 0; j < SPHX_LAYER_COUNT; ++j) {
        message = XmssPubKeyFromSig(hs, leaf, sig + j * SPHX_XMSS_SIGNATURE_SIZE, message, j, tree);
        leaf = tree & ((1U << SPHX_XMSS_HEIGHT) - 1);
        tree >>= SPHX_XMSS_HEIGHT;
    }
    return std::memcmp(message.data(), sl_root, N) == 0;
}

//
// FXMSS (stateful path)
//

Node FxmssNode(const Hasher& hs, const uint8_t* sk_seed, uint64_t node_index, uint8_t node_height, bool balanced,
               uint8_t depth)
{
    const unsigned node_depth{FXMSS_HEIGHT - node_height};
    if (balanced) {
        if (node_depth == depth) return WotsCPubKeyGen(hs, sk_seed, node_height, node_index, balanced, depth);
        const Node l = FxmssNode(hs, sk_seed, node_index << 1, node_height - 1, balanced, depth);
        const Node r = FxmssNode(hs, sk_seed, (node_index << 1) + 1, node_height - 1, balanced, depth);
        return hs.H(Adrs(node_height, node_index, SF_FXMSS_TREE), l, r);
    }
    // Unbalanced: every right child is a leaf, and only index 0 has children.
    if (node_index != 0 || node_depth == depth) {
        return WotsCPubKeyGen(hs, sk_seed, node_height, node_index, balanced, depth);
    }
    // Fold the spine below this node from the bottom up instead of recursing down it.
    Node node = WotsCPubKeyGen(hs, sk_seed, FXMSS_HEIGHT - depth, 0, balanced, depth);
    for (unsigned d = depth; d > node_depth; --d) {
        const uint8_t child_height = FXMSS_HEIGHT - d;
        const Node right = WotsCPubKeyGen(hs, sk_seed, child_height, 1, balanced, depth);
        node = hs.H(Adrs(child_height + 1, 0, SF_FXMSS_TREE), node, right);
    }
    return node;
}

std::optional<Node> FxmssPubKeyFromSig(const Hasher& hs, uint64_t leaf_index, uint8_t leaf_height, const uint8_t* sig,
                                       const uint8_t digest[32])
{
    const unsigned leaf_depth{FXMSS_HEIGHT - leaf_height};
    auto node = WotsCPubKeyFromSig(hs, sig, digest, leaf_height, leaf_index);
    if (!node) return std::nullopt;
    const uint8_t* auth{sig + WOTS_C_SIG_SIZE};
    for (unsigned level = 0; level < leaf_depth; ++level) {
        const uint64_t ancestor{level < 64 ? leaf_index >> level : 0};
        const Adrs parent(static_cast<uint8_t>(leaf_height + level + 1), ancestor >> 1, SF_FXMSS_TREE);
        const Node sibling = ReadNode(auth + level * N);
        node = (ancestor & 1) ? hs.H(parent, sibling, *node) : hs.H(parent, *node, sibling);
    }
    return node;
}

//
// FORS (stateless path)
//

Node ForsNode(const Hasher& hs, const uint8_t* sk_seed, uint32_t node_index, uint32_t node_height, uint64_t tree,
              uint32_t keypair)
{
    if (node_height == 0) {
        Node sk = hs.Tweak(Adrs(0, tree, SL_FORS_PRF, keypair, 0, node_index), sk_seed, N);
        const Node leaf = hs.F(Adrs(0, tree, SL_FORS_TREE, keypair, 0, node_index), sk);
        memory_cleanse(sk.data(), N);
        return leaf;
    }
    const Node l = ForsNode(hs, sk_seed, node_index << 1, node_height - 1, tree, keypair);
    const Node r = ForsNode(hs, sk_seed, (node_index << 1) + 1, node_height - 1, tree, keypair);
    return hs.H(Adrs(0, tree, SL_FORS_TREE, keypair, node_height, node_index), l, r);
}

void ForsSign(const Hasher& hs, const uint8_t* digest, const uint8_t* sk_seed, uint64_t tree, uint32_t keypair,
              std::vector<uint8_t>& out)
{
    const auto index_set = Base2b<SPHX_FORS_COUNT>(digest, FORS_DIGEST_SIZE, SPHX_FORS_HEIGHT);
    for (unsigned i = 0; i < SPHX_FORS_COUNT; ++i) {
        const uint32_t tree_index{(i << SPHX_FORS_HEIGHT) + index_set[i]};
        Append(out, hs.Tweak(Adrs(0, tree, SL_FORS_PRF, keypair, 0, tree_index), sk_seed, N));
        for (unsigned j = 0; j < SPHX_FORS_HEIGHT; ++j) {
            Append(out, ForsNode(hs, sk_seed, (tree_index >> j) ^ 1, j, tree, keypair));
        }
    }
}

Node ForsPubKeyFromSig(const Hasher& hs, const uint8_t* sig, const uint8_t* digest, uint64_t tree, uint32_t keypair)
{
    const auto index_set = Base2b<SPHX_FORS_COUNT>(digest, FORS_DIGEST_SIZE, SPHX_FORS_HEIGHT);
    uint8_t roots[SPHX_FORS_COUNT * N]{};
    for (unsigned i = 0; i < SPHX_FORS_COUNT; ++i) {
        const uint8_t* part{sig + i * N * (SPHX_FORS_HEIGHT + 1)};
        const uint32_t tree_index{(i << SPHX_FORS_HEIGHT) + index_set[i]};
        Node node = hs.F(Adrs(0, tree, SL_FORS_TREE, keypair, 0, tree_index), ReadNode(part));
        for (unsigned j = 0; j < SPHX_FORS_HEIGHT; ++j) {
            const Adrs parent(0, tree, SL_FORS_TREE, keypair, j + 1, tree_index >> (j + 1));
            const Node sibling = ReadNode(part + N * (j + 1));
            node = ((tree_index >> j) & 1) ? hs.H(parent, sibling, node) : hs.H(parent, node, sibling);
        }
        std::memcpy(roots + i * N, node.data(), N);
    }
    return hs.Tweak(Adrs(0, tree, SL_FORS_ROOTS, keypair), roots, sizeof(roots));
}

//
// Stateless (SLH-DSA variant) message handling
//

struct SlDigest {
    uint8_t fors[FORS_DIGEST_SIZE];
    uint64_t tree;
    uint32_t leaf;
};

SlDigest SlDigestMessage(const uint8_t* R, const uint8_t* pk_seed, const uint8_t* sl_root, Span<const uint8_t> M)
{
    uint8_t digest[32];
    HMsgSl(R, pk_seed, sl_root, M, digest);
    SlDigest out;
    std::memcpy(out.fors, digest, FORS_DIGEST_SIZE);
    uint64_t tree{0};
    for (size_t i = 0; i < SPHX_DIGEST_TREE_INDEX_SIZE; ++i) tree = (tree << 8) | digest[FORS_DIGEST_SIZE + i];
    out.tree = tree & ((uint64_t{1} << SPHX_TREE_INDEX_BITS) - 1);
    const uint8_t* leaf{digest + FORS_DIGEST_SIZE + SPHX_DIGEST_TREE_INDEX_SIZE};
    static_assert(SPHX_DIGEST_LEAF_INDEX_SIZE == 2);
    out.leaf = ReadBE16(leaf) & ((1U << SPHX_XMSS_HEIGHT) - 1);
    return out;
}

/** 0x00 | len(ctx) | ctx | bound | message, as FIPS 205 pure signing prefixes its message. */
std::vector<uint8_t> Contextualize(Span<const uint8_t> ctx, const uint8_t* bound, Span<const uint8_t> message)
{
    std::vector<uint8_t> out;
    out.reserve(2 + ctx.size() + N + message.size());
    out.push_back(0);
    out.push_back(static_cast<uint8_t>(ctx.size()));
    out.insert(out.end(), ctx.begin(), ctx.end());
    out.insert(out.end(), bound, bound + N);
    out.insert(out.end(), message.begin(), message.end());
    return out;
}

struct LeafPosition {
    uint64_t index;
    uint8_t height;
};

std::optional<LeafPosition> LeafSelect(uint8_t shape, uint8_t depth, std::optional<uint64_t> state_ctr)
{
    if (!state_ctr || depth == 0) return std::nullopt;
    if (shape == SHAPE_UNBALANCED) {
        if (*state_ctr == depth) return LeafPosition{0, static_cast<uint8_t>(FXMSS_HEIGHT - depth)};
        if (*state_ctr < depth) return LeafPosition{1, static_cast<uint8_t>(FXMSS_HEIGHT - 1 - *state_ctr)};
        return std::nullopt;
    }
    if (depth >= FXMSS_INDEX_BITS || *state_ctr < (uint64_t{1} << depth)) {
        return LeafPosition{*state_ctr, static_cast<uint8_t>(FXMSS_HEIGHT - depth)};
    }
    return std::nullopt;
}

size_t LeafIndexSize(unsigned leaf_depth) { return (std::min(leaf_depth, FXMSS_INDEX_BITS) + 7) / 8; }

} // namespace

bool IsSupportedStructure(uint8_t shape, uint8_t depth)
{
    if (shape == SHAPE_UNBALANCED) return true;
    return shape == SHAPE_BALANCED && depth <= BXMSS_MAX_SUPPORTED_DEPTH;
}

uint64_t StatefulCapacity(uint8_t shape, uint8_t depth)
{
    if (depth == 0 || !IsSupportedStructure(shape, depth)) return 0;
    if (shape == SHAPE_UNBALANCED) return uint64_t{depth} + 1;
    return uint64_t{1} << depth;
}

bool KeyGen(Span<const uint8_t> seed, uint8_t shape, uint8_t depth, SecKey& seckey, PubKey& pubkey)
{
    if (seed.size() != SEED_SIZE || !IsSupportedStructure(shape, depth)) return false;
    const uint8_t* sk_seed{seed.data()};
    const uint8_t* pk_seed{seed.data() + 32};
    const Hasher hs(pk_seed);

    const Node sl_root = XmssNode(hs, sk_seed, 0, SPHX_XMSS_HEIGHT, SPHX_LAYER_COUNT - 1, 0);
    const Node sf_root = FxmssNode(hs, sk_seed, 0, FXMSS_HEIGHT, shape == SHAPE_BALANCED, depth);

    std::memcpy(seckey.data(), seed.data(), SEED_SIZE);
    std::memcpy(seckey.data() + 48, sl_root.data(), N);
    seckey[STRUCTURE_OFFSET] = shape;
    seckey[STRUCTURE_OFFSET + 1] = depth;
    std::memcpy(seckey.data() + 66, sf_root.data(), N);
    pubkey = PubKeyFromSecKey(seckey);
    return true;
}

PubKey PubKeyFromSecKey(const SecKey& seckey)
{
    PubKey pk;
    std::memcpy(pk.data(), seckey.data() + 32, 32);
    std::memcpy(pk.data() + 32, seckey.data() + 66, N);
    return pk;
}

std::optional<std::vector<uint8_t>> Sign(Span<const uint8_t> message, Span<const uint8_t> ctx, const SecKey& seckey,
                                         std::optional<uint64_t> state_ctr, Span<const uint8_t> opt_rand)
{
    if (ctx.size() > 255) return std::nullopt;
    if (!opt_rand.empty() && opt_rand.size() != N) return std::nullopt;

    const uint8_t* sk_seed{seckey.data()};
    const uint8_t* sk_prf{seckey.data() + 16};
    const uint8_t* pk_seed{seckey.data() + 32};
    const uint8_t* sl_root{seckey.data() + 48};
    const uint8_t shape{seckey[STRUCTURE_OFFSET]};
    const uint8_t depth{seckey[STRUCTURE_OFFSET + 1]};
    const uint8_t* sf_root{seckey.data() + 66};
    if (!IsSupportedStructure(shape, depth)) return std::nullopt;
    const bool balanced{shape == SHAPE_BALANCED};
    const Hasher hs(pk_seed);

    std::vector<uint8_t> sig;
    const auto leaf = LeafSelect(shape, depth, state_ctr);
    if (!leaf) {
        // Stateless path, bound to the stateful root.
        const std::vector<uint8_t> msg = Contextualize(ctx, sf_root, message);
        const Node R = PrfMsgSl(sk_prf, opt_rand.empty() ? pk_seed : opt_rand.data(), msg);
        const SlDigest d = SlDigestMessage(R.data(), pk_seed, sl_root, msg);

        sig.reserve(STATELESS_SIG_SIZE);
        sig.push_back(FXMSS_HEIGHT);
        Append(sig, R);
        const size_t fors_start{sig.size()};
        ForsSign(hs, d.fors, sk_seed, d.tree, d.leaf, sig);
        const Node fors_pk = ForsPubKeyFromSig(hs, sig.data() + fors_start, d.fors, d.tree, d.leaf);
        HypertreeSign(hs, fors_pk, sk_seed, d.tree, d.leaf, sig);
        assert(sig.size() == STATELESS_SIG_SIZE);
        return sig;
    }

    // Stateful path, bound to the stateless root.
    const std::vector<uint8_t> bound = Contextualize(ctx, sl_root, message);
    const Node R = PrfMsgSf(sk_prf, pk_seed, leaf->height, leaf->index, bound);
    uint8_t digest[32];
    HMsgSf(R.data(), pk_seed, sf_root, leaf->height, leaf->index, bound, digest);

    const unsigned leaf_depth{FXMSS_HEIGHT - leaf->height};
    const size_t index_size{LeafIndexSize(leaf_depth)};
    sig.reserve(1 + N + index_size + WOTS_C_SIG_SIZE + leaf_depth * N);
    sig.push_back(leaf->height);
    Append(sig, R);
    for (size_t i = 0; i < index_size; ++i) {
        sig.push_back(static_cast<uint8_t>(leaf->index >> (8 * (index_size - 1 - i))));
    }
    if (!WotsCSign(hs, digest, sk_seed, leaf->height, leaf->index, balanced, depth, sig)) return std::nullopt;
    for (unsigned level = 0; level < leaf_depth; ++level) {
        const uint64_t sibling{(level < 64 ? leaf->index >> level : 0) ^ 1};
        Append(sig, FxmssNode(hs, sk_seed, sibling, static_cast<uint8_t>(leaf->height + level), balanced, depth));
    }
    return sig;
}

bool Verify(Span<const uint8_t> message, Span<const uint8_t> signature, Span<const uint8_t> ctx,
            Span<const uint8_t> pubkey)
{
    if (pubkey.size() != PUBKEY_SIZE || ctx.size() > 255 || signature.empty()) return false;
    const uint8_t* pk_seed{pubkey.data()};
    const uint8_t* sl_root{pubkey.data() + 16};
    const uint8_t* sf_root{pubkey.data() + 32};
    const Hasher hs(pk_seed);
    const uint8_t indicator{signature[0]};

    if (indicator == FXMSS_HEIGHT) {
        if (signature.size() != STATELESS_SIG_SIZE) return false;
        const std::vector<uint8_t> msg = Contextualize(ctx, sf_root, message);
        const uint8_t* R{signature.data() + 1};
        const uint8_t* fors_sig{R + N};
        const uint8_t* ht_sig{fors_sig + FORS_SIGNATURE_SIZE};
        const SlDigest d = SlDigestMessage(R, pk_seed, sl_root, msg);
        const Node fors_pk = ForsPubKeyFromSig(hs, fors_sig, d.fors, d.tree, d.leaf);
        return HypertreeVerify(hs, fors_pk, ht_sig, d.tree, d.leaf, sl_root);
    }

    if (signature.size() < STATEFUL_SIG_SIZE_MIN || signature.size() > STATEFUL_SIG_SIZE_MAX) return false;
    const uint8_t leaf_height{indicator};
    const unsigned leaf_depth{FXMSS_HEIGHT - leaf_height};
    const size_t index_size{LeafIndexSize(leaf_depth)};
    if (signature.size() != 1 + N + index_size + WOTS_C_SIG_SIZE + size_t{leaf_depth} * N) return false;

    const uint8_t* R{signature.data() + 1};
    uint64_t leaf_index{0};
    for (size_t i = 0; i < index_size; ++i) leaf_index = (leaf_index << 8) | signature[1 + N + i];
    if (leaf_depth < FXMSS_INDEX_BITS && leaf_index >= (uint64_t{1} << leaf_depth)) return false;

    const std::vector<uint8_t> bound = Contextualize(ctx, sl_root, message);
    uint8_t digest[32];
    HMsgSf(R, pk_seed, sf_root, leaf_height, leaf_index, bound, digest);
    const auto root = FxmssPubKeyFromSig(hs, leaf_index, leaf_height, signature.data() + 1 + N + index_size, digest);
    return root && std::memcmp(root->data(), sf_root, N) == 0;
}

bool IsStatelessSignature(Span<const uint8_t> signature)
{
    return !signature.empty() && signature[0] == FXMSS_HEIGHT;
}

std::optional<uint64_t> StateCounterFromSignature(Span<const uint8_t> signature, uint8_t shape, uint8_t depth)
{
    if (signature.size() < STATEFUL_SIG_SIZE_MIN || signature.size() > STATEFUL_SIG_SIZE_MAX) return std::nullopt;
    if (depth == 0 || !IsSupportedStructure(shape, depth)) return std::nullopt;
    const uint8_t leaf_height{signature[0]};
    if (leaf_height == FXMSS_HEIGHT) return std::nullopt;
    const unsigned leaf_depth{FXMSS_HEIGHT - leaf_height};
    const size_t index_size{LeafIndexSize(leaf_depth)};
    if (signature.size() != 1 + N + index_size + WOTS_C_SIG_SIZE + size_t{leaf_depth} * N) return std::nullopt;
    uint64_t leaf_index{0};
    for (size_t i = 0; i < index_size; ++i) leaf_index = (leaf_index << 8) | signature[1 + N + i];

    if (shape == SHAPE_UNBALANCED) {
        if (leaf_depth > depth) return std::nullopt;
        if (leaf_index == 1) return leaf_depth - 1;
        if (leaf_index == 0 && leaf_depth == depth) return depth;
        return std::nullopt;
    }
    if (leaf_depth != depth) return std::nullopt;
    if (depth < FXMSS_INDEX_BITS && leaf_index >= (uint64_t{1} << depth)) return std::nullopt;
    return leaf_index;
}

size_t SignatureSize(uint8_t shape, uint8_t depth, std::optional<uint64_t> state_ctr)
{
    const auto leaf = LeafSelect(shape, depth, state_ctr);
    if (!leaf || !IsSupportedStructure(shape, depth)) return STATELESS_SIG_SIZE;
    const unsigned leaf_depth{FXMSS_HEIGHT - leaf->height};
    return 1 + N + LeafIndexSize(leaf_depth) + WOTS_C_SIG_SIZE + size_t{leaf_depth} * N;
}

} // namespace shrincs
