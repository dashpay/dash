// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <wallet/hardenedtree.h>

#include <crypto/hmac_sha256.h>
#include <crypto/hmac_sha512.h>
#include <support/cleanse.h>
#include <util/check.h>

#include <algorithm>

namespace wallet::hardened {
namespace {
constexpr std::string_view MASTER_HMAC_KEY{"PQ seed"};
constexpr uint32_t HARDENED_BIT{0x80000000};
} // namespace

Node::~Node() { memory_cleanse(m_bytes.data(), m_bytes.size()); }

Node Node::Master(Span<const unsigned char> bip39_seed)
{
    Node node;
    CHMAC_SHA512{UCharCast(MASTER_HMAC_KEY.data()), MASTER_HMAC_KEY.size()}
        .Write(bip39_seed.data(), bip39_seed.size())
        .Finalize(node.m_bytes.data());
    return node;
}

Node Node::Child(uint32_t index) const
{
    Assume((index & HARDENED_BIT) == 0);
    const uint32_t number{index | HARDENED_BIT};
    const unsigned char be[4]{static_cast<uint8_t>(number >> 24), static_cast<uint8_t>(number >> 16), static_cast<uint8_t>(number >> 8), static_cast<uint8_t>(number)};
    const unsigned char zero{0};
    Node child;
    CHMAC_SHA512{ChainCode().data(), ChainCode().size()}
        .Write(&zero, 1)
        .Write(Secret().data(), Secret().size())
        .Write(be, sizeof(be))
        .Finalize(child.m_bytes.data());
    return child;
}

Node Node::Child256(const std::array<unsigned char, 32>& index) const
{
    const unsigned char zero{0};
    Node child;
    CHMAC_SHA512{ChainCode().data(), ChainCode().size()}
        .Write(&zero, 1)
        .Write(Secret().data(), Secret().size())
        .Write(index.data(), index.size())
        .Finalize(child.m_bytes.data());
    return child;
}

void HkdfSha256(Span<const unsigned char> ikm, std::string_view info, Span<unsigned char> out)
{
    Assume(out.size() <= 255 * CHMAC_SHA256::OUTPUT_SIZE);
    unsigned char prk[CHMAC_SHA256::OUTPUT_SIZE];
    const unsigned char empty_salt{0};
    CHMAC_SHA256{&empty_salt, 0}.Write(ikm.data(), ikm.size()).Finalize(prk);
    unsigned char block[CHMAC_SHA256::OUTPUT_SIZE];
    size_t done{0};
    for (unsigned char counter{1}; done < out.size(); ++counter) {
        CHMAC_SHA256 hmac{prk, sizeof(prk)};
        if (counter > 1) hmac.Write(block, sizeof(block));
        hmac.Write(UCharCast(info.data()), info.size()).Write(&counter, 1).Finalize(block);
        const size_t take{std::min(sizeof(block), out.size() - done)};
        std::copy_n(block, take, out.begin() + done);
        done += take;
    }
    memory_cleanse(prk, sizeof(prk));
    memory_cleanse(block, sizeof(block));
}

// cppcheck-suppress constParameterReference ; HkdfSha256 writes out through a Span
void LeafKey(const Node& node, std::string_view tag, std::array<unsigned char, 32>& out)
{
    HkdfSha256(node.Secret(), tag, out);
}

} // namespace wallet::hardened
