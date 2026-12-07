// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_WALLET_HARDENEDTREE_H
#define BITCOIN_WALLET_HARDENEDTREE_H

#include <span.h>

#include <array>
#include <cstdint>
#include <string_view>

/**
 * The Dash hardened tree of key-wallet (rust-dashcore, key-wallet/src/derivation_hardened.rs):
 * hardened-only HMAC-SHA512 derivation from a BIP39 seed with no curve arithmetic, as SLIP-0010
 * derives Ed25519, and an HKDF-SHA256 expansion of a node's secret into the key of one scheme.
 */
namespace wallet::hardened {

class Node
{
public:
    static constexpr size_t SECRET_SIZE{32};

    static Node Master(Span<const unsigned char> bip39_seed);
    //! The hardened child of index (index < 2^31; the hardened bit is set here)
    Node Child(uint32_t index) const;
    //! The DIP-14 256-bit hardened child
    Node Child256(const std::array<unsigned char, 32>& index) const;

    Span<const unsigned char> Secret() const { return Span{m_bytes}.first(SECRET_SIZE); }
    Span<const unsigned char> ChainCode() const { return Span{m_bytes}.subspan(SECRET_SIZE); }

    Node(const Node&) = default;
    Node& operator=(const Node&) = default;
    ~Node();

private:
    Node() = default;
    std::array<unsigned char, 64> m_bytes{};
};

//! HKDF-SHA256 (RFC 5869) with an empty salt: out.size() bytes of the expansion of ikm under info
void HkdfSha256(Span<const unsigned char> ikm, std::string_view info, Span<unsigned char> out);

//! The 32-byte key of a scheme at node: HKDF-SHA256 of the node's secret under the scheme's tag
void LeafKey(const Node& node, std::string_view tag, std::array<unsigned char, 32>& out);

} // namespace wallet::hardened

#endif // BITCOIN_WALLET_HARDENEDTREE_H
