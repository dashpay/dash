// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_BLS_BLS24_ENABLED_H
#define BITCOIN_BLS_BLS24_ENABLED_H

namespace bls24 {
/**
 * Whether the network this process is on has the curve in its rules, at any height. While it has
 * not, which is the default, no point is decoded: BLS24Decode() fails without reading the bytes, so
 * that no code of the curve runs on bytes from a peer, a block or a file. The parsers that tell a
 * payload of the curve by its version or its size ask the same question and read such a payload
 * as they did before the curve existed.
 *
 * Nothing in the node sets it yet: the code that puts the curve in a network's rules sets it where
 * the parameters become those of the process.
 */
[[nodiscard]] bool Enabled();
void SetEnabled(bool enabled);

/**
 * While one lives, Enabled() answers "no" to the thread that made it: what that thread reads and
 * writes, it reads and writes as a process on a network without the curve does. For a message of
 * one of the curve's quorum types that arrives before the deployment is active, which is to get
 * what such a process gives it. An object that was read under it is not used after it.
 */
class WithoutCurve
{
public:
    WithoutCurve();
    ~WithoutCurve();
    WithoutCurve(const WithoutCurve&) = delete;
    WithoutCurve& operator=(const WithoutCurve&) = delete;
};
} // namespace bls24

#endif // BITCOIN_BLS_BLS24_ENABLED_H
