// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <bls/bls.h>
#include <bls/scheme.h>
#include <llmq/net_signing.h>
#include <llmq/signing_shares.h>
#include <span.h>
#include <streams.h>

#include <test/fuzz/FuzzedDataProvider.h>
#include <test/fuzz/fuzz.h>

#include <algorithm>
#include <cassert>
#include <cstdint>
#include <ios>
#include <stddef.h>
#include <utility>
#include <vector>

/**
 * QBSIGSHARES and QBSIGSHARES24 have one layout and shares of the size of their curve. The decoder of the message
 * bounds the count of batches and of shares as it reads, on top of the serializer of a batch. A payload that the
 * serializer writes within the bounds is read back whole under its curve, and a payload the decoder takes is written
 * again byte for byte.
 */
FUZZ_TARGET(batched_sig_shares_framing)
{
    FuzzedDataProvider provider{buffer.data(), buffer.size()};
    const BLSCurve curve{provider.ConsumeBool() ? BLSCurve::Bls24_509 : BLSCurve::Bls12_381};
    const size_t share_size{CBLSSignature::SizeFor(BLSSchemeOf(curve))};

    std::vector<llmq::CBatchedSigShares> written(provider.ConsumeIntegralInRange<size_t>(0, 4));
    size_t remaining{llmq::MAX_MSGS_TOTAL_BATCHED_SIGS};
    for (auto& batch : written) {
        batch.curve = curve;
        batch.sessionId = provider.ConsumeIntegral<uint32_t>();
        const size_t count{provider.ConsumeIntegralInRange<size_t>(0, std::min<size_t>(remaining, 8))};
        remaining -= count;
        for (size_t i = 0; i < count; ++i) {
            CBLSLazySignature share;
            std::vector<uint8_t> bytes{provider.ConsumeBytes<uint8_t>(share_size)};
            bytes.resize(share_size);
            DataStream share_bytes{bytes};
            share.Unserialize(share_bytes, BLSSchemeOf(curve));
            batch.sigShares.emplace_back(provider.ConsumeIntegral<uint16_t>(), share);
        }
    }
    DataStream written_bytes{};
    written_bytes << written;
    const DataStream written_copy{written_bytes};
    const auto read{llmq::UnserializeBatchedSigShares(written_bytes, curve)};
    assert(written_bytes.empty());
    DataStream reread_bytes{};
    reread_bytes << read;
    assert(std::ranges::equal(reread_bytes, written_copy));

    const std::vector<uint8_t> raw{provider.ConsumeRemainingBytes<uint8_t>()};
    DataStream payload{raw};
    std::vector<llmq::CBatchedSigShares> decoded;
    try {
        decoded = llmq::UnserializeBatchedSigShares(payload, curve);
    } catch (const std::ios_base::failure&) {
        return;
    }
    for (const auto& batch : decoded) {
        assert(batch.curve == curve);
    }
    DataStream encoded{};
    encoded << decoded;
    const size_t consumed{raw.size() - payload.size()};
    assert(std::ranges::equal(MakeUCharSpan(encoded), Span{raw}.first(consumed)));
}
