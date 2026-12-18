// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <bls24/bls24.h>

#include <test/fuzz/FuzzedDataProvider.h>
#include <test/fuzz/fuzz.h>

#include <algorithm>
#include <array>
#include <cassert>
#include <cstdint>
#include <span>
#include <stddef.h>
#include <vector>

namespace {
/**
 * What decoding promises of any bytes: an accepted encoding is that of infinity or of a point of
 * the subgroup, it is the only encoding of that point, and a point of the curve that is refused
 * is outside of the subgroup. The subgroup is tested here by its definition, which is not the
 * test the decoder runs.
 */
template <typename Point, size_t SIZE>
void CheckDecoding(std::span<const uint8_t> buffer)
{
    Point point;
    if (point.Decode(buffer)) {
        assert(buffer.size() == SIZE);
        std::array<uint8_t, SIZE> encoded;
        point.Encode(encoded.data());
        assert(std::equal(buffer.begin(), buffer.end(), encoded.begin()));
        assert(point.IsInfinity() || bls24::InSubgroupByOrder(point));
        Point again;
        const bool decoded{again.Decode(encoded)};
        assert(decoded && again == point);
        return;
    }
    assert(point.IsInfinity());
    Point any;
    if (bls24::DecodeAnyCurvePoint(any, buffer) && !any.IsInfinity()) {
        assert(!bls24::InSubgroupByOrder(any));
    }
}
} // namespace

FUZZ_TARGET(bls24_decode)
{
    FuzzedDataProvider provider{buffer.data(), buffer.size()};
    const bool g1{provider.ConsumeBool()};
    const std::vector<uint8_t> bytes{provider.ConsumeRemainingBytes<uint8_t>()};
    if (g1) {
        CheckDecoding<bls24::G1, bls24::G1_SIZE>(bytes);
    } else {
        CheckDecoding<bls24::G2, bls24::G2_SIZE>(bytes);
    }
}
