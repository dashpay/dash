// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BLS24_FUZZ_FUZZ_H
#define BLS24_FUZZ_FUZZ_H

// What the fuzz targets use that is not the library, in the names Dash Core's targets are
// written with: the registration of a target, a 32-byte hash type, and a reader of the input
// that takes numbers from its end and bytes from its beginning, as LLVM's FuzzedDataProvider
// does, so that an input means the same to a target here and to the one of the same name there.

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <span>
#include <type_traits>
#include <vector>

namespace fuzz {
using Target = void (*)(std::span<const uint8_t>);

struct Registration {
    const char* name;
    Target run;
    const Registration* next;
};

inline const Registration*& Targets()
{
    static const Registration* targets{nullptr};
    return targets;
}

struct Registrar {
    Registration registration;
    Registrar(const char* name, Target run) : registration{name, run, Targets()} { Targets() = &registration; }
};
} // namespace fuzz

#define FUZZ_TARGET(name)                                                      \
    static void name##_fuzz_target(std::span<const uint8_t> buffer);           \
    static const fuzz::Registrar name##_registrar{#name, &name##_fuzz_target}; \
    static void name##_fuzz_target(std::span<const uint8_t> buffer)

class FuzzedDataProvider
{
    const uint8_t* m_data;
    size_t m_remaining;

public:
    FuzzedDataProvider(const uint8_t* data, size_t size) : m_data{data}, m_remaining{size} {}

    size_t remaining_bytes() const { return m_remaining; }

    template <typename T>
    T ConsumeIntegralInRange(T min, T max)
    {
        static_assert(std::is_integral_v<T> && sizeof(T) <= sizeof(uint64_t));
        if (min > max) return min;
        const uint64_t range{static_cast<uint64_t>(max) - static_cast<uint64_t>(min)};
        uint64_t result{0};
        size_t offset{0};
        while (offset < sizeof(T) * 8 && (range >> offset) > 0 && m_remaining != 0) {
            --m_remaining;
            result = (result << 8) | m_data[m_remaining];
            offset += 8;
        }
        if (range != std::numeric_limits<uint64_t>::max()) result %= range + 1;
        return static_cast<T>(static_cast<uint64_t>(min) + result);
    }

    template <typename T>
    std::vector<T> ConsumeBytes(size_t count)
    {
        static_assert(sizeof(T) == 1);
        count = std::min(count, m_remaining);
        std::vector<T> out(count);
        std::copy_n(m_data, count, reinterpret_cast<uint8_t*>(out.data()));
        m_data += count;
        m_remaining -= count;
        return out;
    }

    template <typename T>
    std::vector<T> ConsumeRemainingBytes()
    {
        return ConsumeBytes<T>(m_remaining);
    }
};

//! 32 bytes, as a hash is held in Dash Core
class uint256
{
    std::array<uint8_t, 32> m_data{};

public:
    bool IsNull() const
    {
        return std::all_of(m_data.begin(), m_data.end(), [](uint8_t b) { return b == 0; });
    }
    uint8_t* begin() { return m_data.data(); }
    const uint8_t* begin() const { return m_data.data(); }
    uint8_t* data() { return m_data.data(); }
    const uint8_t* data() const { return m_data.data(); }
    static constexpr size_t size() { return 32; }
    friend bool operator==(const uint256& a, const uint256& b) { return a.m_data == b.m_data; }
};

//! 32 bytes of the input, or zeros if the input has fewer
inline uint256 ConsumeUInt256(FuzzedDataProvider& provider)
{
    uint256 out;
    const std::vector<uint8_t> bytes{provider.ConsumeBytes<uint8_t>(32)};
    if (bytes.size() == 32) std::copy(bytes.begin(), bytes.end(), out.begin());
    return out;
}

#endif // BLS24_FUZZ_FUZZ_H
