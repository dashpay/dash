// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BLS24_TEST_HARNESS_H
#define BLS24_TEST_HARNESS_H

// What the unit tests use that is not the library: the checks and the registration of cases, in
// the names Boost.Test gives them, and the few helpers the cases were written with in Dash Core
// (a 32-byte hash type, a seeded generator of test input, hex). The bodies of the cases are the
// same text here and there.

#include <algorithm>
#include <array>
#include <concepts>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <iostream>
#include <limits>
#include <span>
#include <sstream>
#include <stdexcept>
#include <string>
#include <vector>

// SHA-256 as RELIC has it, which the library links anyway
#include <relic.h>

namespace test {
struct Case {
    const char* name;
    void (*run)();
};

inline std::vector<Case>& Cases()
{
    static std::vector<Case> cases;
    return cases;
}

struct Registrar {
    Registrar(const char* name, void (*run)()) { Cases().push_back({name, run}); }
};

//! A check that the rest of its case cannot do without has failed
struct Fatal {
};

inline int& Failures()
{
    static int failures{0};
    return failures;
}

inline bool Check(bool ok, const char* expression, const char* file, int line, const std::string& message = {})
{
    if (!ok) {
        std::cout << file << ":" << line << ": FAILED " << expression;
        if (!message.empty()) std::cout << ": " << message;
        std::cout << std::endl;
        Failures()++;
    }
    return ok;
}

//! Runs the cases whose names contain the filter and returns the number of failed checks
inline int RunAll(const std::string& filter)
{
    size_t ran{0};
    for (const Case& test_case : Cases()) {
        if (std::string{test_case.name}.find(filter) == std::string::npos) continue;
        const int before{Failures()};
        try {
            test_case.run();
        } catch (const Fatal&) {
        } catch (const std::exception& e) {
            Check(false, "no exception", test_case.name, 0, e.what());
        }
        std::cout << (Failures() == before ? "ok      " : "FAILED  ") << test_case.name << std::endl;
        ran++;
    }
    std::cout << (Failures() ? "FAIL" : "PASS") << ": " << ran << " cases, " << Failures() << " failed checks" << std::endl;
    return Failures();
}
} // namespace test

#define BOOST_AUTO_TEST_CASE(name)                                      \
    static void name();                                                 \
    static const test::Registrar registrar_##name{#name, &name};        \
    static void name()
#define BOOST_CHECK(condition) test::Check(static_cast<bool>(condition), #condition, __FILE__, __LINE__)
#define BOOST_CHECK_MESSAGE(condition, message)                                              \
    do {                                                                                     \
        if (!static_cast<bool>(condition)) {                                                 \
            std::ostringstream boost_check_message;                                          \
            boost_check_message << message;                                                  \
            test::Check(false, #condition, __FILE__, __LINE__, boost_check_message.str());   \
        }                                                                                    \
    } while (0)
#define BOOST_CHECK_EQUAL(a, b) test::Check((a) == (b), #a " == " #b, __FILE__, __LINE__)
#define BOOST_CHECK_GE(a, b) test::Check((a) >= (b), #a " >= " #b, __FILE__, __LINE__)
#define BOOST_REQUIRE(condition)                                                                           \
    do {                                                                                                   \
        if (!test::Check(static_cast<bool>(condition), #condition, __FILE__, __LINE__)) throw test::Fatal{}; \
    } while (0)
#define BOOST_REQUIRE_EQUAL(a, b)                                                                  \
    do {                                                                                           \
        if (!test::Check((a) == (b), #a " == " #b, __FILE__, __LINE__)) throw test::Fatal{};       \
    } while (0)

//! 32 bytes, as a hash is held in Dash Core
class uint256
{
    std::array<uint8_t, 32> m_data{};

public:
    constexpr uint256() = default;
    constexpr explicit uint256(uint8_t v) { m_data[0] = v; }
    explicit uint256(std::span<const uint8_t> bytes)
    {
        if (bytes.size() != m_data.size()) throw std::invalid_argument("uint256 from other than 32 bytes");
        std::copy(bytes.begin(), bytes.end(), m_data.begin());
    }

    bool IsNull() const
    {
        return std::all_of(m_data.begin(), m_data.end(), [](uint8_t b) { return b == 0; });
    }
    uint8_t* begin() { return m_data.data(); }
    uint8_t* end() { return m_data.data() + m_data.size(); }
    const uint8_t* begin() const { return m_data.data(); }
    const uint8_t* end() const { return m_data.data() + m_data.size(); }
    uint8_t* data() { return m_data.data(); }
    const uint8_t* data() const { return m_data.data(); }
    static constexpr size_t size() { return 32; }
    friend bool operator==(const uint256& a, const uint256& b) { return a.m_data == b.m_data; }
    friend bool operator<(const uint256& a, const uint256& b) { return a.m_data < b.m_data; }
};

inline std::vector<uint8_t> ParseHex(const std::string& hex)
{
    if (hex.size() % 2 != 0) throw std::invalid_argument("hex of an odd length");
    std::vector<uint8_t> out(hex.size() / 2);
    for (size_t i{0}; i < hex.size(); i++) {
        const char c{hex[i]};
        const int nibble{c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : -1};
        if (nibble < 0) throw std::invalid_argument("hex that is not lower case");
        out[i / 2] = static_cast<uint8_t>(out[i / 2] << 4 | nibble);
    }
    return out;
}

template <typename Bytes>
std::string HexStr(const Bytes& bytes)
{
    static const char DIGITS[]{"0123456789abcdef"};
    std::string out;
    for (const uint8_t b : bytes) {
        out += DIGITS[b >> 4];
        out += DIGITS[b & 15];
    }
    return out;
}

template <typename Bytes>
std::span<std::byte> MakeWritableByteSpan(Bytes& bytes)
{
    return std::as_writable_bytes(std::span{bytes});
}

//! Test input from a seed: SHA-256 of the seed and a counter. The same on every host, and nothing more is asked of it.
class FastRandomContext
{
    uint256 m_seed;
    uint64_t m_counter{0};
    std::array<uint8_t, 32> m_block{};
    size_t m_used{32};

    uint8_t Byte()
    {
        if (m_used == m_block.size()) {
            std::array<uint8_t, 40> input;
            std::copy(m_seed.begin(), m_seed.end(), input.begin());
            for (size_t i{0}; i < 8; i++) {
                input[32 + i] = static_cast<uint8_t>(m_counter >> (8 * i));
            }
            m_counter++;
            md_map_sh256(m_block.data(), input.data(), input.size());
            m_used = 0;
        }
        return m_block[m_used++];
    }

public:
    using result_type = uint64_t;

    explicit FastRandomContext(const uint256& seed) : m_seed{seed} {}

    void fillrand(std::span<std::byte> out)
    {
        for (std::byte& b : out) b = static_cast<std::byte>(Byte());
    }
    std::vector<uint8_t> randbytes(size_t size)
    {
        std::vector<uint8_t> out(size);
        for (uint8_t& b : out) b = Byte();
        return out;
    }
    uint256 rand256()
    {
        uint256 out;
        for (uint8_t& b : out) b = Byte();
        return out;
    }
    uint64_t rand64()
    {
        uint64_t out{0};
        for (size_t i{0}; i < 8; i++) out = out << 8 | Byte();
        return out;
    }
    //! A number below `range`, which is not zero
    template <std::unsigned_integral I>
    I randrange(I range)
    {
        const uint64_t limit{std::numeric_limits<uint64_t>::max() - std::numeric_limits<uint64_t>::max() % range};
        while (true) {
            const uint64_t value{rand64()};
            if (value < limit) return static_cast<I>(value % range);
        }
    }

    static constexpr uint64_t min() { return 0; }
    static constexpr uint64_t max() { return std::numeric_limits<uint64_t>::max(); }
    uint64_t operator()() { return rand64(); }
};

//! The double SHA-256 of what is written to it, of which the cases need the hash of one number
class HashWriter
{
    std::vector<uint8_t> m_data;

public:
    HashWriter& operator<<(uint32_t n)
    {
        for (size_t i{0}; i < 4; i++) m_data.push_back(static_cast<uint8_t>(n >> (8 * i)));
        return *this;
    }
    uint256 GetHash() const
    {
        std::array<uint8_t, 32> once;
        md_map_sh256(once.data(), m_data.data(), m_data.size());
        uint256 out;
        md_map_sh256(out.data(), once.data(), once.size());
        return out;
    }
};

#endif // BLS24_TEST_HARNESS_H
