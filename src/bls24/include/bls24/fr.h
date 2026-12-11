// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BLS24_FR_H
#define BLS24_FR_H

#include <bls24/cleanse.h>

#include <array>
#include <cstddef>
#include <cstdint>
#include <limits>

/**
 * Numbers modulo the group order of BLS24-509 in 448 bits of fixed-width words, least significant
 * first, for the arithmetic on secrets: the polynomial a secret share is a value of, and the sum
 * of secret keys. Every operation runs the same instructions on the same number of words whatever
 * the values are. RELIC's multiple precision numbers do not: they shorten themselves to the value
 * they hold, and its multiplication and reduction take time by it.
 *
 * The words are of 64 bits where the compiler has an integer of 128 bits for their products, and
 * of 32 bits elsewhere (arm and x86 of 32 bits). Both are instances of one template, and a host
 * that has both computes the same bytes with either.
 */
namespace bls24::fr {
//! What a number is kept in: seven words of 64 bits or fourteen of 32
inline constexpr size_t BITS{448};
//! The bytes of a number modulo the group order, big-endian
inline constexpr size_t BYTES{52};

//! The group order, in words of 64 bits
inline constexpr std::array<uint64_t, 7> ORDER_64{0x7c943998457fe001ULL, 0xbc647746ae3ecb62ULL, 0x07ff7c311a80d7caULL,
                                                  0xc9e193b724ed58b9ULL, 0xb5b6f3ebd1e08c94ULL, 0xfff870ff91ce195dULL,
                                                  0x000000000100000fULL};
//! -1 / ORDER modulo 2^64, and so its low half modulo 2^32
inline constexpr uint64_t NEGATIVE_INVERSE_64{0xbb4e0a78417fdfffULL};
//! 2^896 modulo ORDER: a number times this, in Montgomery's sense, is the number times 2^448
inline constexpr std::array<uint64_t, 7> R_SQUARED_64{0x6e76e5452cb7044fULL, 0x507b8d4a5770d26aULL,
                                                      0x4bde25cb8fe30cdbULL, 0x89888fa46a70f530ULL,
                                                      0x4a98eb9c5c148436ULL, 0x539b779ac0ecae42ULL,
                                                      0x00000000006c226eULL};

//! The unsigned integer that holds the product of two words
template <typename Word>
struct WideOf;
template <>
struct WideOf<uint32_t> {
    using type = uint64_t;
};
#ifdef __SIZEOF_INT128__
__extension__ using uint128 = unsigned __int128;
template <>
struct WideOf<uint64_t> {
    using type = uint128;
};
//! The words the build computes with
using NativeWord = uint64_t;
#else
using NativeWord = uint32_t;
#endif

//! A constant given in words of 64 bits, in words of another width
template <typename Word>
constexpr std::array<Word, BITS / std::numeric_limits<Word>::digits> FromWords64(const std::array<uint64_t, 7>& words64)
{
    std::array<Word, BITS / std::numeric_limits<Word>::digits> out{};
    for (size_t i{0}; i < out.size(); i++) {
        const size_t bit{i * std::numeric_limits<Word>::digits};
        out[i] = static_cast<Word>(words64[bit / 64] >> (bit % 64));
    }
    return out;
}

template <typename Word>
struct Field {
    using Wide = typename WideOf<Word>::type;
    static constexpr size_t WORD_BITS{std::numeric_limits<Word>::digits};
    static constexpr size_t WORDS{BITS / WORD_BITS};
    using Words = std::array<Word, WORDS>;

    static constexpr Words ORDER{FromWords64<Word>(ORDER_64)};
    static constexpr Word NEGATIVE_INVERSE{static_cast<Word>(NEGATIVE_INVERSE_64)};
    static constexpr Words R_SQUARED{FromWords64<Word>(R_SQUARED_64)};

    //! A number that is a secret or comes from one. Its words are wiped when it goes, so that no
    //! copy an expression makes on the way is left behind on the stack.
    struct Element {
        Words w{};

        Element() = default;
        explicit Element(const Words& words) :
            w{words}
        {
        }
        Element(const Element&) = default;
        Element& operator=(const Element&) = default;
        ~Element() { Cleanse(w.data(), sizeof(w)); }
    };

    //! a - ORDER if that is not negative or carry is set, else a
    static Element Reduced(const Element& a, Word carry)
    {
        Element difference;
        Word borrow{0};
        for (size_t i{0}; i < WORDS; i++) {
            // One word more than the difference, so that it is never below zero
            const Wide d{(Wide{1} << WORD_BITS) + a.w[i] - ORDER[i] - borrow};
            difference.w[i] = static_cast<Word>(d);
            borrow = static_cast<Word>(1 - static_cast<Word>(d >> WORD_BITS));
        }
        // All ones to take the difference, all zeros to keep a
        const Word take{static_cast<Word>(((carry | (borrow ^ 1)) & 1) * std::numeric_limits<Word>::max())};
        Element out;
        for (size_t i{0}; i < WORDS; i++) {
            out.w[i] = (difference.w[i] & take) | (a.w[i] & static_cast<Word>(~take));
        }
        return out;
    }

    //! a + b modulo ORDER, for a and b below ORDER
    static Element Add(const Element& a, const Element& b)
    {
        Element sum;
        Word carry{0};
        for (size_t i{0}; i < WORDS; i++) {
            const Wide s{Wide{a.w[i]} + b.w[i] + carry};
            sum.w[i] = static_cast<Word>(s);
            carry = static_cast<Word>(s >> WORD_BITS);
        }
        return Reduced(sum, carry);
    }

    //! a * b / 2^448 modulo ORDER (Montgomery's multiplication, word by word), for a * b below
    //! ORDER * 2^448
    static Element MontgomeryMul(const Element& a, const Element& b)
    {
        std::array<Word, WORDS + 2> t{};
        for (size_t i{0}; i < WORDS; i++) {
            Word carry{0};
            for (size_t j{0}; j < WORDS; j++) {
                const Wide p{Wide{a.w[j]} * b.w[i] + t[j] + carry};
                t[j] = static_cast<Word>(p);
                carry = static_cast<Word>(p >> WORD_BITS);
            }
            Wide top{Wide{t[WORDS]} + carry};
            t[WORDS] = static_cast<Word>(top);
            t[WORDS + 1] = static_cast<Word>(top >> WORD_BITS);

            const Word m{static_cast<Word>(Wide{t[0]} * NEGATIVE_INVERSE)};
            Wide p{Wide{m} * ORDER[0] + t[0]};
            carry = static_cast<Word>(p >> WORD_BITS);
            for (size_t j{1}; j < WORDS; j++) {
                p = Wide{m} * ORDER[j] + t[j] + carry;
                t[j - 1] = static_cast<Word>(p);
                carry = static_cast<Word>(p >> WORD_BITS);
            }
            top = Wide{t[WORDS]} + carry;
            t[WORDS - 1] = static_cast<Word>(top);
            t[WORDS] = static_cast<Word>(t[WORDS + 1] + static_cast<Word>(top >> WORD_BITS));
        }
        Element out;
        for (size_t i{0}; i < WORDS; i++) {
            out.w[i] = t[i];
        }
        const Word carry{t[WORDS]};
        Cleanse(t.data(), sizeof(t));
        return Reduced(out, carry);
    }

    //! The number times 2^448: the form in which one factor of MontgomeryMul gives a plain product
    static Element ToMontgomery(const Element& a) { return MontgomeryMul(a, Element{R_SQUARED}); }

    //! The number of the bytes, big-endian, modulo ORDER. `size` is public and at most 52; the
    //! value need not be below ORDER.
    static Element Load(const uint8_t* bytes, size_t size)
    {
        Element raw;
        for (size_t i{0}; i < size; i++) {
            const size_t bit{8 * (size - 1 - i)};
            raw.w[bit / WORD_BITS] |= static_cast<Word>(Word{bytes[i]} << (bit % WORD_BITS));
        }
        // Times 2^448 and then by one: reduced on the way, whatever the value
        Element one;
        one.w[0] = 1;
        return MontgomeryMul(ToMontgomery(raw), one);
    }

    //! The number of `size` bytes, big-endian, modulo ORDER, for `size` up to 104: the high part times 2^416 plus
    //! the low 52 bytes. `size` is public.
    static Element LoadWide(const uint8_t* bytes, size_t size)
    {
        if (size <= BYTES) return Load(bytes, size);
        const size_t high{size - BYTES};
        // 2^408, which is below ORDER, and 2^8: 2^416 is their product
        std::array<uint8_t, BYTES> two_408{};
        two_408[0] = 1;
        const uint8_t two_8[]{1, 0};
        const Element times_2_408{MontgomeryMul(ToMontgomery(Load(bytes, high)), Load(two_408.data(), two_408.size()))};
        const Element times_2_416{MontgomeryMul(ToMontgomery(times_2_408), Load(two_8, sizeof(two_8)))};
        return Add(times_2_416, Load(bytes + high, BYTES));
    }

    //! The 52 bytes of a number below ORDER, big-endian
    static void Store(uint8_t* out, const Element& a)
    {
        for (size_t i{0}; i < BYTES; i++) {
            const size_t bit{8 * (BYTES - 1 - i)};
            out[i] = static_cast<uint8_t>(a.w[bit / WORD_BITS] >> (bit % WORD_BITS));
        }
    }

    //! a + b modulo ORDER, of 52 bytes each; the values need not be below ORDER
    static void AddBytes(uint8_t* out, const uint8_t* a, const uint8_t* b)
    {
        Store(out, Add(Load(a, BYTES), Load(b, BYTES)));
    }

    /** The value at `x` of the polynomial with these coefficients of 52 bytes each, the constant
     *  first, by Horner's method. `x` is `x_size` bytes, big-endian. The coefficients and what is
     *  summed are secret; how many coefficients there are is not. `count` is at least one. */
    static void Evaluate(uint8_t* out, const uint8_t* const* coefficients, size_t count, const uint8_t* x, size_t x_size)
    {
        const Element point{ToMontgomery(Load(x, x_size))};
        Element y{Load(coefficients[count - 1], BYTES)};
        for (size_t i{count - 1}; i > 0; --i) {
            y = Add(MontgomeryMul(y, point), Load(coefficients[i - 1], BYTES));
        }
        Store(out, y);
    }
};

//! The field in the words of the build
using Native = Field<NativeWord>;
} // namespace bls24::fr

#endif // BLS24_FR_H
