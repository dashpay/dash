// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BLS24_BLS24_H
#define BLS24_BLS24_H

#include <array>
#include <concepts>
#include <cstddef>
#include <cstdint>
#include <iterator>
#include <span>
#include <string_view>
#include <tuple>
#include <utility>
#include <vector>

/**
 * BLS signatures on BLS24-509, a pairing-friendly curve with a 409-bit group order and a
 * 509-bit base field, in the minimal-signature layout: a signature is a point of G1 over the
 * base field, a public key is a point of G2 over its quartic extension.
 *
 * The curve arithmetic, the pairing and the mapping of messages to the curve are RELIC's
 * (relic/). This layer adds the encodings, the signature scheme and the threshold
 * operations, and keeps RELIC's headers out of the rest of the code.
 */
namespace bls24 {
//! A number modulo the group order, big-endian
inline constexpr size_t SCALAR_SIZE{52};
//! A point of G1, compressed: a signature
inline constexpr size_t G1_SIZE{64};
//! A point of G2, compressed: a public key
inline constexpr size_t G2_SIZE{256};

//! Domain separation of a signature: the ciphersuite ID of the proof-of-possession scheme in the form of
//! draft-irtf-cfrg-bls-signature-07, section 4.1
inline constexpr std::string_view SIG_DST{"BLS_SIG_BLS24509G1_XMD:SHA-384_SVDW_RO_POP_"};
//! Domain separation of a proof of possession of a secret key
inline constexpr std::string_view POP_DST{"BLS_POP_BLS24509G1_XMD:SHA-384_SVDW_RO_POP_"};

//! A number modulo the group order that is no secret
using Scalar = std::array<uint8_t, SCALAR_SIZE>;

/**
 * 32 bytes that the caller holds: a message hash, or the id of a member, which is the number these bytes are
 * when read big-endian. The bytes are in the order they are hashed and sent. This is a view: it is made from an
 * object whose size is 32 bytes by its type, not by its value (std::array, or a type with a static constexpr
 * size(), as a hash type of the caller's has), and which gives them with data(). It is for the length of a call
 * only.
 */
class Bytes32;

//! A type that holds exactly 32 bytes whatever its value: not a container that happens to be 32 bytes long
template <typename T>
concept HoldsBytes32 = (requires { requires std::tuple_size<T>::value == 32; } ||
                        requires { requires T::size() == 32; }) &&
                       requires(const T& bytes) {
                           { bytes.data() } -> std::convertible_to<const uint8_t*>;
                       };

class Bytes32
{
public:
    static constexpr size_t SIZE{32};

    template <typename T>
        requires(!std::same_as<T, Bytes32> && HoldsBytes32<T>)
    Bytes32(const T& bytes) : m_data{bytes.data()} {} // NOLINT(google-explicit-constructor)
    //! The 32 bytes at an address
    explicit Bytes32(const uint8_t* bytes) : m_data{bytes} {}

    const uint8_t* data() const { return m_data; }
    static constexpr size_t size() { return SIZE; }
    const uint8_t* begin() const { return m_data; }
    const uint8_t* end() const { return m_data + SIZE; }

private:
    const uint8_t* m_data;
};

/**
 * A point of G1 or the point at infinity.
 *
 * The encoding is 64 bytes: the abscissa, big-endian, in the low 509 bits. Of the three high bits
 * of the first byte, 0x80 is always set, 0x40 marks the point at infinity, whose other bits are
 * all zero, and 0x20 is set when the ordinate is the larger of the two candidates.
 */
class G1
{
public:
    static constexpr size_t STORAGE_SIZE{200};

    G1();

    [[nodiscard]] bool IsInfinity() const;
    bool operator==(const G1& other) const;

    //! Returns false, and leaves infinity, unless the bytes are the encoding of infinity or of
    //! a point of the subgroup.
    [[nodiscard]] bool Decode(std::span<const uint8_t> bytes);
    void Encode(uint8_t* out) const;

    void Add(const G1& other);
    void Sub(const G1& other);
    //! In variable time: for factors that are no secret
    void Mul(const uint8_t* scalar);

    unsigned char* Data() { return m_data.data(); }
    const unsigned char* Data() const { return m_data.data(); }

private:
    alignas(8) std::array<unsigned char, STORAGE_SIZE> m_data;
};

/**
 * A point of G2 or the point at infinity.
 *
 * The encoding is 256 bytes: the four coordinates of the abscissa (c0 + c1*u) + (c2 + c3*u)*v,
 * each as 64 bytes big-endian, highest first: c3, c2, c1, c0. The three high bits of the first
 * byte are the flags of G1, with the sign of the ordinate as the IETF pairing-friendly curves
 * draft defines it for an extension field: the first coordinate of the ordinate from c3 down
 * that is not zero decides.
 */
class G2
{
public:
    static constexpr size_t STORAGE_SIZE{776};

    G2();

    [[nodiscard]] bool IsInfinity() const;
    bool operator==(const G2& other) const;

    [[nodiscard]] bool Decode(std::span<const uint8_t> bytes);
    void Encode(uint8_t* out) const;

    void Add(const G2& other);
    //! In variable time: for factors that are no secret
    void Mul(const uint8_t* scalar);
    //! With the regular method RELIC offers for secret factors
    void MulSecret(const uint8_t* scalar);

    unsigned char* Data() { return m_data.data(); }
    const unsigned char* Data() const { return m_data.data(); }

private:
    alignas(8) std::array<unsigned char, STORAGE_SIZE> m_data;
};

//! Whether the bytes are a number that can be a secret key: above zero and below the group order
[[nodiscard]] bool IsSecretScalar(const uint8_t* scalar);
//! out = a + b modulo the group order. The numbers are secrets; out may be a or b.
void ScalarAdd(uint8_t* out, const uint8_t* a, const uint8_t* b);
//! The polynomial with the given coefficients, lowest first, at the id. The numbers are secrets.
[[nodiscard]] bool SecretKeyShare(uint8_t* out, std::span<const uint8_t* const> coefficients, const Bytes32& id);

//! The fewest bytes of a seed that KeyGen takes
inline constexpr size_t SEED_MIN_SIZE{32};
//! The secret key of a seed, by KeyGen of the IETF BLS signature draft with SHA-512 and this curve's group order:
//! HKDF-SHA-512 with the draft's salt, an output of 77 bytes and an empty key_info, reduced modulo the group order.
//! False, and nothing written, for a seed shorter than SEED_MIN_SIZE. The seed and the key are secrets.
[[nodiscard]] bool KeyGen(uint8_t* secret, std::span<const uint8_t> seed);

//! The public key of a secret key: the generator of G2 times it
[[nodiscard]] G2 PublicKeyOf(const uint8_t* secret);
//! A message as a point of G1, by the hash_to_curve construction of RFC 9380 with
//! expand_message_xmd over SHA-384 and the Shallue-van de Woestijne map
[[nodiscard]] G1 HashToG1(std::span<const uint8_t> message, std::string_view dst);
//! The signature of a 32-byte message hash under SIG_DST
[[nodiscard]] G1 Sign(const uint8_t* secret, const Bytes32& hash);
//! PopProve of the IETF BLS signature draft (section 3.3.2): the proof of possession of the secret key, which is the
//! signature of the encoding of its public key under POP_DST. Nothing else is ever hashed under POP_DST.
[[nodiscard]] G1 ProvePossession(const uint8_t* secret);

//! e(sig, g2) == e(H(hash), pk). False for a key or signature at infinity.
[[nodiscard]] bool Verify(const G2& pk, const Bytes32& hash, const G1& sig);
//! e(sig, g2) == prod e(H(hash_i), pk_i). The caller makes sure the hashes are distinct.
[[nodiscard]] bool VerifyAggregated(std::span<const G2* const> pks, std::span<const Bytes32> hashes, const G1& sig);
//! The same for a list of any objects of 32 bytes
template <typename Hashes>
    requires(!std::convertible_to<const Hashes&, std::span<const Bytes32>>)
[[nodiscard]] bool VerifyAggregated(std::span<const G2* const> pks, const Hashes& hashes, const G1& sig)
{
    const std::vector<Bytes32> views(std::begin(hashes), std::end(hashes));
    return VerifyAggregated(pks, std::span<const Bytes32>{views}, sig);
}
//! PopVerify of the draft (section 3.3.3): e(proof, g2) == e(H_pop(pk), pk), with the key's encoding as the message.
//! False for a key or proof at infinity.
[[nodiscard]] bool VerifyPossession(const G2& pk, const G1& proof);

//! The sum of the points, each times its factor, in variable time
[[nodiscard]] G1 WeightedSum(std::span<const G1* const> points, std::span<const Scalar> factors);
[[nodiscard]] G2 WeightedSum(std::span<const G2* const> points, std::span<const Scalar> factors);

//! The polynomial whose coefficients are the given points, lowest first, at the id
[[nodiscard]] bool PublicKeyShare(G2& out, std::span<const G2* const> coefficients, const Bytes32& id);
//! The value at zero of the polynomial of lowest degree through the shares at their ids
[[nodiscard]] bool Recover(G1& out, std::span<const G1* const> shares, std::span<const Bytes32> ids);
//! The same for a list of any objects of 32 bytes
template <typename Ids>
    requires(!std::convertible_to<const Ids&, std::span<const Bytes32>>)
[[nodiscard]] bool Recover(G1& out, std::span<const G1* const> shares, const Ids& ids)
{
    const std::vector<Bytes32> views(std::begin(ids), std::end(ids));
    return Recover(out, shares, std::span<const Bytes32>{views});
}

//! The number of an id as a factor
[[nodiscard]] Scalar ScalarFromId(const Bytes32& id);

/**
 * The check of shares that a dealer has revealed, s_i for the ids x_i, against the polynomial whose coefficients
 * C_j it committed to, as one equation. For factors w_i that the checker chooses,
 *     sum_j (sum_i w_i x_i^j) C_j  -  (sum_i w_i s_i) g2
 * is the point at infinity whatever the w_i are if every s_i g2 is the polynomial's value at x_i, and for at most
 * one value of a w_i if one of them is not. Gives the factors of the C_j, lowest first, and after them the factor
 * of the generator of G2. False for a share that is no secret key and for the id zero. The shares are no secrets
 * any more: nothing here is done in constant time.
 */
[[nodiscard]] bool RevealedSharesFactors(std::vector<Scalar>& out, size_t coefficients, std::span<const Bytes32> ids,
                                         std::span<const Scalar> shares, std::span<const Scalar> weights);
//! The same for a list of any objects of 32 bytes
template <typename Ids>
    requires(!std::convertible_to<const Ids&, std::span<const Bytes32>>)
[[nodiscard]] bool RevealedSharesFactors(std::vector<Scalar>& out, size_t coefficients, const Ids& ids,
                                         std::span<const Scalar> shares, std::span<const Scalar> weights)
{
    const std::vector<Bytes32> views(std::begin(ids), std::end(ids));
    return RevealedSharesFactors(out, coefficients, std::span<const Bytes32>{views}, shares, weights);
}
//! The generator of G2
[[nodiscard]] G2 GeneratorOfG2();
//! The generator of G1
[[nodiscard]] G1 GeneratorOfG1();

//! Whether a point is in the subgroup, by multiplying it by the group order. The decoders use
//! RELIC's faster test with the endomorphism; this is the definition, for tests to compare with.
[[nodiscard]] bool InSubgroupByOrder(const G1& point);
[[nodiscard]] bool InSubgroupByOrder(const G2& point);
//! Decodes a point of the curve without requiring it to be in the subgroup, for tests
[[nodiscard]] bool DecodeAnyCurvePoint(G1& out, std::span<const uint8_t> bytes);
[[nodiscard]] bool DecodeAnyCurvePoint(G2& out, std::span<const uint8_t> bytes);

//! The group order, big-endian
[[nodiscard]] Scalar GroupOrder();
//! The modulus of the base field, big-endian
[[nodiscard]] std::array<uint8_t, G1_SIZE> FieldModulus();

//! Why a decoder refuses bytes, by the first of these that applies
enum class Refusal {
    None,
    //! Not 64 bytes for G1 or 256 for G2
    WrongSize,
    //! The bit 0x80 of the first byte is clear
    NotCompressed,
    //! The point at infinity with the sign bit set
    InfinityWithSign,
    //! The point at infinity with another bit set
    InfinityNotZero,
    //! A coordinate of the abscissa is not below the field modulus
    CoordinateNotBelowP,
    //! No point of the curve has this abscissa
    NotOnCurve,
    //! A point of the curve outside the group of prime order. A point with the ordinate zero has order two and
    //! is refused here, whatever its sign bit.
    NotInSubgroup,
};
//! Why G1::Decode refuses the bytes: None exactly when it accepts them. For a caller that reports the reason;
//! it decodes again and is not for use where only the answer is wanted.
[[nodiscard]] Refusal WhyNotG1(std::span<const uint8_t> bytes);
[[nodiscard]] Refusal WhyNotG2(std::span<const uint8_t> bytes);
} // namespace bls24

#endif // BLS24_BLS24_H
