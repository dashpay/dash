// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <bls24/bls24.h>

#include <bls24/cleanse.h>
#include <bls24/fr.h>

#include <algorithm>
#include <cassert>
#include <cstdlib>
#include <cstring>
#include <memory>
#include <new>
#include <string_view>
#include <type_traits>
#include <utility>
#include <vector>

#include <pthread.h>
#include <relic.h>

#if defined(NDEBUG)
#error "The library checks what it cannot go on without with assert(): it is not compiled without assertions."
#endif

namespace bls24 {
namespace {
static_assert(FP_PRIME == 509, "RELIC is not configured for BLS24-509");
static_assert(RLC_FP_BYTES == G1_SIZE);
static_assert(sizeof(ep_st) <= G1::STORAGE_SIZE && alignof(ep_st) <= 8);
static_assert(sizeof(ep4_st) <= G2::STORAGE_SIZE && alignof(ep4_st) <= 8);
static_assert(std::is_trivially_copyable_v<ep_st> && std::is_trivially_copyable_v<ep4_st>);

constexpr uint8_t FLAG_COMPRESSED{0x80};
constexpr uint8_t FLAG_INFINITY{0x40};
constexpr uint8_t FLAG_SIGN{0x20};
constexpr uint8_t FLAG_MASK{FLAG_COMPRESSED | FLAG_INFINITY | FLAG_SIGN};

//! RELIC allocates on the stack in proportion to the number of points of a simultaneous
//! multiplication or pairing, so both are run on a bounded number of points at a time.
constexpr size_t SIM_CHUNK{8};

//! The generators of both groups by value. They are part of the specification: no standard fixes generators for this
//! curve, a public key is the generator of G2 times the secret key, and RELIC changed both of them once (in
//! February 2026). A RELIC that has others is refused before any point is computed.
//! Affine x and y of the generator of G1, big-endian
constexpr std::string_view G1_GENERATOR_XY[]{
    "118f08cec4c82dcaa9c240b50ec60aaff53da181abb24f4f1bb96c09c696da1ffb1794746cf9a0582e5ed2ecb5689c3d57a6140ee29d099619c455279c82e2d3",
    "086b48a4539e514dbd0754cfe03ddd7a76f9b894af4f84f523d34d14880e62b69e0bf48700be85cf53e15ba009df292e06f4512eb44eb6d3c8be9388e23bed96",
};
//! Affine x and y of the generator of G2, each as c0, c1, c2, c3 of (c0 + c1*u) + (c2 + c3*u)*v
constexpr std::string_view G2_GENERATOR_XY[]{
    "0927879267500f31e123685dfe56521992d6d0eede96f7efa385466503c9ac6bb88ba1fa43b53e8b98e9e7834feb83e1854ef3dc869fc9d41939ff7a1a3b90bb",
    "11382fdd19d128c8c8c5cee368ef3897d40035d21bc430b57262479dc3ea06277c7680ace462dc3780e9140845d431e550106f15748785d7796a1063cff2ca7f",
    "122dbc587bbf831b166c137a1d87a5b3236f3a14022bbf90ca7ed890d3fd516e5b5196c7cbb4d77f10ceb26e17a6c9b6bb259bdb5dccf3a5c4bd8cda65154e75",
    "0eff036115647bc93867f07af4b118021e1a6f14b13133571643b1066e1528811644e97e22cc6b9da44b6bba7d573230e4744d30aa22dd5c826606f4770590b2",
    "083eec575faaca96314a20b6f0304968ddb92c3e2547797b366a74c633c9d35bc52ca825cb1f026e5ea2f022db7d391cf0eeebde10be091bb957691d86fcf59c",
    "0e2d3654331c73f199d85b944aba15483c7af9777aa75eb71883281ccb50b06c87cdb93717be728509dbc323191747996d4373e80c9a86e84bd094d3f07a6222",
    "02524e0f4325868a6ddca6ad2bbab86de591215578610d034c30474ed2ef75c8a24b6c1fa06796bff421ffbb99039ac007977b29c657836fe0560a5377ffbf9f",
    "0ea98163611e033550f5221eecc454cb6ad046bd547c25d4b75ada44137c794b8a9b2f2d908c573ea3568fc3467c28960fab660e49df297363f3dca0c7e1d77b",
};

std::string_view::size_type HexDigits(const fp_t a, char* out)
{
    static constexpr char DIGITS[]{"0123456789abcdef"};
    std::array<uint8_t, RLC_FP_BYTES> bytes;
    fp_write_bin(bytes.data(), bytes.size(), a);
    for (size_t i{0}; i < bytes.size(); i++) {
        out[2 * i] = DIGITS[bytes[i] >> 4];
        out[2 * i + 1] = DIGITS[bytes[i] & 15];
    }
    return 2 * bytes.size();
}

bool Is(const fp_t a, std::string_view hex)
{
    std::array<char, 2 * RLC_FP_BYTES> digits;
    return std::string_view{digits.data(), HexDigits(a, digits.data())} == hex;
}

//! Whether RELIC's generators are those of the specification
bool GeneratorsAreSpecified()
{
    ep_st g1;
    ep_curve_get_gen(&g1);
    ep_norm(&g1, &g1);
    ep4_st g2;
    ep4_curve_get_gen(&g2);
    ep4_norm(&g2, &g2);
    return Is(g1.x, G1_GENERATOR_XY[0]) && Is(g1.y, G1_GENERATOR_XY[1]) &&
           Is(g2.x[0][0], G2_GENERATOR_XY[0]) && Is(g2.x[0][1], G2_GENERATOR_XY[1]) &&
           Is(g2.x[1][0], G2_GENERATOR_XY[2]) && Is(g2.x[1][1], G2_GENERATOR_XY[3]) &&
           Is(g2.y[0][0], G2_GENERATOR_XY[4]) && Is(g2.y[0][1], G2_GENERATOR_XY[5]) &&
           Is(g2.y[1][0], G2_GENERATOR_XY[6]) && Is(g2.y[1][1], G2_GENERATOR_XY[7]);
}

// With RELIC's numbers on the stack, a context owns no memory but itself
static_assert(RLC_ALLOC == RLC_AUTO);

//! Run by the thread key when a thread that has a context ends. It touches no thread-local
//! storage, which may already be gone.
void ReleaseContext(void* ctx)
{
    if (!ctx) return;
    Cleanse(ctx, sizeof(ctx_t));
    delete static_cast<ctx_t*>(ctx);
}

//! The key under which each thread keeps its context
pthread_key_t ContextKey()
{
    static const pthread_key_t key{[] {
        pthread_key_t made;
        // Without a key no thread can have a context
        if (pthread_key_create(&made, ReleaseContext) != 0) std::abort();
        return made;
    }()};
    return key;
}

/**
 * RELIC keeps its curve parameters and its error state in a context of the thread, of about
 * 258 kB. Every entry point of this file goes through here first, which gives the thread a
 * context when it has none and clears a stale error. A thread that never gets here has none.
 * The context is the value of a thread key, which frees it when the thread ends; RELIC's own
 * pointer to it is set again on every entry, so that the two never disagree.
 */
void Enter()
{
    const pthread_key_t key{ContextKey()};
    auto* ctx{static_cast<ctx_t*>(pthread_getspecific(key))};
    if (!ctx) {
        auto made{std::make_unique<ctx_t>()};
        core_set(made.get());
        const bool ok{core_init() == RLC_OK && ep_param_set_any_pairf() == RLC_OK && ep_param_get() == B24_P509 &&
                      ep_curve_embed() == 24 && GeneratorsAreSpecified()};
        // Without the curve nothing below is defined
        assert(ok);
        if (pthread_setspecific(key, made.get()) != 0) std::abort();
        ctx = made.release();
    }
    core_set(ctx);
    (void)err_get_code();
}

//! Whether RELIC reported no error since Enter(). Clears the error.
bool Ok() { return err_get_code() == RLC_OK; }

ep_st* P(G1& point) { return std::launder(reinterpret_cast<ep_st*>(point.Data())); }
const ep_st* P(const G1& point) { return std::launder(reinterpret_cast<const ep_st*>(point.Data())); }
ep4_st* P(G2& point) { return std::launder(reinterpret_cast<ep4_st*>(point.Data())); }
const ep4_st* P(const G2& point) { return std::launder(reinterpret_cast<const ep4_st*>(point.Data())); }

//! A number of RELIC that is wiped when it goes out of scope, as it may hold a secret
class Number
{
    bn_t m_value;

public:
    Number()
    {
        bn_null(m_value);
        bn_new(m_value);
    }
    explicit Number(const uint8_t* scalar) : Number() { bn_read_bin(m_value, scalar, SCALAR_SIZE); }
    explicit Number(const Bytes32& id) : Number() { bn_read_bin(m_value, id.data(), id.size()); }
    ~Number() { Cleanse(m_value, sizeof(m_value)); }
    Number(const Number&) = delete;
    Number& operator=(const Number&) = delete;

    bn_st* get() { return m_value; }
    const bn_st* get() const { return m_value; }
    void Write(uint8_t* out) const { bn_write_bin(out, SCALAR_SIZE, m_value); }
};

void Order(bn_t order) { ep_curve_get_ord(order); }

//! out = a * b modulo the group order
void MulMod(Number& out, const Number& a, const Number& b, const Number& order)
{
    bn_mul(out.get(), a.get(), b.get());
    bn_mod(out.get(), out.get(), order.get());
}

void AddMod(Number& out, const Number& a, const Number& b, const Number& order)
{
    bn_add(out.get(), a.get(), b.get());
    bn_mod(out.get(), out.get(), order.get());
}

void SubMod(Number& out, const Number& a, const Number& b, const Number& order)
{
    bn_sub(out.get(), a.get(), b.get());
    bn_mod(out.get(), out.get(), order.get());
}

static_assert(fr::BYTES == SCALAR_SIZE);

bool IsZero(const Bytes32& id)
{
    return std::all_of(id.begin(), id.end(), [](uint8_t b) { return b == 0; });
}

//! The three flag bits of an encoding, or no value when they are no valid combination
bool ReadFlags(std::span<const uint8_t> bytes, bool& infinity, bool& sign)
{
    const uint8_t flags{static_cast<uint8_t>(bytes[0] & FLAG_MASK)};
    if (!(flags & FLAG_COMPRESSED)) return false;
    infinity = flags & FLAG_INFINITY;
    sign = flags & FLAG_SIGN;
    if (infinity) {
        if (sign || (bytes[0] & ~FLAG_MASK) != 0) return false;
        return std::all_of(bytes.begin() + 1, bytes.end(), [](uint8_t b) { return b == 0; });
    }
    return true;
}

template <size_t SIZE>
std::array<uint8_t, SIZE + 1> ToRelic(std::span<const uint8_t> bytes, bool sign)
{
    // RELIC's compressed form: a byte that is 2 or 3 with the sign, then the abscissa
    std::array<uint8_t, SIZE + 1> relic;
    relic[0] = sign ? 3 : 2;
    std::memcpy(relic.data() + 1, bytes.data(), SIZE);
    relic[1] &= ~FLAG_MASK;
    return relic;
}

bool DecodeCurvePoint(G1& out, std::span<const uint8_t> bytes, bool& infinity)
{
    out = G1{};
    bool sign;
    if (bytes.size() != G1_SIZE || !ReadFlags(bytes, infinity, sign)) return false;
    if (infinity) return true;
    const auto relic{ToRelic<G1_SIZE>(bytes, sign)};
    // RELIC rejects an abscissa that is not below the modulus or is that of no point
    if (ep_read_bin(P(out), relic.data(), relic.size()) != RLC_OK || !Ok() || ep_is_infty(P(out))) {
        out = G1{};
        return false;
    }
    return true;
}

//! The four coordinates of an element of F_p4, 64 bytes each: highest first on the wire, lowest first in RELIC
template <typename In, typename Out>
void ReverseCoordinates(In in, Out out)
{
    for (size_t i{0}; i < 4; i++) {
        std::copy_n(in + 64 * i, 64, out + 64 * (3 - i));
    }
}

bool DecodeCurvePoint(G2& out, std::span<const uint8_t> bytes, bool& infinity)
{
    out = G2{};
    bool sign;
    if (bytes.size() != G2_SIZE || !ReadFlags(bytes, infinity, sign)) return false;
    if (infinity) return true;
    // RELIC's compressed form: a byte that is 2 or 3 with the sign, then the coordinates lowest first. Only the
    // first byte on the wire carries flags; the top bits of every other coordinate are bits of the number.
    std::array<uint8_t, G2_SIZE + 1> relic;
    relic[0] = sign ? 3 : 2;
    ReverseCoordinates(bytes.begin(), relic.begin() + 1);
    relic[1 + 3 * 64] &= static_cast<uint8_t>(~FLAG_MASK);
    if (ep4_read_bin(P(out), relic.data(), relic.size()) != RLC_OK || !Ok() || ep4_is_infty(P(out))) {
        out = G2{};
        return false;
    }
    return true;
}

G2 NegativeGenerator()
{
    G2 generator;
    ep4_curve_get_gen(P(generator));
    ep4_neg(P(generator), P(generator));
    return generator;
}

//! The lines of the pairing's loop at one point of G2, with which a pairing does no arithmetic in G2
struct PairingLines {
    fp4_t lines[RLC_PP_TABLE_K24];
};

//! The lines at the negated generator of G2, the second point of every verification
const PairingLines& NegativeGeneratorLines()
{
    static const std::unique_ptr<const PairingLines> table{[] {
        auto lines{std::make_unique<PairingLines>()};
        pp_map_pre_k24(lines->lines, P(NegativeGenerator()));
        assert(Ok());
        return lines;
    }()};
    return *table;
}

/**
 * Whether e(g1[0], -g2) times the product of the pairings e(g1[i + 1], g2[i]) is one, for the
 * generator g2. Runs the pairs a few at a time and multiplies the results, at the price of one
 * final exponentiation per run.
 */
bool PairingProductIsOne(const std::vector<ep_st>& g1, const std::vector<ep4_st>& g2)
{
    assert(g1.size() == g2.size() + 1);
    const fp4_t* generator_lines[]{NegativeGeneratorLines().lines};
    fp24_t product, part;
    fp24_null(product);
    fp24_null(part);
    fp24_new(product);
    fp24_new(part);
    fp24_set_dig(product, 1);
    for (size_t done{0}; done < g2.size(); done += SIM_CHUNK) {
        const size_t count{std::min(SIM_CHUNK, g2.size() - done)};
        // An array of one-element arrays, which is what RELIC's point types are
        const auto points_g1{reinterpret_cast<const ep_t*>(g1.data() + 1 + done)};
        const auto points_g2{reinterpret_cast<const ep4_t*>(g2.data() + done)};
        if (done == 0) {
            pp_map_sim_fix_k24(part, points_g1, points_g2, static_cast<int>(count),
                               reinterpret_cast<const ep_t*>(g1.data()), generator_lines, 1);
        } else {
            pp_map_sim_oatep_k24(part, points_g1, points_g2, static_cast<int>(count));
        }
        fp24_mul(product, product, part);
    }
    const bool one{fp24_cmp_dig(product, 1) == RLC_EQ};
    return Ok() && one;
}

//! Bytes of RELIC numbers, one per factor, as its simultaneous multiplications take them
std::vector<bn_st> Numbers(std::span<const Scalar> factors)
{
    std::vector<bn_st> numbers(factors.size());
    for (size_t i{0}; i < factors.size(); i++) {
        bn_null(&numbers[i]);
        bn_new(&numbers[i]);
        bn_read_bin(&numbers[i], factors[i].data(), factors[i].size());
    }
    return numbers;
}

/**
 * The sum of more than a handful of points of G2, each times its factor, in variable time.
 *
 * This is the method of RELIC's ep4_mul_sim_lot for many points, step for step: every factor is
 * split along the endomorphism into eight short ones, every point goes with its seven images,
 * and the short factors are summed by the bucket method, most significant digit first. RELIC
 * takes the digits and the images from the stack, about ten kilobytes per point, which the stack
 * of a worker thread does not have for the verification vector of a large quorum. Here they are
 * on the heap, so the whole vector is summed at once: split into small groups, as it would have
 * to be for the stack, the same sum costs more than twice the additions.
 */
G2 BucketSum(std::span<const G2* const> points, const std::vector<bn_st>& factors)
{
    constexpr int SUBSCALARS{8};
    const size_t n{points.size()};
    const size_t len{RLC_FP_BITS + 1};
    // The digits of bn_rec_naf fit in int8_t only up to a width of 8
    const int width{std::clamp(static_cast<int>(util_bits_dig(n)) - 2, 2, 8)};
    std::vector<int8_t> digits(SUBSCALARS * n * len);
    std::vector<ep4_st> images(SUBSCALARS * n);
    std::vector<ep4_st> buckets(size_t{1} << (width - 2));

    Number order, base;
    Order(order.get());
    ep_curve_frbase(base.get());
    bn_t parts[SUBSCALARS];
    for (auto& part : parts) {
        bn_null(part);
        bn_new(part);
    }
    size_t longest{0};
    for (size_t i{0}; i < n; i++) {
        ep4_st* image{&images[SUBSCALARS * i]};
        ep4_norm(image, P(*points[i]));
        for (int j{1}; j < SUBSCALARS; j++) {
            ep4_psi(image + j, image + j - 1);
        }
        bn_mod(parts[0], &factors[i], order.get());
        bn_rec_frb(parts, SUBSCALARS, parts[0], base.get(), order.get(), ep_curve_get_rec(), ep_curve_is_pairf() == EP_BN);
        for (int j{0}; j < SUBSCALARS; j++) {
            int8_t* naf{&digits[(SUBSCALARS * i + j) * len]};
            size_t length{len};
            bn_rec_naf(naf, &length, parts[j], width);
            if (bn_sign(parts[j]) == RLC_NEG) {
                for (size_t digit{0}; digit < length; digit++) {
                    naf[digit] = -naf[digit];
                }
            }
            longest = std::max(longest, length);
        }
    }
    // The endomorphism may return projective points
    ep4_norm_sim(reinterpret_cast<ep4_t*>(images.data()), reinterpret_cast<const ep4_t*>(images.data()),
                 static_cast<int>(images.size()));

    ep4_st sum, term, running, total;
    ep4_set_infty(&sum);
    for (ep4_st& bucket : buckets) {
        ep4_set_infty(&bucket);
    }
    for (size_t bits_left{longest}; bits_left > 0; bits_left--) {
        const size_t bit{bits_left - 1};
        for (size_t i{0}; i < images.size(); i++) {
            int8_t digit{digits[i * len + bit]};
            if (digit == 0) continue;
            ep4_copy(&term, &images[i]);
            if (digit < 0) {
                digit = -digit;
                ep4_neg(&term, &term);
            }
            ep4_add(&buckets[digit / 2], &buckets[digit / 2], &term);
        }
        // Bucket d holds what goes times 2d + 1
        ep4_set_infty(&running);
        ep4_set_infty(&total);
        for (size_t buckets_left{buckets.size()}; buckets_left > 0; buckets_left--) {
            const size_t d{buckets_left - 1};
            ep4_add(&running, &running, &buckets[d]);
            if (d == 0) ep4_dbl(&total, &total);
            ep4_add(&total, &total, &running);
            ep4_set_infty(&buckets[d]);
        }
        ep4_dbl(&sum, &sum);
        ep4_add(&sum, &sum, &total);
    }
    G2 result;
    ep4_norm(P(result), &sum);
    return result;
}

Scalar ToScalar(const Number& number)
{
    Scalar scalar;
    number.Write(scalar.data());
    return scalar;
}
} // namespace

G1::G1()
{
    Enter();
    m_data.fill(0);
    ep_set_infty(P(*this));
}

bool G1::IsInfinity() const
{
    Enter();
    return ep_is_infty(P(*this));
}

bool G1::operator==(const G1& other) const
{
    Enter();
    return ep_cmp(P(*this), P(other)) == RLC_EQ;
}

bool G1::Decode(std::span<const uint8_t> bytes)
{
    Enter();
    bool infinity;
    if (!DecodeCurvePoint(*this, bytes, infinity)) return false;
    if (infinity) return true;
    if (!g1_is_valid(P(*this)) || !Ok()) {
        *this = G1{};
        return false;
    }
    return true;
}

void G1::Encode(uint8_t* out) const
{
    Enter();
    std::memset(out, 0, G1_SIZE);
    if (IsInfinity()) {
        out[0] = FLAG_COMPRESSED | FLAG_INFINITY;
        return;
    }
    std::array<uint8_t, G1_SIZE + 1> relic;
    ep_write_bin(relic.data(), relic.size(), P(*this), 1);
    std::memcpy(out, relic.data() + 1, G1_SIZE);
    out[0] |= FLAG_COMPRESSED | (relic[0] == 3 ? FLAG_SIGN : 0);
}

void G1::Add(const G1& other)
{
    Enter();
    ep_add(P(*this), P(*this), P(other));
}

void G1::Sub(const G1& other)
{
    Enter();
    ep_sub(P(*this), P(*this), P(other));
}

void G1::Mul(const uint8_t* scalar)
{
    Enter();
    const Number k{scalar};
    ep_mul(P(*this), P(*this), k.get());
}

G2::G2()
{
    Enter();
    m_data.fill(0);
    ep4_set_infty(P(*this));
}

bool G2::IsInfinity() const
{
    Enter();
    return ep4_is_infty(P(*this));
}

bool G2::operator==(const G2& other) const
{
    Enter();
    return ep4_cmp(P(*this), P(other)) == RLC_EQ;
}

bool G2::Decode(std::span<const uint8_t> bytes)
{
    Enter();
    bool infinity;
    if (!DecodeCurvePoint(*this, bytes, infinity)) return false;
    if (infinity) return true;
    if (!g2_is_valid(P(*this)) || !Ok()) {
        *this = G2{};
        return false;
    }
    return true;
}

void G2::Encode(uint8_t* out) const
{
    Enter();
    std::memset(out, 0, G2_SIZE);
    if (IsInfinity()) {
        out[0] = FLAG_COMPRESSED | FLAG_INFINITY;
        return;
    }
    std::array<uint8_t, G2_SIZE + 1> relic;
    ep4_write_bin(relic.data(), relic.size(), P(*this), 1);
    ReverseCoordinates(relic.begin() + 1, out);
    out[0] |= FLAG_COMPRESSED | (relic[0] == 3 ? FLAG_SIGN : 0);
}

void G2::Add(const G2& other)
{
    Enter();
    ep4_add(P(*this), P(*this), P(other));
}

void G2::Mul(const uint8_t* scalar)
{
    Enter();
    const Number k{scalar};
    ep4_mul(P(*this), P(*this), k.get());
}

void G2::MulSecret(const uint8_t* scalar)
{
    Enter();
    const Number k{scalar};
    ep4_mul_lwreg(P(*this), P(*this), k.get());
}

bool IsSecretScalar(const uint8_t* scalar)
{
    Enter();
    const Number k{scalar};
    Number order;
    Order(order.get());
    return !bn_is_zero(k.get()) && bn_cmp(k.get(), order.get()) == RLC_LT;
}

void ScalarAdd(uint8_t* out, const uint8_t* a, const uint8_t* b) { fr::Native::AddBytes(out, a, b); }

bool KeyGen(uint8_t* secret, std::span<const uint8_t> seed)
{
    if (seed.size() < SEED_MIN_SIZE) return false;
    Enter();
    static_assert(RLC_MD_LEN == 48, "KeyGen is HKDF over SHA-384, which is RELIC's MD_MAP here");
    constexpr size_t LENGTH{77};
    constexpr uint8_t INFO[]{0x00, LENGTH};
    static constexpr char SALT[]{"BLS-SIG-KEYGEN-SALT-"};

    std::vector<uint8_t> ikm(seed.size() + 1, 0);
    std::copy(seed.begin(), seed.end(), ikm.begin());
    std::array<uint8_t, RLC_MD_LEN> salt, prk, block;
    std::array<uint8_t, 2 * RLC_MD_LEN> okm;
    std::array<uint8_t, RLC_MD_LEN + sizeof(INFO) + 1> input;
    md_map_sh384(salt.data(), reinterpret_cast<const uint8_t*>(SALT), sizeof(SALT) - 1);
    bool zero{true};
    while (zero) {
        md_hmac(prk.data(), ikm.data(), ikm.size(), salt.data(), salt.size());
        // T(1) = HMAC(PRK, info || 1), T(2) = HMAC(PRK, T(1) || info || 2)
        std::copy(std::begin(INFO), std::end(INFO), input.begin());
        input[sizeof(INFO)] = 1;
        md_hmac(block.data(), input.data(), sizeof(INFO) + 1, prk.data(), prk.size());
        std::copy(block.begin(), block.end(), okm.begin());
        std::copy(block.begin(), block.end(), input.begin());
        std::copy(std::begin(INFO), std::end(INFO), input.begin() + RLC_MD_LEN);
        input[RLC_MD_LEN + sizeof(INFO)] = 2;
        md_hmac(block.data(), input.data(), input.size(), prk.data(), prk.size());
        std::copy(block.begin(), block.end(), okm.begin() + RLC_MD_LEN);
        fr::Native::Store(secret, fr::Native::LoadWide(okm.data(), LENGTH));
        uint8_t any{0};
        for (size_t i{0}; i < SCALAR_SIZE; i++) any |= secret[i];
        zero = any == 0;
        // Each round hashes the salt once more, the first one included
        md_map_sh384(salt.data(), salt.data(), salt.size());
    }
    Cleanse(ikm.data(), ikm.size());
    Cleanse(prk.data(), prk.size());
    Cleanse(block.data(), block.size());
    Cleanse(okm.data(), okm.size());
    Cleanse(input.data(), input.size());
    // RELIC reported no error: its hash functions fail on no input
    assert(Ok());
    return true;
}

bool SecretKeyShare(uint8_t* out, std::span<const uint8_t* const> coefficients, const Bytes32& id)
{
    // The share of id zero is the secret itself
    if (coefficients.empty() || IsZero(id)) return false;
    fr::Native::Evaluate(out, coefficients.data(), coefficients.size(), id.data(), id.size());
    return true;
}

G2 PublicKeyOf(const uint8_t* secret)
{
    Enter();
    G2 pk;
    ep4_curve_get_gen(P(pk));
    pk.MulSecret(secret);
    return pk;
}

G1 HashToG1(std::span<const uint8_t> message, std::string_view dst)
{
    Enter();
    G1 point;
    ep_map_dst(P(point), message.data(), message.size(), reinterpret_cast<const uint8_t*>(dst.data()), dst.size());
    // The mapping has no failing input
    assert(Ok());
    return point;
}

G1 Sign(const uint8_t* secret, const Bytes32& hash)
{
    G1 sig{HashToG1(hash, SIG_DST)};
    const Number k{secret};
    ep_mul_lwreg(P(sig), P(sig), k.get());
    return sig;
}

G1 ProvePossession(const uint8_t* secret, const Bytes32& m_pop)
{
    G1 proof{HashToG1(std::span<const uint8_t>{m_pop.data(), m_pop.size()}, POP_DST)};
    const Number k{secret};
    ep_mul_lwreg(P(proof), P(proof), k.get());
    return proof;
}

bool Verify(const G2& pk, const Bytes32& hash, const G1& sig)
{
    const G2* const pks[]{&pk};
    return VerifyAggregated(pks, std::span<const Bytes32>{&hash, 1}, sig);
}

bool VerifyAggregated(std::span<const G2* const> pks, std::span<const Bytes32> hashes, const G1& sig)
{
    Enter();
    if (pks.empty() || pks.size() != hashes.size() || sig.IsInfinity()) return false;

    // 1 == e(sig, -g2) * prod e(H(hash_i), pk_i)
    std::vector<ep_st> g1(pks.size() + 1);
    std::vector<ep4_st> g2(pks.size());
    g1[0] = *P(sig);
    for (size_t i{0}; i < pks.size(); i++) {
        if (pks[i]->IsInfinity()) return false;
        g1[i + 1] = *P(HashToG1(hashes[i], SIG_DST));
        g2[i] = *P(*pks[i]);
    }
    return PairingProductIsOne(g1, g2);
}

bool VerifyPossession(const G2& pk, const G1& proof, const Bytes32& m_pop)
{
    Enter();
    if (pk.IsInfinity() || proof.IsInfinity()) return false;
    return PairingProductIsOne({*P(proof), *P(HashToG1(std::span<const uint8_t>{m_pop.data(), m_pop.size()}, POP_DST))},
                               {*P(pk)});
}

G1 WeightedSum(std::span<const G1* const> points, std::span<const Scalar> factors)
{
    Enter();
    assert(points.size() == factors.size());
    std::vector<bn_st> numbers{Numbers(factors)};
    G1 sum;
    for (size_t done{0}; done < points.size(); done += SIM_CHUNK) {
        const size_t count{std::min(SIM_CHUNK, points.size() - done)};
        std::array<ep_st, SIM_CHUNK> chunk;
        for (size_t i{0}; i < count; i++) {
            chunk[i] = *P(*points[done + i]);
        }
        G1 part;
        ep_mul_sim_lot(P(part), reinterpret_cast<const ep_t*>(chunk.data()),
                       reinterpret_cast<const bn_t*>(numbers.data() + done), static_cast<int>(count));
        ep_add(P(sum), P(sum), P(part));
    }
    return sum;
}

G2 WeightedSum(std::span<const G2* const> points, std::span<const Scalar> factors)
{
    Enter();
    assert(points.size() == factors.size());
    std::vector<bn_st> numbers{Numbers(factors)};
    // RELIC changes its method at this number of points, to the one that BucketSum is
    if (points.size() > 10) return BucketSum(points, numbers);
    G2 sum;
    for (size_t done{0}; done < points.size(); done += SIM_CHUNK) {
        const size_t count{std::min(SIM_CHUNK, points.size() - done)};
        std::array<ep4_st, SIM_CHUNK> chunk;
        for (size_t i{0}; i < count; i++) {
            chunk[i] = *P(*points[done + i]);
        }
        G2 part;
        ep4_mul_sim_lot(P(part), reinterpret_cast<const ep4_t*>(chunk.data()),
                        reinterpret_cast<const bn_t*>(numbers.data() + done), count);
        ep4_add(P(sum), P(sum), P(part));
    }
    return sum;
}

bool PublicKeyShare(G2& out, std::span<const G2* const> coefficients, const Bytes32& id)
{
    Enter();
    // No member has id zero: its share would be the quorum key
    if (coefficients.empty() || IsZero(id)) return false;
    // Every coefficient times a power of the id
    const Number x{id};
    Number order, power;
    Order(order.get());
    bn_set_dig(power.get(), 1);
    std::vector<Scalar> powers;
    powers.reserve(coefficients.size());
    for (size_t i{0}; i < coefficients.size(); i++) {
        powers.push_back(ToScalar(power));
        MulMod(power, power, x, order);
    }
    if (!Ok()) return false;
    out = WeightedSum(coefficients, powers);
    return Ok();
}

bool Recover(G1& out, std::span<const G1* const> shares, std::span<const Bytes32> ids)
{
    Enter();
    if (shares.empty() || shares.size() != ids.size()) return false;

    Number order;
    Order(order.get());

    // Lagrange interpolation at zero. The share of x_i is weighted by
    //   prod_{j != i} x_j / (x_j - x_i) = (prod_j x_j) / (x_i * prod_{j != i} (x_j - x_i))
    Number numerator;
    bn_set_dig(numerator.get(), 1);
    for (const Bytes32& id : ids) {
        MulMod(numerator, numerator, Number{id}, order);
    }
    if (bn_is_zero(numerator.get())) return false;

    std::vector<Scalar> weights;
    weights.reserve(ids.size());
    for (size_t i{0}; i < ids.size(); i++) {
        const Number xi{ids[i]};
        Number denominator;
        bn_copy(denominator.get(), xi.get());
        for (size_t j{0}; j < ids.size(); j++) {
            if (j == i) continue;
            Number difference;
            SubMod(difference, Number{ids[j]}, xi, order);
            // two shares of the same id
            if (bn_is_zero(difference.get())) return false;
            MulMod(denominator, denominator, difference, order);
        }
        Number weight;
        bn_mod_inv(weight.get(), denominator.get(), order.get());
        MulMod(weight, weight, numerator, order);
        weights.push_back(ToScalar(weight));
    }
    if (!Ok()) return false;
    out = WeightedSum(shares, weights);
    return Ok();
}

bool RevealedSharesFactors(std::vector<Scalar>& out, size_t coefficients, std::span<const Bytes32> ids,
                           std::span<const Scalar> shares, std::span<const Scalar> weights)
{
    Enter();
    out.clear();
    if (coefficients == 0 || ids.empty() || ids.size() != shares.size() || ids.size() != weights.size()) return false;
    Number order;
    Order(order.get());

    std::vector<Number> factors(coefficients);
    for (Number& factor : factors) {
        bn_zero(factor.get());
    }
    Number share_sum, product;
    bn_zero(share_sum.get());
    for (size_t i{0}; i < ids.size(); i++) {
        if (IsZero(ids[i]) || !IsSecretScalar(shares[i].data())) return false;
        const Number x{ids[i]};
        const Number weight{weights[i].data()};
        MulMod(product, weight, Number{shares[i].data()}, order);
        AddMod(share_sum, share_sum, product, order);
        // The weight times the powers of the id
        Number term;
        bn_mod(term.get(), weight.get(), order.get());
        for (size_t j{0}; j < coefficients; j++) {
            AddMod(factors[j], factors[j], term, order);
            if (j + 1 < coefficients) MulMod(term, term, x, order);
        }
    }
    SubMod(share_sum, order, share_sum, order);
    if (!Ok()) return false;
    out.reserve(coefficients + 1);
    for (const Number& factor : factors) {
        out.push_back(ToScalar(factor));
    }
    out.push_back(ToScalar(share_sum));
    return true;
}

G2 GeneratorOfG2()
{
    Enter();
    G2 generator;
    ep4_curve_get_gen(P(generator));
    return generator;
}

G1 GeneratorOfG1()
{
    Enter();
    G1 generator;
    ep_curve_get_gen(P(generator));
    return generator;
}

Scalar ScalarFromId(const Bytes32& id)
{
    Scalar scalar{};
    std::memcpy(scalar.data() + SCALAR_SIZE - id.size(), id.data(), id.size());
    return scalar;
}

bool InSubgroupByOrder(const G1& point)
{
    Enter();
    if (point.IsInfinity() || !ep_on_curve(P(point))) return false;
    Number order;
    Order(order.get());
    G1 product;
    ep_mul_basic(P(product), P(point), order.get());
    return Ok() && product.IsInfinity();
}

bool InSubgroupByOrder(const G2& point)
{
    Enter();
    if (point.IsInfinity() || !ep4_on_curve(P(point))) return false;
    Number order;
    Order(order.get());
    G2 product;
    ep4_mul_basic(P(product), P(point), order.get());
    return Ok() && product.IsInfinity();
}

bool DecodeAnyCurvePoint(G1& out, std::span<const uint8_t> bytes)
{
    Enter();
    bool infinity;
    return DecodeCurvePoint(out, bytes, infinity);
}

bool DecodeAnyCurvePoint(G2& out, std::span<const uint8_t> bytes)
{
    Enter();
    bool infinity;
    return DecodeCurvePoint(out, bytes, infinity);
}

Scalar GroupOrder()
{
    Enter();
    Number order;
    Order(order.get());
    return ToScalar(order);
}

std::array<uint8_t, G1_SIZE> FieldModulus()
{
    Enter();
    Number modulus;
    bn_read_raw(modulus.get(), fp_prime_get(), RLC_FP_DIGS);
    std::array<uint8_t, G1_SIZE> bytes;
    bn_write_bin(bytes.data(), bytes.size(), modulus.get());
    return bytes;
}

//! The reason is looked for only once the decoder has refused, so that it is None exactly when the decoder accepts
template <typename Point, size_t SIZE>
static Refusal WhyNot(std::span<const uint8_t> bytes)
{
    Point point;
    if (point.Decode(bytes)) return Refusal::None;
    if (bytes.size() != SIZE) return Refusal::WrongSize;
    const uint8_t flags{static_cast<uint8_t>(bytes[0] & FLAG_MASK)};
    if (!(flags & FLAG_COMPRESSED)) return Refusal::NotCompressed;
    if (flags & FLAG_INFINITY) return flags & FLAG_SIGN ? Refusal::InfinityWithSign : Refusal::InfinityNotZero;
    const auto modulus{FieldModulus()};
    for (size_t offset{0}; offset < SIZE; offset += G1_SIZE) {
        std::array<uint8_t, G1_SIZE> coordinate;
        std::copy_n(bytes.begin() + offset, G1_SIZE, coordinate.begin());
        if (offset == 0) coordinate[0] &= static_cast<uint8_t>(~FLAG_MASK);
        if (!std::lexicographical_compare(coordinate.begin(), coordinate.end(), modulus.begin(), modulus.end())) {
            return Refusal::CoordinateNotBelowP;
        }
    }
    if (!DecodeAnyCurvePoint(point, bytes)) return Refusal::NotOnCurve;
    return Refusal::NotInSubgroup;
}

Refusal WhyNotG1(std::span<const uint8_t> bytes) { return WhyNot<G1, G1_SIZE>(bytes); }
Refusal WhyNotG2(std::span<const uint8_t> bytes) { return WhyNot<G2, G2_SIZE>(bytes); }
} // namespace bls24
