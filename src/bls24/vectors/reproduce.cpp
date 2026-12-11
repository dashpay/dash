// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// Writes the vector suite again with the library. The files of vectors/ are written by
// reference/reference.py, a program in plain integers. This program reads each file, keeps the
// input of every case, computes the result with the library, and writes the file in the same
// layout. A case counts only when the two programs write the same bytes.
//
//   bls24-vectors <directory>                  exits 0 if every file of the suite in the directory is
//                                              what the library writes and has the hash MANIFEST.json gives
//   bls24-vectors <directory> --write <out>    also writes what the library computes into <out>
//
// Results come from the C interface (bls24/bls24_c.h), so that a binding is checked through the
// functions it calls. What that interface does not give is read from RELIC here: the constants
// of the curve by coordinates and the steps inside the message mapping. "reference_only" values
// are the reference's alone; they are copied, after a check where the library can make one.

#include <bls24/bls24.h>
#include <bls24/bls24_c.h>

#include <algorithm>
#include <array>
#include <cstdint>
#include <cstdio>
#include <fstream>
#include <initializer_list>
#include <iostream>
#include <map>
#include <sstream>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

#include <relic.h>

namespace {
// ---- JSON: what the suite uses of it, written as Python's json.dumps(indent=2) writes it ----

struct Json {
    enum class Kind { Null, Bool, Int, String, Array, Object };
    Kind kind{Kind::Null};
    bool boolean{false};
    long long number{0};
    std::string string;
    std::vector<Json> array;
    std::vector<std::pair<std::string, Json>> object;

    Json() = default;
    Json(bool value) : kind{Kind::Bool}, boolean{value} {}
    Json(const char* value) : kind{Kind::String}, string{value} {}
    Json(std::string value) : kind{Kind::String}, string{std::move(value)} {}
    static Json Object()
    {
        Json json;
        json.kind = Kind::Object;
        return json;
    }
    static Json Array(const std::vector<std::string>& strings)
    {
        Json json;
        json.kind = Kind::Array;
        for (const std::string& value : strings) json.array.emplace_back(value);
        return json;
    }

    Json& Set(const std::string& key, Json value)
    {
        object.emplace_back(key, std::move(value));
        return *this;
    }
    const Json* Find(const std::string& key) const
    {
        for (const auto& [name, value] : object) {
            if (name == key) return &value;
        }
        return nullptr;
    }
    const Json& At(const std::string& key) const
    {
        const Json* value{Find(key)};
        if (!value) throw std::runtime_error("no \"" + key + "\"");
        return *value;
    }
};

class Parser
{
    const std::string& m_text;
    size_t m_pos{0};

    [[noreturn]] void Fail(const char* what) const { throw std::runtime_error(std::string{"JSON: "} + what + " at byte " + std::to_string(m_pos)); }
    void Space()
    {
        while (m_pos < m_text.size() && (m_text[m_pos] == ' ' || m_text[m_pos] == '\n' || m_text[m_pos] == '\r' || m_text[m_pos] == '\t')) m_pos++;
    }
    char Peek()
    {
        Space();
        if (m_pos >= m_text.size()) Fail("the text ends");
        return m_text[m_pos];
    }
    void Expect(char c)
    {
        if (Peek() != c) Fail("another character expected");
        m_pos++;
    }
    bool Literal(const char* word)
    {
        const size_t length{std::char_traits<char>::length(word)};
        if (m_text.compare(m_pos, length, word) != 0) return false;
        m_pos += length;
        return true;
    }
    std::string String()
    {
        Expect('"');
        std::string out;
        while (true) {
            if (m_pos >= m_text.size()) Fail("a string does not end");
            const char c{m_text[m_pos++]};
            if (c == '"') return out;
            if (c != '\\') {
                out += c;
                continue;
            }
            const char escaped{m_text[m_pos++]};
            switch (escaped) {
            case '"': out += '"'; break;
            case '\\': out += '\\'; break;
            case '/': out += '/'; break;
            case 'n': out += '\n'; break;
            case 't': out += '\t'; break;
            default: Fail("an escape the suite does not use");
            }
        }
    }

public:
    explicit Parser(const std::string& text) : m_text{text} {}

    Json Value()
    {
        Json json;
        const char c{Peek()};
        if (c == '{') {
            m_pos++;
            json.kind = Json::Kind::Object;
            if (Peek() == '}') {
                m_pos++;
                return json;
            }
            while (true) {
                Space();
                std::string key{String()};
                Expect(':');
                json.object.emplace_back(std::move(key), Value());
                if (Peek() == ',') {
                    m_pos++;
                    continue;
                }
                Expect('}');
                return json;
            }
        }
        if (c == '[') {
            m_pos++;
            json.kind = Json::Kind::Array;
            if (Peek() == ']') {
                m_pos++;
                return json;
            }
            while (true) {
                json.array.push_back(Value());
                if (Peek() == ',') {
                    m_pos++;
                    continue;
                }
                Expect(']');
                return json;
            }
        }
        if (c == '"') {
            json.kind = Json::Kind::String;
            json.string = String();
            return json;
        }
        if (Literal("true")) return Json{true};
        if (Literal("false")) return Json{false};
        if (Literal("null")) return json;
        json.kind = Json::Kind::Int;
        const size_t start{m_pos};
        if (m_text[m_pos] == '-') m_pos++;
        while (m_pos < m_text.size() && m_text[m_pos] >= '0' && m_text[m_pos] <= '9') m_pos++;
        if (m_pos == start) Fail("a value expected");
        json.number = std::stoll(m_text.substr(start, m_pos - start));
        return json;
    }

    void End()
    {
        Space();
        if (m_pos != m_text.size()) Fail("text after the value");
    }
};

void Write(std::string& out, const Json& json, size_t depth)
{
    const auto indent{[&](size_t levels) { out.append(2 * levels, ' '); }};
    switch (json.kind) {
    case Json::Kind::Null: out += "null"; break;
    case Json::Kind::Bool: out += json.boolean ? "true" : "false"; break;
    case Json::Kind::Int: out += std::to_string(json.number); break;
    case Json::Kind::String:
        out += '"';
        for (const char c : json.string) {
            if (c == '"' || c == '\\') {
                out += '\\';
                out += c;
            } else if (c == '\n') {
                out += "\\n";
            } else if (c == '\t') {
                out += "\\t";
            } else if (static_cast<unsigned char>(c) < 0x20 || static_cast<unsigned char>(c) > 0x7e) {
                throw std::runtime_error("JSON: a character the suite does not use");
            } else {
                out += c;
            }
        }
        out += '"';
        break;
    case Json::Kind::Array:
        if (json.array.empty()) {
            out += "[]";
            break;
        }
        out += "[\n";
        for (size_t i{0}; i < json.array.size(); i++) {
            indent(depth + 1);
            Write(out, json.array[i], depth + 1);
            out += i + 1 < json.array.size() ? ",\n" : "\n";
        }
        indent(depth);
        out += ']';
        break;
    case Json::Kind::Object:
        if (json.object.empty()) {
            out += "{}";
            break;
        }
        out += "{\n";
        for (size_t i{0}; i < json.object.size(); i++) {
            indent(depth + 1);
            Write(out, Json{json.object[i].first}, 0);
            out += ": ";
            Write(out, json.object[i].second, depth + 1);
            out += i + 1 < json.object.size() ? ",\n" : "\n";
        }
        indent(depth);
        out += '}';
        break;
    }
}

// ---- Bytes ----

using Bytes = std::vector<uint8_t>;

//! What a case that gives a value of another size than its kind has is refused with
struct WrongSize {
};

Bytes FromHex(const std::string& hex)
{
    if (hex.size() % 2 != 0) throw std::runtime_error("hex of an odd length");
    Bytes out(hex.size() / 2);
    for (size_t i{0}; i < hex.size(); i++) {
        const char c{hex[i]};
        const int nibble{c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : -1};
        if (nibble < 0) throw std::runtime_error("hex that is not lower case");
        out[i / 2] = static_cast<uint8_t>(out[i / 2] << 4 | nibble);
    }
    return out;
}

std::string ToHex(const uint8_t* bytes, size_t size)
{
    static const char DIGITS[]{"0123456789abcdef"};
    std::string out;
    out.reserve(2 * size);
    for (size_t i{0}; i < size; i++) {
        out += DIGITS[bytes[i] >> 4];
        out += DIGITS[bytes[i] & 15];
    }
    return out;
}

template <typename Container>
std::string ToHex(const Container& bytes)
{
    return ToHex(bytes.data(), bytes.size());
}

Bytes Field(const Json& input, const std::string& key) { return FromHex(input.At(key).string); }

Bytes Fixed(const Json& input, const std::string& key, size_t size)
{
    Bytes bytes{Field(input, key)};
    if (bytes.size() != size) throw WrongSize{};
    return bytes;
}

//! A list of values of one size, one after the other as the C interface takes them
Bytes List(const Json& input, const std::string& key, size_t size, size_t* count = nullptr)
{
    Bytes out;
    const Json& list{input.At(key)};
    for (const Json& item : list.array) {
        const Bytes bytes{FromHex(item.string)};
        if (bytes.size() != size) throw WrongSize{};
        out.insert(out.end(), bytes.begin(), bytes.end());
    }
    if (count) *count = list.array.size();
    return out;
}

// ---- RELIC, for what the C interface does not give ----

std::string FpHex(const fp_t a)
{
    std::array<uint8_t, RLC_FP_BYTES> bytes;
    fp_write_bin(bytes.data(), bytes.size(), a);
    return ToHex(bytes);
}

std::vector<std::string> Fp4Hex(const fp4_t a) { return {FpHex(a[0][0]), FpHex(a[0][1]), FpHex(a[1][0]), FpHex(a[1][1])}; }

std::string NumberHex(const bn_t a, size_t size)
{
    Bytes bytes(size);
    bn_write_bin(bytes.data(), bytes.size(), a);
    return ToHex(bytes);
}

//! The point of G1 with these affine coordinates, which must be on the curve
void AffinePoint(ep_t out, const Json& coordinates)
{
    const Bytes x{FromHex(coordinates.At("x").string)}, y{FromHex(coordinates.At("y").string)};
    if (x.size() != RLC_FP_BYTES || y.size() != RLC_FP_BYTES) throw std::runtime_error("a coordinate is not 64 bytes");
    fp_read_bin(out->x, x.data(), x.size());
    fp_read_bin(out->y, y.data(), y.size());
    fp_set_dig(out->z, 1);
    out->coord = EC_AFFIN;
    if (err_get_code() != RLC_OK || !ep_on_curve(out)) throw std::runtime_error("reference_only: a point that is not on the curve");
}

//! A decoded point as RELIC holds it: G1 and G2 keep an ep_st and an ep4_st in their storage
const ep_st* Relic(const bls24::G1& point) { return reinterpret_cast<const ep_st*>(point.Data()); }
const ep4_st* Relic(const bls24::G2& point) { return reinterpret_cast<const ep4_st*>(point.Data()); }

// ---- The operations ----

struct Result {
    bls24_status status{BLS24_OK};
    Json output{Json::Object()};
};

Result Refused(bls24_status status)
{
    Result result;
    result.status = status;
    return result;
}

Result Verified(bls24_status status)
{
    if (status != BLS24_OK) return Refused(status);
    Result result;
    result.output.Set("verified", true);
    return result;
}

//! What a cofactor makes of a point
enum class Image { Infinity, Generator, Other };

/**
 * The rule of the generators: the least positive integer abscissa of a point that the cofactor does not take to the
 * point at infinity, when the cofactor takes that point with the larger ordinate to the generator. Zero otherwise.
 * The point is read from its encoding with the sign bit.
 */
template <typename Point, size_t SIZE, typename ImageOf>
long long LeastAbscissa(ImageOf image_of)
{
    for (uint8_t abscissa{1}; abscissa < 32; abscissa++) {
        std::array<uint8_t, SIZE> encoding{};
        encoding[0] = 0x80 | 0x20;
        encoding[SIZE - 1] = abscissa;
        Point point;
        if (!bls24::DecodeAnyCurvePoint(point, encoding)) continue;
        const Image image{image_of(point)};
        if (image == Image::Infinity) continue;
        return image == Image::Generator ? abscissa : 0;
    }
    return 0;
}

Result Constant(const Json& input)
{
    // The thread's context exists once the library has been called
    std::array<uint8_t, BLS24_SCALAR_SIZE> order;
    if (bls24_group_order(order.data()) != BLS24_OK) throw std::runtime_error("no group order");
    Result result;
    const std::string& name{input.At("name").string};
    bn_t x;
    bn_null(x);
    bn_new(x);
    fp_prime_get_par(x);
    if (name == "x") {
        const bool negative{bn_sign(x) == RLC_NEG};
        bn_abs(x, x);
        result.output.Set("negative", negative).Set("magnitude", NumberHex(x, 8));
    } else if (name == "p") {
        result.output.Set("value", ToHex(bls24::FieldModulus()));
    } else if (name == "r") {
        result.output.Set("value", ToHex(order));
    } else if (name == "h") {
        bn_t h;
        bn_null(h);
        bn_new(h);
        ep_curve_get_cof(h);
        result.output.Set("value", NumberHex(h, 13));
    } else if (name == "h2") {
        // RELIC's own constant, and the check that it and r give the order of the twist: a point of E' that is
        // not in G2, times h2 * r, is the point at infinity, and times r alone it is not
        bn_t h2, order, n;
        bn_null(h2);
        bn_null(order);
        bn_null(n);
        bn_new(h2);
        bn_new(order);
        bn_new(n);
        ep4_curve_get_cof(h2);
        ep4_curve_get_ord(order);
        bn_mul(n, h2, order);
        const Bytes encoding{Fixed(input, "point", BLS24_G2_SIZE)};
        bls24::G2 outside;
        if (!bls24::DecodeAnyCurvePoint(outside, encoding)) throw std::runtime_error("the point is not on the twist");
        ep4_t point, product;
        ep4_copy(point, Relic(outside));
        ep4_mul_basic(product, point, n);
        const bool killed{static_cast<bool>(ep4_is_infty(product))};
        ep4_mul_basic(product, point, order);
        if (!killed || ep4_is_infty(product)) throw std::runtime_error("h2 * r is not the order of the twist");
        result.output.Set("value", NumberHex(h2, 204));
    } else if (name == "h_eff") {
        bn_neg(x, x);
        bn_add_dig(x, x, 1);
        result.output.Set("value", NumberHex(x, 8));
    } else if (name == "twist_b") {
        result.output.Set("value", Json::Array(Fp4Hex(ep4_curve_get_b())));
    } else if (name == "g1_generator") {
        const bls24::G1 generator{bls24::GeneratorOfG1()};
        ep_t affine;
        ep_norm(affine, Relic(generator));
        std::array<uint8_t, BLS24_G1_SIZE> encoded;
        if (bls24_g1_generator(encoded.data()) != BLS24_OK) throw std::runtime_error("no generator");
        bn_t h;
        bn_null(h);
        bn_new(h);
        ep_curve_get_cof(h);
        const auto image_of{[&](const bls24::G1& point) {
            ep_t product;
            ep_mul_basic(product, Relic(point), h);
            if (ep_is_infty(product)) return Image::Infinity;
            return ep_cmp(product, Relic(generator)) == RLC_EQ ? Image::Generator : Image::Other;
        }};
        if (LeastAbscissa<bls24::G1, BLS24_G1_SIZE>(image_of) != input.At("abscissa").number) {
            throw std::runtime_error("the generator of G1 is not the one the rule gives");
        }
        result.output.Set("x", FpHex(affine->x)).Set("y", FpHex(affine->y)).Set("encoded", ToHex(encoded));
    } else if (name == "g2_generator") {
        const bls24::G2 generator{bls24::GeneratorOfG2()};
        ep4_t affine;
        ep4_norm(affine, Relic(generator));
        std::array<uint8_t, BLS24_G2_SIZE> encoded;
        if (bls24_g2_generator(encoded.data()) != BLS24_OK) throw std::runtime_error("no generator");
        bn_t h2;
        bn_null(h2);
        bn_new(h2);
        ep4_curve_get_cof(h2);
        const auto image_of{[&](const bls24::G2& point) {
            ep4_t product;
            ep4_mul_basic(product, Relic(point), h2);
            if (ep4_is_infty(product)) return Image::Infinity;
            return ep4_cmp(product, Relic(generator)) == RLC_EQ ? Image::Generator : Image::Other;
        }};
        if (LeastAbscissa<bls24::G2, BLS24_G2_SIZE>(image_of) != input.At("abscissa").number) {
            throw std::runtime_error("the generator of G2 is not the one the rule gives");
        }
        result.output.Set("x", Json::Array(Fp4Hex(affine->x))).Set("y", Json::Array(Fp4Hex(affine->y))).Set("encoded", ToHex(encoded));
    } else {
        throw std::runtime_error("a constant this program does not know: " + name);
    }
    if (err_get_code() != RLC_OK) throw std::runtime_error("RELIC reported an error");
    return result;
}

template <size_t SIZE, bls24_status (*CHECK)(const uint8_t*)>
Result Check(const Json& input)
{
    const Bytes encoding{Fixed(input, "encoding", SIZE)};
    const bls24_status status{CHECK(encoding.data())};
    if (status != BLS24_OK) return Refused(status);
    Result result;
    result.output.Set("infinity", encoding[0] == 0xc0);
    return result;
}

template <size_t SIZE, bls24_status (*SUM)(uint8_t*, const uint8_t*, const uint8_t*, size_t)>
Result WeightedSum(const Json& input)
{
    size_t count, factor_count;
    const Bytes points{List(input, "points", SIZE, &count)}, factors{List(input, "factors", BLS24_SCALAR_SIZE, &factor_count)};
    if (count != factor_count) throw std::runtime_error("as many factors as points");
    std::array<uint8_t, SIZE> sum;
    const bls24_status status{SUM(sum.data(), points.data(), factors.data(), count)};
    if (status != BLS24_OK) return Refused(status);
    Result result;
    result.output.Set("point", ToHex(sum));
    return result;
}

Result SignOfOrdinate(const Json& input, const Json* reference_only)
{
    const Bytes encoding{Fixed(input, "encoding", BLS24_G2_SIZE)};
    bls24::G2 point;
    if (!bls24::DecodeAnyCurvePoint(point, encoding) || point.IsInfinity()) throw std::runtime_error("not a point of the twist");
    std::array<uint8_t, BLS24_G2_SIZE> again;
    point.Encode(again.data());
    if (!std::equal(again.begin(), again.end(), encoding.begin())) throw std::runtime_error("the point does not encode to the bytes it was read from");
    if (reference_only) {
        ep4_t affine;
        ep4_norm(affine, Relic(point));
        const std::vector<std::string> y{Fp4Hex(affine->y)};
        const Json& expected{reference_only->At("y")};
        for (size_t i{0}; i < y.size(); i++) {
            if (expected.array.at(i).string != y[i]) throw std::runtime_error("reference_only: another ordinate than the library decodes");
        }
    }
    point.Add(bls24::GeneratorOfG2());
    std::array<uint8_t, BLS24_G2_SIZE> sum;
    point.Encode(sum.data());
    Result result;
    result.output.Set("sum_with_generator", ToHex(sum));
    return result;
}

Result SecretKeyCheck(const Json& input)
{
    const Bytes secret{Fixed(input, "secret", BLS24_SECRET_KEY_SIZE)};
    return Refused(bls24_secret_key_check(secret.data()));
}

Result HashToG1(const Json& input, const Json* reference_only)
{
    const Bytes dst{Field(input, "dst")}, message{Field(input, "message")};
    std::array<uint8_t, BLS24_G1_SIZE> encoded;
    const bls24_status status{bls24_hash_to_g1(encoded.data(), message.data(), message.size(), dst.data(), dst.size())};
    if (status != BLS24_OK) return Refused(status);

    // The steps, as RELIC's ep_map_dst takes them: two field elements of L bytes each from expand_message_xmd
    const size_t length{static_cast<size_t>((FP_PRIME + ep_param_level() + 7) / 8)};
    Bytes uniform(2 * length);
    md_xmd_sh384(uniform.data(), uniform.size(), message.data(), message.size(), dst.data(), dst.size());
    bn_t modulus, number;
    bn_null(modulus);
    bn_null(number);
    bn_new(modulus);
    bn_new(number);
    bn_read_raw(modulus, fp_prime_get(), RLC_FP_DIGS);
    std::string u[2];
    for (size_t i{0}; i < 2; i++) {
        bn_read_bin(number, uniform.data() + i * length, length);
        bn_mod(number, number, modulus);
        u[i] = NumberHex(number, RLC_FP_BYTES);
    }
    bls24::G1 point;
    if (!point.Decode(encoded)) throw std::runtime_error("the mapped point does not decode");
    ep_t affine;
    ep_norm(affine, Relic(point));

    if (reference_only) {
        // q0 + q1 is the sum, and the sum times 1 - x is the point
        ep_t q0, q1, sum, expected;
        AffinePoint(q0, reference_only->At("q0"));
        AffinePoint(q1, reference_only->At("q1"));
        AffinePoint(expected, reference_only->At("sum"));
        ep_add(sum, q0, q1);
        ep_norm(sum, sum);
        if (ep_cmp(sum, expected) != RLC_EQ) throw std::runtime_error("reference_only: q0 + q1 is not the sum");
        fp_prime_get_par(number);
        bn_neg(number, number);
        bn_add_dig(number, number, 1);
        ep_mul_basic(sum, sum, number);
        if (ep_cmp(sum, affine) != RLC_EQ) throw std::runtime_error("reference_only: the sum times 1 - x is not the point");
    }
    if (err_get_code() != RLC_OK) throw std::runtime_error("RELIC reported an error");
    Result result;
    result.output.Set("uniform_bytes", ToHex(uniform)).Set("u0", u[0]).Set("u1", u[1]).Set("x", FpHex(affine->x)).Set("y", FpHex(affine->y)).Set("point", ToHex(encoded));
    return result;
}

Result PublicKey(const Json& input)
{
    const Bytes secret{Fixed(input, "secret", BLS24_SECRET_KEY_SIZE)};
    std::array<uint8_t, BLS24_PUBLIC_KEY_SIZE> key;
    const bls24_status status{bls24_secret_key_public_key(key.data(), secret.data())};
    if (status != BLS24_OK) return Refused(status);
    Result result;
    result.output.Set("public_key", ToHex(key));
    return result;
}

Result SecretKeyAdd(const Json& input)
{
    const Bytes a{Fixed(input, "a", BLS24_SECRET_KEY_SIZE)}, b{Fixed(input, "b", BLS24_SECRET_KEY_SIZE)};
    std::array<uint8_t, BLS24_SECRET_KEY_SIZE> sum;
    const bls24_status status{bls24_secret_key_add(sum.data(), a.data(), b.data())};
    if (status != BLS24_OK) return Refused(status);
    Result result;
    result.output.Set("sum", ToHex(sum));
    return result;
}

Result Sign(const Json& input)
{
    const Bytes secret{Fixed(input, "secret", BLS24_SECRET_KEY_SIZE)}, message{Fixed(input, "message", BLS24_HASH_SIZE)};
    std::array<uint8_t, BLS24_SIGNATURE_SIZE> signature;
    const bls24_status status{bls24_secret_key_sign(signature.data(), secret.data(), message.data())};
    if (status != BLS24_OK) return Refused(status);
    Result result;
    result.output.Set("signature", ToHex(signature));
    return result;
}

Result Verify(const Json& input)
{
    const Bytes key{Fixed(input, "public_key", BLS24_PUBLIC_KEY_SIZE)}, message{Fixed(input, "message", BLS24_HASH_SIZE)},
        signature{Fixed(input, "signature", BLS24_SIGNATURE_SIZE)};
    return Verified(bls24_verify(key.data(), message.data(), signature.data()));
}

Bytes Sha256d(const Bytes& in)
{
    Bytes once(32), twice(32);
    md_map_sh256(once.data(), in.data(), in.size());
    md_map_sh256(twice.data(), once.data(), once.size());
    return twice;
}

Bytes Concat(std::initializer_list<Bytes> parts)
{
    Bytes out;
    for (const Bytes& part : parts) out.insert(out.end(), part.begin(), part.end());
    return out;
}

//! The m_pop of a case, made again from how reference_only says it was made (wire-format freeze 4.3)
void CheckPopMessage(const Bytes& m_pop, const Json* construction)
{
    if (!construction) return;
    const Bytes key{FromHex(construction->At("public_key").string)};
    const Bytes key_id{Sha256d(Concat({Bytes{0x05, 0xfd, 0x00, 0x01}, key}))};
    if (ToHex(key_id) != construction->At("key_id").string) throw std::runtime_error("reference_only: another key_id");
    const long long anchor_type{construction->At("anchor_type").number};
    Bytes anchor{FromHex(construction->At("anchor").string)};
    if (anchor_type == 2) {
        const Bytes made{Sha256d(Concat({FromHex(construction->At("key_id_owner").string), FromHex(construction->At("pub_key_operator").string),
                                         FromHex(construction->At("key_id_voting").string)}))};
        if (made != anchor) throw std::runtime_error("reference_only: another anchor of type 2");
    }
    const std::string purpose{"DashPQMN/pop/v1"};
    const Bytes made{Sha256d(Concat({Bytes{static_cast<uint8_t>(purpose.size())}, Bytes(purpose.begin(), purpose.end()),
                                     FromHex(construction->At("chain_id").string), Bytes{0x04, static_cast<uint8_t>(anchor_type)}, anchor, key_id}))};
    if (made != m_pop) throw std::runtime_error("reference_only: the m_pop is not the one its construction gives");
}

//! HMAC over SHA-512 with a key of 64 bytes, from RFC 2104 and RELIC's SHA-512
Bytes HmacSha512(const Bytes& key, const Bytes& message)
{
    if (key.size() != 64) throw std::runtime_error("an HMAC key of another size");
    Bytes inner(128, 0x36), outer(128, 0x5c), digest(64);
    for (size_t i{0}; i < key.size(); i++) {
        inner[i] ^= key[i];
        outer[i] ^= key[i];
    }
    inner.insert(inner.end(), message.begin(), message.end());
    md_map_sh512(digest.data(), inner.data(), inner.size());
    outer.insert(outer.end(), digest.begin(), digest.end());
    md_map_sh512(digest.data(), outer.data(), outer.size());
    return digest;
}

//! The salt, PRK and OKM of reference_only made again with RELIC's SHA-512, and the OKM reduced
//! modulo r with RELIC's numbers, to be the secret the library gives
void CheckKeyGen(const Bytes& seed, const Bytes& secret, const Json* steps)
{
    if (!steps) return;
    const Bytes salt{FromHex(steps->At("salt").string)}, prk{FromHex(steps->At("prk").string)}, okm{FromHex(steps->At("okm").string)};
    if (salt.size() != 64 || prk.size() != 64 || okm.size() != 77) throw std::runtime_error("reference_only: a KeyGen step of another size");
    const std::string tag{"BLS-SIG-KEYGEN-SALT-"};
    Bytes made(64);
    md_map_sh512(made.data(), reinterpret_cast<const uint8_t*>(tag.data()), tag.size());
    // The seeds of the vectors give a secret other than zero in the first round
    if (made != salt) throw std::runtime_error("reference_only: another salt");
    const Bytes ikm{Concat({seed, Bytes{0x00}})};
    made = HmacSha512(salt, ikm);
    if (made != prk) throw std::runtime_error("reference_only: another PRK");
    Bytes expanded, block;
    for (uint8_t counter{1}; expanded.size() < okm.size(); counter++) {
        const Bytes in{Concat({block, Bytes{0x00, 77, counter}})};
        block = HmacSha512(prk, in);
        expanded.insert(expanded.end(), block.begin(), block.end());
    }
    expanded.resize(okm.size());
    if (expanded != okm) throw std::runtime_error("reference_only: another OKM");
    bn_t number, order;
    bn_null(number);
    bn_null(order);
    bn_new(number);
    bn_new(order);
    bn_read_bin(number, okm.data(), okm.size());
    ep_curve_get_ord(order);
    bn_mod(number, number, order);
    Bytes reduced(BLS24_SECRET_KEY_SIZE);
    bn_write_bin(reduced.data(), reduced.size(), number);
    bn_free(number);
    bn_free(order);
    if (err_get_code() != RLC_OK) throw std::runtime_error("RELIC reported an error");
    if (reduced != secret) throw std::runtime_error("reference_only: the OKM modulo r is not the secret the library gives");
}

Result SecretKeyFromSeed(const Json& input, const Json* reference_only)
{
    const Bytes seed{Field(input, "seed")};
    std::array<uint8_t, BLS24_SECRET_KEY_SIZE> secret;
    const bls24_status status{bls24_secret_key_from_seed(secret.data(), seed.data(), seed.size())};
    if (status != BLS24_OK) return Refused(status);
    CheckKeyGen(seed, Bytes(secret.begin(), secret.end()), reference_only);
    std::array<uint8_t, BLS24_PUBLIC_KEY_SIZE> key;
    if (bls24_secret_key_public_key(key.data(), secret.data()) != BLS24_OK) throw std::runtime_error("a seed's secret without a public key");
    Result result;
    result.output.Set("secret", ToHex(secret)).Set("public_key", ToHex(key));
    return result;
}

Result ProvePossession(const Json& input, const Json* reference_only)
{
    const Bytes secret{Fixed(input, "secret", BLS24_SECRET_KEY_SIZE)}, m_pop{Fixed(input, "m_pop", BLS24_HASH_SIZE)};
    CheckPopMessage(m_pop, reference_only);
    if (reference_only) {
        std::array<uint8_t, BLS24_PUBLIC_KEY_SIZE> key;
        if (bls24_secret_key_public_key(key.data(), secret.data()) != BLS24_OK || ToHex(key) != reference_only->At("public_key").string) {
            throw std::runtime_error("reference_only: the key of the construction is not the secret's");
        }
    }
    std::array<uint8_t, BLS24_SIGNATURE_SIZE> proof;
    const bls24_status status{bls24_secret_key_prove_possession(proof.data(), secret.data(), m_pop.data())};
    if (status != BLS24_OK) return Refused(status);
    Result result;
    result.output.Set("proof", ToHex(proof));
    return result;
}

Result VerifyPossession(const Json& input, const Json* reference_only)
{
    const Bytes key{Fixed(input, "public_key", BLS24_PUBLIC_KEY_SIZE)}, m_pop{Fixed(input, "m_pop", BLS24_HASH_SIZE)},
        proof{Fixed(input, "proof", BLS24_SIGNATURE_SIZE)};
    CheckPopMessage(m_pop, reference_only);
    return Verified(bls24_verify_possession(key.data(), proof.data(), m_pop.data()));
}

Result AggregatePublicKeys(const Json& input)
{
    size_t count;
    const Bytes keys{List(input, "public_keys", BLS24_PUBLIC_KEY_SIZE, &count)};
    std::array<uint8_t, BLS24_PUBLIC_KEY_SIZE> sum;
    const bls24_status status{bls24_aggregate_public_keys(sum.data(), keys.data(), count)};
    if (status != BLS24_OK) return Refused(status);
    Result result;
    result.output.Set("public_key", ToHex(sum));
    return result;
}

Result AggregateSignatures(const Json& input)
{
    size_t count;
    const Bytes signatures{List(input, "signatures", BLS24_SIGNATURE_SIZE, &count)};
    std::array<uint8_t, BLS24_SIGNATURE_SIZE> sum;
    const bls24_status status{bls24_aggregate_signatures(sum.data(), signatures.data(), count)};
    if (status != BLS24_OK) return Refused(status);
    Result result;
    result.output.Set("signature", ToHex(sum));
    return result;
}

Result VerifyAggregated(const Json& input)
{
    size_t count, message_count;
    const Bytes keys{List(input, "public_keys", BLS24_PUBLIC_KEY_SIZE, &count)}, messages{List(input, "messages", BLS24_HASH_SIZE, &message_count)},
        signature{Fixed(input, "signature", BLS24_SIGNATURE_SIZE)};
    if (count != message_count) throw std::runtime_error("as many messages as keys");
    return Verified(bls24_verify_aggregated(keys.data(), messages.data(), count, signature.data()));
}

Result SecretKeyShare(const Json& input, const Json* reference_only)
{
    size_t count;
    const Bytes coefficients{List(input, "coefficients", BLS24_SECRET_KEY_SIZE, &count)}, id{Fixed(input, "id", BLS24_ID_SIZE)};
    if (reference_only) {
        if (ToHex(bls24::ScalarFromId(bls24::Bytes32{id.data()})) != reference_only->At("id_as_number").string) {
            throw std::runtime_error("reference_only: another number than the library reads the id as");
        }
    }
    std::array<uint8_t, BLS24_SECRET_KEY_SIZE> share;
    const bls24_status status{bls24_secret_key_share(share.data(), coefficients.data(), count, id.data())};
    if (status != BLS24_OK) return Refused(status);
    Result result;
    result.output.Set("share", ToHex(share));
    return result;
}

Result PublicKeyShare(const Json& input)
{
    size_t count;
    const Bytes vector{List(input, "verification_vector", BLS24_PUBLIC_KEY_SIZE, &count)}, id{Fixed(input, "id", BLS24_ID_SIZE)};
    std::array<uint8_t, BLS24_PUBLIC_KEY_SIZE> share;
    const bls24_status status{bls24_public_key_share(share.data(), vector.data(), count, id.data())};
    if (status != BLS24_OK) return Refused(status);
    Result result;
    result.output.Set("public_key", ToHex(share));
    return result;
}

Result SecretKeyShareVerify(const Json& input)
{
    size_t count;
    const Bytes share{Fixed(input, "share", BLS24_SECRET_KEY_SIZE)}, vector{List(input, "verification_vector", BLS24_PUBLIC_KEY_SIZE, &count)},
        id{Fixed(input, "id", BLS24_ID_SIZE)};
    return Verified(bls24_secret_key_share_verify(share.data(), vector.data(), count, id.data()));
}

Result RecoverSignature(const Json& input)
{
    size_t count, id_count;
    const Bytes shares{List(input, "signature_shares", BLS24_SIGNATURE_SIZE, &count)}, ids{List(input, "ids", BLS24_ID_SIZE, &id_count)};
    if (count != id_count) throw std::runtime_error("as many ids as shares");
    std::array<uint8_t, BLS24_SIGNATURE_SIZE> signature;
    const bls24_status status{bls24_recover_signature(signature.data(), shares.data(), ids.data(), count)};
    if (status != BLS24_OK) return Refused(status);
    Result result;
    result.output.Set("signature", ToHex(signature));
    return result;
}

Result RevealedShares(const Json& input, const Json* reference_only)
{
    size_t coefficients, count, share_count, weight_count;
    const Bytes vector{List(input, "verification_vector", BLS24_PUBLIC_KEY_SIZE, &coefficients)}, ids{List(input, "ids", BLS24_ID_SIZE, &count)},
        shares{List(input, "shares", BLS24_SECRET_KEY_SIZE, &share_count)}, weights{List(input, "weights", BLS24_SCALAR_SIZE, &weight_count)};
    if (count != share_count || count != weight_count) throw std::runtime_error("as many shares and weights as ids");
    const bls24_status status{bls24_revealed_shares_verify(vector.data(), coefficients, ids.data(), shares.data(), weights.data(), count)};

    // The factors of the equation, which the C interface keeps to itself
    std::vector<std::array<uint8_t, BLS24_ID_SIZE>> id_list(count);
    std::vector<bls24::Scalar> share_list(count), weight_list(count);
    for (size_t i{0}; i < count; i++) {
        std::copy_n(ids.begin() + i * BLS24_ID_SIZE, BLS24_ID_SIZE, id_list[i].begin());
        std::copy_n(shares.begin() + i * BLS24_SCALAR_SIZE, BLS24_SCALAR_SIZE, share_list[i].begin());
        std::copy_n(weights.begin() + i * BLS24_SCALAR_SIZE, BLS24_SCALAR_SIZE, weight_list[i].begin());
    }
    std::vector<bls24::Scalar> factors;
    std::vector<std::string> factors_hex;
    if (bls24::RevealedSharesFactors(factors, coefficients, id_list, share_list, weight_list)) {
        for (const bls24::Scalar& factor : factors) factors_hex.push_back(ToHex(factor));
    }
    if (reference_only) {
        const Json& expected{reference_only->At("factors")};
        if (expected.array.size() != factors_hex.size()) throw std::runtime_error("reference_only: another number of factors");
        for (size_t i{0}; i < factors_hex.size(); i++) {
            if (expected.array[i].string != factors_hex[i]) throw std::runtime_error("reference_only: other factors than the library computes");
        }
    }
    if (status != BLS24_OK) return Refused(status);
    Result result;
    result.output.Set("factors", Json::Array(factors_hex)).Set("verified", true);
    return result;
}

Result Run(const std::string& operation, const Json& input, const Json* reference_only)
{
    if (operation == "constant") return Constant(input);
    if (operation == "g1_check") return Check<BLS24_G1_SIZE, bls24_g1_check>(input);
    if (operation == "g2_check") return Check<BLS24_G2_SIZE, bls24_g2_check>(input);
    if (operation == "g1_weighted_sum") return WeightedSum<BLS24_G1_SIZE, bls24_g1_weighted_sum>(input);
    if (operation == "g2_weighted_sum") return WeightedSum<BLS24_G2_SIZE, bls24_g2_weighted_sum>(input);
    if (operation == "g2_sign_of_ordinate") return SignOfOrdinate(input, reference_only);
    if (operation == "secret_key_check") return SecretKeyCheck(input);
    if (operation == "hash_to_g1") return HashToG1(input, reference_only);
    if (operation == "secret_key_from_seed") return SecretKeyFromSeed(input, reference_only);
    if (operation == "secret_key_public_key") return PublicKey(input);
    if (operation == "secret_key_add") return SecretKeyAdd(input);
    if (operation == "secret_key_sign") return Sign(input);
    if (operation == "verify") return Verify(input);
    if (operation == "secret_key_prove_possession") return ProvePossession(input, reference_only);
    if (operation == "verify_possession") return VerifyPossession(input, reference_only);
    if (operation == "aggregate_public_keys") return AggregatePublicKeys(input);
    if (operation == "aggregate_signatures") return AggregateSignatures(input);
    if (operation == "verify_aggregated") return VerifyAggregated(input);
    if (operation == "secret_key_share") return SecretKeyShare(input, reference_only);
    if (operation == "public_key_share") return PublicKeyShare(input);
    if (operation == "secret_key_share_verify") return SecretKeyShareVerify(input);
    if (operation == "recover_signature") return RecoverSignature(input);
    if (operation == "revealed_shares_verify") return RevealedShares(input, reference_only);
    throw std::runtime_error("an operation this program does not know: " + operation);
}

//! The file with every result computed again from the inputs
Json Reproduce(const Json& file, size_t& cases)
{
    Json out{Json::Object()};
    out.Set("file", file.At("file")).Set("description", file.At("description"));
    Json groups;
    groups.kind = Json::Kind::Array;
    for (const Json& group : file.At("groups").array) {
        const std::string& operation{group.At("operation").string};
        Json group_out{Json::Object()};
        group_out.Set("name", group.At("name")).Set("operation", group.At("operation")).Set("description", group.At("description"));
        Json cases_out;
        cases_out.kind = Json::Kind::Array;
        for (const Json& item : group.At("cases").array) {
            const Json* reference_only{item.Find("reference_only")};
            Json case_out{Json::Object()};
            case_out.Set("id", item.At("id")).Set("description", item.At("description")).Set("input", item.At("input"));
            try {
                Result result;
                bool wrong_size{false};
                try {
                    result = Run(operation, item.At("input"), reference_only);
                } catch (const WrongSize&) {
                    wrong_size = true;
                }
                if (wrong_size) {
                    case_out.Set("valid", false).Set("reason", "wrong_size");
                } else if (result.status == BLS24_OK) {
                    case_out.Set("output", std::move(result.output));
                } else {
                    case_out.Set("valid", false).Set("reason", bls24_status_name(result.status));
                }
            } catch (const std::exception& e) {
                throw std::runtime_error(item.At("id").string + ": " + e.what());
            }
            if (reference_only) case_out.Set("reference_only", *reference_only);
            cases_out.array.push_back(std::move(case_out));
            cases++;
        }
        group_out.Set("cases", std::move(cases_out));
        groups.array.push_back(std::move(group_out));
    }
    out.Set("groups", std::move(groups));
    return out;
}

std::string ReadFile(const std::string& path)
{
    std::ifstream file{path, std::ios::binary};
    if (!file) throw std::runtime_error("cannot read " + path);
    std::ostringstream text;
    text << file.rdbuf();
    return text.str();
}

std::string Sha256Hex(const std::string& text)
{
    std::array<uint8_t, 32> hash;
    md_map_sh256(hash.data(), reinterpret_cast<const uint8_t*>(text.data()), text.size());
    return ToHex(hash);
}

//! Where the first difference is, for the message of a failure
std::string FirstDifference(const std::string& expected, const std::string& computed)
{
    size_t line{1}, start{0};
    for (size_t i{0}; i < std::min(expected.size(), computed.size()); i++) {
        if (expected[i] != computed[i]) {
            const auto line_of{[&](const std::string& text) { return text.substr(start, std::min(text.find('\n', start), start + 200) - start); }};
            return "line " + std::to_string(line) + "\n  reference: " + line_of(expected) + "\n  library:   " + line_of(computed);
        }
        if (expected[i] == '\n') {
            line++;
            start = i + 1;
        }
    }
    return "one is the beginning of the other";
}
} // namespace

int main(int argc, char** argv)
{
    if (argc != 2 && !(argc == 4 && std::string{argv[2]} == "--write")) {
        std::cerr << "usage: " << argv[0] << " <directory of the suite> [--write <directory>]\n";
        return 2;
    }
    const std::string directory{argv[1]};
    const std::string write_to{argc == 4 ? argv[3] : ""};
    int failures{0};
    size_t cases{0};
    try {
        const std::string manifest_text{ReadFile(directory + "/MANIFEST.json")};
        Parser manifest_parser{manifest_text};
        const Json manifest{manifest_parser.Value()};
        manifest_parser.End();
        for (const auto& [name, entry] : manifest.At("files").object) {
            const std::string text{ReadFile(directory + "/" + name)};
            if (Sha256Hex(text) != entry.At("sha256").string) {
                std::cout << "FAILED " << name << ": not the hash MANIFEST.json gives\n";
                failures++;
            }
            Parser parser{text};
            const Json file{parser.Value()};
            parser.End();
            size_t file_cases{0};
            std::string computed;
            Write(computed, Reproduce(file, file_cases), 0);
            computed += '\n';
            if (static_cast<long long>(file_cases) != entry.At("cases").number) {
                std::cout << "FAILED " << name << ": not the number of cases MANIFEST.json gives\n";
                failures++;
            }
            if (computed == text) {
                std::cout << "same   " << name << ": " << file_cases << " cases, sha256 " << Sha256Hex(computed) << "\n";
            } else {
                std::cout << "FAILED " << name << ": the library writes other bytes, first at " << FirstDifference(text, computed) << "\n";
                failures++;
            }
            cases += file_cases;
            if (!write_to.empty()) {
                std::ofstream out{write_to + "/" + name, std::ios::binary};
                out << computed;
                if (!out) throw std::runtime_error("cannot write " + write_to + "/" + name);
            }
        }
        for (const auto& [name, entry] : manifest.At("other_files").object) {
            if (Sha256Hex(ReadFile(directory + "/" + name)) != entry.At("sha256").string) {
                std::cout << "FAILED " << name << ": not the hash MANIFEST.json gives\n";
                failures++;
            }
        }
        std::cout << "MANIFEST.json sha256 " << Sha256Hex(manifest_text) << "\n";
    } catch (const std::exception& e) {
        std::cout << "FAILED " << e.what() << "\n";
        failures++;
    }
    std::cout << (failures ? "FAIL" : "PASS") << ": " << cases << " cases, " << failures << " failures\n";
    return failures ? 1 : 0;
}
