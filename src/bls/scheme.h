// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef DASH_CRYPTO_BLS_SCHEME_H
#define DASH_CRYPTO_BLS_SCHEME_H

#include <cstdint>

//! How a public key or a signature is encoded and how a message is mapped to the curve. Basic and
//! Legacy are the two schemes of BLS12-381. Bls24 is the scheme of BLS24-509, a different curve
//! with larger encodings, so that it also says which curve an object is on.
enum class BLSScheme : uint8_t {
    Basic,
    Legacy,
    Bls24
};

//! The curve of a secret key, which has no scheme.
enum class BLSCurve : uint8_t {
    Bls12_381,
    Bls24_509
};

constexpr BLSCurve BLSCurveOf(BLSScheme scheme)
{
    return scheme == BLSScheme::Bls24 ? BLSCurve::Bls24_509 : BLSCurve::Bls12_381;
}

//! The scheme new objects of a curve are encoded under
constexpr BLSScheme BLSSchemeOf(BLSCurve curve)
{
    return curve == BLSCurve::Bls24_509 ? BLSScheme::Bls24 : BLSScheme::Basic;
}

#endif // DASH_CRYPTO_BLS_SCHEME_H
