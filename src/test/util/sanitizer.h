// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_TEST_UTIL_SANITIZER_H
#define BITCOIN_TEST_UTIL_SANITIZER_H

#if defined(__SANITIZE_ADDRESS__) || defined(__SANITIZE_THREAD__)
#define TEST_UTIL_UNDER_SANITIZER 1
#elif defined(__has_feature)
#if __has_feature(address_sanitizer) || __has_feature(thread_sanitizer) || __has_feature(memory_sanitizer)
#define TEST_UTIL_UNDER_SANITIZER 1
#endif
#endif

/** Whether the build is instrumented by a sanitizer that slows it down many times: the slowest
 *  cases then run a part of their inputs, which reach every path, and the whole set elsewhere. */
#ifdef TEST_UTIL_UNDER_SANITIZER
inline constexpr bool UNDER_SANITIZER{true};
#else
inline constexpr bool UNDER_SANITIZER{false};
#endif

#endif // BITCOIN_TEST_UTIL_SANITIZER_H
