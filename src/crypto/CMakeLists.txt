# Copyright (c) 2023-present The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit/.

set(crypto_base_sources
  aes.cpp
  chacha20.cpp
  chacha20poly1305.cpp
  hkdf_sha256_32.cpp
  hmac_sha256.cpp
  hmac_sha512.cpp
  muhash.cpp
  pkcs5_pbkdf2_hmac_sha512.cpp
  poly1305.cpp
  ripemd160.cpp
  sha1.cpp
  sha256.cpp
  sha256_sse4.cpp
  sha3.cpp
  sha512.cpp
  siphash.cpp
  ../support/cleanse.cpp
)
add_library(bitcoin_crypto STATIC EXCLUDE_FROM_ALL ${crypto_base_sources})

target_link_libraries(bitcoin_crypto
  PRIVATE
    core_interface
)

if(HAVE_SSE41)
  target_compile_definitions(bitcoin_crypto PRIVATE ENABLE_SSE41)
  target_sources(bitcoin_crypto PRIVATE sha256_sse41.cpp)
  set_property(SOURCE sha256_sse41.cpp PROPERTY
    COMPILE_OPTIONS ${SSE41_CXXFLAGS}
  )
endif()

if(HAVE_AVX2)
  target_compile_definitions(bitcoin_crypto PRIVATE ENABLE_AVX2)
  target_sources(bitcoin_crypto PRIVATE sha256_avx2.cpp)
  set_property(SOURCE sha256_avx2.cpp PROPERTY
    COMPILE_OPTIONS ${AVX2_CXXFLAGS}
  )
endif()

if(HAVE_SSE41 AND HAVE_X86_SHANI)
  target_compile_definitions(bitcoin_crypto PRIVATE ENABLE_SSE41 ENABLE_X86_SHANI)
  target_sources(bitcoin_crypto PRIVATE sha256_x86_shani.cpp)
  set_property(SOURCE sha256_x86_shani.cpp PROPERTY
    COMPILE_OPTIONS ${X86_SHANI_CXXFLAGS}
  )
endif()

if(HAVE_ARM_SHANI)
  target_compile_definitions(bitcoin_crypto PRIVATE ENABLE_ARM_SHANI)
  target_sources(bitcoin_crypto PRIVATE sha256_arm_shani.cpp)
  set_property(SOURCE sha256_arm_shani.cpp PROPERTY
    COMPILE_OPTIONS ${ARM_SHANI_CXXFLAGS}
  )
endif()

# The sphlib sources sit on the X11 proof-of-work path, so build them with -O3
# instead of letting them inherit the default optimisation level.
set(crypto_sph_sources
  x11/aes.cpp
  x11/blake.c
  x11/bmw.c
  x11/cubehash.c
  x11/dispatch.cpp
  x11/echo.cpp
  x11/groestl.c
  x11/jh.c
  x11/keccak.c
  x11/luffa.c
  x11/shavite.cpp
  x11/simd.c
  x11/skein.c
)
add_library(bitcoin_crypto_sph STATIC EXCLUDE_FROM_ALL ${crypto_sph_sources})
target_compile_definitions(bitcoin_crypto_sph
  PRIVATE
    SPH_SMALL_FOOTPRINT_CUBEHASH=1
    SPH_SMALL_FOOTPRINT_JH=1
)
if(NOT MSVC)
  target_compile_options(bitcoin_crypto_sph PRIVATE $<$<NOT:$<CONFIG:Debug>>:-O3>)
endif()
# sphlib wraps, rotates and narrows words by design. Under clang's integer
# sanitizer each of those operations calls the sanitizer's handler, which took
# most of the time of an X11 hash, and test/sanitizer_suppressions/ubsan then
# dropped the report. Leave those checks out instead. Source properties, so that
# the options come after the -fsanitize of core_interface.
if(SANITIZERS AND CMAKE_C_COMPILER_ID MATCHES "Clang" AND CMAKE_CXX_COMPILER_ID MATCHES "Clang")
  set_source_files_properties(${crypto_sph_sources} PROPERTIES
    COMPILE_OPTIONS "-fno-sanitize=unsigned-integer-overflow,unsigned-shift-base,shift-base,implicit-integer-conversion"
  )
endif()
target_link_libraries(bitcoin_crypto_sph PRIVATE core_interface)
target_link_libraries(bitcoin_crypto PRIVATE bitcoin_crypto_sph)

# X11 hashing backends. The generic implementations in bitcoin_crypto_sph are
# always built; these libraries provide the SIMD variants that x11/dispatch.cpp
# selects at run time. Keep the definitions in sync with cmake/bitcoin-config.h.in,
# which is what dispatch.cpp checks when deciding whether a backend exists.
# They link into bitcoin_crypto_sph rather than bitcoin_crypto because that is
# where dispatch.cpp lives, and a static archive has to follow the objects that
# reference it on the linker command line.
if(HAVE_SSSE3)
  add_library(bitcoin_crypto_x11_ssse3 STATIC EXCLUDE_FROM_ALL
    x11/ssse3/echo.cpp
  )
  target_compile_definitions(bitcoin_crypto_x11_ssse3 PUBLIC ENABLE_SSSE3)
  target_compile_options(bitcoin_crypto_x11_ssse3 PRIVATE ${SSSE3_CXXFLAGS})
  target_link_libraries(bitcoin_crypto_x11_ssse3 PRIVATE core_interface)
  target_link_libraries(bitcoin_crypto_sph PRIVATE bitcoin_crypto_x11_ssse3)
endif()

if(HAVE_X86_AESNI)
  add_library(bitcoin_crypto_x11_x86_aesni STATIC EXCLUDE_FROM_ALL
    x11/x86_aesni/echo.cpp
    x11/x86_aesni/shavite.cpp
  )
  target_compile_definitions(bitcoin_crypto_x11_x86_aesni PUBLIC ENABLE_SSE41 ENABLE_X86_AESNI)
  target_compile_options(bitcoin_crypto_x11_x86_aesni PRIVATE ${X86_AESNI_CXXFLAGS})
  target_link_libraries(bitcoin_crypto_x11_x86_aesni PRIVATE core_interface)
  target_link_libraries(bitcoin_crypto_sph PRIVATE bitcoin_crypto_x11_x86_aesni)
endif()

if(HAVE_ARM_AES)
  add_library(bitcoin_crypto_x11_arm_aes STATIC EXCLUDE_FROM_ALL
    x11/arm_crypto/echo.cpp
    x11/arm_crypto/shavite.cpp
  )
  target_compile_definitions(bitcoin_crypto_x11_arm_aes PUBLIC ENABLE_ARM_AES)
  target_compile_options(bitcoin_crypto_x11_arm_aes PRIVATE ${ARM_AES_CXXFLAGS})
  target_link_libraries(bitcoin_crypto_x11_arm_aes PRIVATE core_interface)
  target_link_libraries(bitcoin_crypto_sph PRIVATE bitcoin_crypto_x11_arm_aes)
endif()

if(HAVE_ARM_NEON)
  add_library(bitcoin_crypto_x11_arm_neon STATIC EXCLUDE_FROM_ALL
    x11/arm_neon/echo.cpp
  )
  target_compile_definitions(bitcoin_crypto_x11_arm_neon PUBLIC ENABLE_ARM_NEON)
  target_compile_options(bitcoin_crypto_x11_arm_neon PRIVATE ${ARM_NEON_CXXFLAGS})
  target_link_libraries(bitcoin_crypto_x11_arm_neon PRIVATE core_interface)
  target_link_libraries(bitcoin_crypto_sph PRIVATE bitcoin_crypto_x11_arm_neon)
endif()

# The public dashconsensus library compiles these again with its own
# definitions, so hand the lists up with absolute paths.
list(TRANSFORM crypto_base_sources PREPEND "${CMAKE_CURRENT_SOURCE_DIR}/")
list(TRANSFORM crypto_sph_sources PREPEND "${CMAKE_CURRENT_SOURCE_DIR}/")
set(crypto_base_sources ${crypto_base_sources} PARENT_SCOPE)
set(crypto_sph_sources ${crypto_sph_sources} PARENT_SCOPE)
