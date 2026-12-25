# Copyright (c) 2026 The Dash Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit/.

# The SHA-2 parameter sets of slhdsa-c. The SHAKE sets and the pre-hash
# variants are not built.
set(slhdsa_sources
  ${PROJECT_SOURCE_DIR}/src/slhdsa-c/sha2_256.c
  ${PROJECT_SOURCE_DIR}/src/slhdsa-c/sha2_512.c
  ${PROJECT_SOURCE_DIR}/src/slhdsa-c/slh_dsa.c
  ${PROJECT_SOURCE_DIR}/src/slhdsa-c/slh_sha2.c
)
add_library(slhdsa STATIC EXCLUDE_FROM_ALL ${slhdsa_sources})
# SHA-2 adds and rotates words with wrap-around by design, and a signature
# takes millions of compressions. Under clang's integer sanitizer each of those
# operations calls the sanitizer's handler, which makes a signature take
# minutes; these checks are left out of the SHA-2 sources instead of
# suppressing their reports. slh_dsa.c shifts bits out of an accumulator when
# it splits a digest into digits. Source properties, so that the options come
# after the -fsanitize of core_interface.
if(SANITIZERS AND CMAKE_C_COMPILER_ID MATCHES "Clang")
  set_source_files_properties(
    ${PROJECT_SOURCE_DIR}/src/slhdsa-c/sha2_256.c
    ${PROJECT_SOURCE_DIR}/src/slhdsa-c/sha2_512.c
    PROPERTIES COMPILE_OPTIONS "-fno-sanitize=unsigned-integer-overflow,unsigned-shift-base"
  )
  set_source_files_properties(${PROJECT_SOURCE_DIR}/src/slhdsa-c/slh_dsa.c PROPERTIES
    COMPILE_OPTIONS "-fno-sanitize=unsigned-shift-base"
  )
endif()
target_link_libraries(slhdsa PRIVATE core_interface)
set_target_properties(slhdsa PROPERTIES
  C_STANDARD 99
  C_VISIBILITY_PRESET hidden
  EXPORT_COMPILE_COMMANDS OFF
)
