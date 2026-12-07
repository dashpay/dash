# Copyright (c) 2026 The Dash Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit/.

# slhdsa-c, vendored unmodified in src/pqsig/slhdsa-c. Only the SHA-2 parameter
# sets are built.
set(slhdsa_c_sources
  ${PROJECT_SOURCE_DIR}/src/pqsig/slhdsa-c/sha2_256.c
  ${PROJECT_SOURCE_DIR}/src/pqsig/slhdsa-c/sha2_512.c
  ${PROJECT_SOURCE_DIR}/src/pqsig/slhdsa-c/slh_dsa.c
  ${PROJECT_SOURCE_DIR}/src/pqsig/slhdsa-c/slh_sha2.c
)
add_library(slhdsa_c STATIC EXCLUDE_FROM_ALL ${slhdsa_c_sources})
# SHA-2 adds and shifts with wrap-around by design. Instrumented, every one of them calls the
# sanitizer's handler, which made a signing take seconds: those two checks are left out of this
# code instead of suppressing their reports. A source property, so that the option comes after
# the -fsanitize of core_interface.
if(SANITIZERS)
  if(CMAKE_C_COMPILER_ID MATCHES "Clang")
    set(slhdsa_c_no_sanitize "-fno-sanitize=unsigned-integer-overflow,unsigned-shift-base,shift-base")
  else()
    set(slhdsa_c_no_sanitize "-fno-sanitize=shift-base")
  endif()
  set_source_files_properties(${slhdsa_c_sources} PROPERTIES COMPILE_OPTIONS "${slhdsa_c_no_sanitize}")
endif()
target_include_directories(slhdsa_c SYSTEM
  INTERFACE
    $<BUILD_INTERFACE:${PROJECT_SOURCE_DIR}/src/pqsig/slhdsa-c>
)
target_link_libraries(slhdsa_c PRIVATE core_interface)
set_target_properties(slhdsa_c PROPERTIES
  C_STANDARD 99
  EXPORT_COMPILE_COMMANDS OFF
)
