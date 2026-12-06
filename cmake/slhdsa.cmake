# Copyright (c) 2026 The Dash Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit/.

# slhdsa-c, vendored unmodified in src/pqsig/slhdsa-c. Only the SHA-2 parameter
# sets are built.
add_library(slhdsa_c STATIC EXCLUDE_FROM_ALL
  ${PROJECT_SOURCE_DIR}/src/pqsig/slhdsa-c/sha2_256.c
  ${PROJECT_SOURCE_DIR}/src/pqsig/slhdsa-c/sha2_512.c
  ${PROJECT_SOURCE_DIR}/src/pqsig/slhdsa-c/slh_dsa.c
  ${PROJECT_SOURCE_DIR}/src/pqsig/slhdsa-c/slh_sha2.c
)
target_include_directories(slhdsa_c SYSTEM
  INTERFACE
    $<BUILD_INTERFACE:${PROJECT_SOURCE_DIR}/src/pqsig/slhdsa-c>
)
target_link_libraries(slhdsa_c PRIVATE core_interface)
set_target_properties(slhdsa_c PROPERTIES
  C_STANDARD 99
  EXPORT_COMPILE_COMMANDS OFF
)
