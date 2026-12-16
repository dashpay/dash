# Copyright (c) 2026 The Dash Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit/.

# mldsa-native as a single compilation unit: mldsa_native.c #includes the
# rest of the C sources. src/mldsa/mldsa65_config.h selects ML-DSA-65 and the
# portable C backend.

add_library(mldsa65 STATIC EXCLUDE_FROM_ALL
  ${PROJECT_SOURCE_DIR}/src/mldsa-native/mldsa/mldsa_native.c
)
target_compile_definitions(mldsa65 PRIVATE "MLD_CONFIG_FILE=\"mldsa/mldsa65_config.h\"")
target_include_directories(mldsa65 PRIVATE ${PROJECT_SOURCE_DIR}/src)
target_link_libraries(mldsa65 PRIVATE core_interface)
set_target_properties(mldsa65 PROPERTIES
  C_VISIBILITY_PRESET hidden
  EXPORT_COMPILE_COMMANDS OFF
)
