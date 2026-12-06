# Copyright (c) 2026 The Dash Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit/.

# mldsa-native, vendored unmodified in src/pqattest/mldsa-native. Built as one
# compilation unit per parameter set: ML-DSA-44 configured by src/pqsig/mldsa44_config.h
# (symbols dash_mldsa44_*) and ML-DSA-65 by src/pqattest/mldsa65_config.h (dash_mldsa65_*).
add_library(dash_mldsa44 STATIC EXCLUDE_FROM_ALL
  ${PROJECT_SOURCE_DIR}/src/pqattest/mldsa-native/mldsa/mldsa_native.c
)
target_compile_definitions(dash_mldsa44 PRIVATE "MLD_CONFIG_FILE=\"pqsig/mldsa44_config.h\"")
target_include_directories(dash_mldsa44 PRIVATE ${PROJECT_SOURCE_DIR}/src)
target_link_libraries(dash_mldsa44 PRIVATE core_interface)
set_target_properties(dash_mldsa44 PROPERTIES
  C_STANDARD 99
  EXPORT_COMPILE_COMMANDS OFF
)

# The masternode keys build the same ML-DSA-65 library from the same configuration file; whichever
# is read first defines the target.
if(NOT TARGET dash_mldsa65)
  add_library(dash_mldsa65 STATIC EXCLUDE_FROM_ALL
    ${PROJECT_SOURCE_DIR}/src/pqattest/mldsa-native/mldsa/mldsa_native.c
  )
  target_compile_definitions(dash_mldsa65 PRIVATE "MLD_CONFIG_FILE=\"pqattest/mldsa65_config.h\"")
  target_include_directories(dash_mldsa65 PRIVATE ${PROJECT_SOURCE_DIR}/src)
  target_link_libraries(dash_mldsa65 PRIVATE core_interface)
  set_target_properties(dash_mldsa65 PROPERTIES
    C_STANDARD 99
    EXPORT_COMPILE_COMMANDS OFF
  )
endif()
