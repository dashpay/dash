# Copyright (c) 2026 The Dash Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.

# ML-DSA (FIPS 204) for masternode keys: the vendored mldsa-native, built once per parameter
# set as one compilation unit each, and the C++ interface over the two builds.

# ML-DSA-65 is also what the build of src/pqattest (ChainLock attestation keys, another branch) builds, with the same configuration file.
# Whichever directory is read first defines the target.
if(NOT TARGET dash_mldsa65)
  add_library(dash_mldsa65 STATIC EXCLUDE_FROM_ALL
    ../pqattest/mldsa-native/mldsa/mldsa_native.c
  )
  target_compile_definitions(dash_mldsa65 PRIVATE "MLD_CONFIG_FILE=\"pqattest/mldsa65_config.h\"")
  target_include_directories(dash_mldsa65 PRIVATE ${PROJECT_SOURCE_DIR}/src)
  target_link_libraries(dash_mldsa65 PRIVATE core_interface)
  set_target_properties(dash_mldsa65 PROPERTIES EXPORT_COMPILE_COMMANDS OFF)
endif()

if(NOT TARGET dash_mldsa44)
  add_library(dash_mldsa44 STATIC EXCLUDE_FROM_ALL
    ../pqattest/mldsa-native/mldsa/mldsa_native.c
  )
  target_compile_definitions(dash_mldsa44 PRIVATE "MLD_CONFIG_FILE=\"pqmn/mldsa44_config.h\"")
  target_include_directories(dash_mldsa44 PRIVATE ${PROJECT_SOURCE_DIR}/src)
  target_link_libraries(dash_mldsa44 PRIVATE core_interface)
  set_target_properties(dash_mldsa44 PROPERTIES EXPORT_COMPILE_COMMANDS OFF)
endif()

add_library(dash_pqmn STATIC EXCLUDE_FROM_ALL
  mldsa.cpp
  mldsa44.cpp
  mldsa65.cpp
)
target_link_libraries(dash_pqmn
  PRIVATE
    core_interface
    bitcoin_util
    dash_mldsa44
    dash_mldsa65
)
