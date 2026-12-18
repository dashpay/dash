# Copyright (c) 2026 The Dash Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit/.

# The known-answer program: the reference script's answers, checked on the host
# the library is built for, and a transcript that is the same bytes on every host.
find_package(Python3 COMPONENTS Interpreter REQUIRED)

set(_kat_vectors ${CMAKE_CURRENT_BINARY_DIR}/vectors.inc)
add_custom_command(
  OUTPUT ${_kat_vectors}
  COMMAND ${CMAKE_COMMAND}
    -DPYTHON=${Python3_EXECUTABLE}
    -DSOURCE_DIR=${BLS24_SOURCE_DIR}
    -DOUTPUT=${_kat_vectors}
    -P ${BLS24_SOURCE_DIR}/cmake/GenerateKatVectors.cmake
  DEPENDS
    ${BLS24_SOURCE_DIR}/reference/reference.py
    ${CMAKE_CURRENT_SOURCE_DIR}/gen_vectors.py
    ${BLS24_SOURCE_DIR}/cmake/GenerateKatVectors.cmake
  COMMENT "Writing the known answers with the reference script"
  VERBATIM
)

add_executable(bls24_kat kat.cpp ${_kat_vectors})
target_include_directories(bls24_kat PRIVATE ${CMAKE_CURRENT_BINARY_DIR})
target_include_directories(bls24_kat SYSTEM PRIVATE ${BLS24_RELIC_INCLUDE_DIRS})
target_link_libraries(bls24_kat PRIVATE bls24)

add_test(NAME kat COMMAND bls24_kat)
add_test(NAME kat_transcript
  COMMAND ${CMAKE_COMMAND}
    -DPROGRAM=$<TARGET_FILE:bls24_kat>
    "-DEMULATOR=${CMAKE_CROSSCOMPILING_EMULATOR}"
    -DEXPECTED=${CMAKE_CURRENT_SOURCE_DIR}/transcript.sha256
    -P ${BLS24_SOURCE_DIR}/cmake/CheckTranscript.cmake
)
