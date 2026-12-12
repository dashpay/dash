# Copyright (c) 2026 The Dash Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit/.

# The BLS24-509 library (src/bls24, a git subtree) and the RELIC inside it
# (src/bls24/relic), built with this project's flags instead of by the
# library's own CMakeLists.txt, as blst is. The library lists what is compiled
# and where its headers are in cmake/sources.cmake; RELIC's configuration is
# the library's config/relic_conf.h, the same for every host.

set(BLS24_SOURCE_DIR ${PROJECT_SOURCE_DIR}/src/bls24)
include(${BLS24_SOURCE_DIR}/cmake/sources.cmake)

add_library(relic_bls24 STATIC EXCLUDE_FROM_ALL ${BLS24_RELIC_SOURCES})
target_include_directories(relic_bls24 SYSTEM
  PUBLIC
    "$<BUILD_INTERFACE:${BLS24_RELIC_INCLUDE_DIRS}>"
  PRIVATE
    ${BLS24_RELIC_PRIVATE_INCLUDE_DIRS}
)
target_link_libraries(relic_bls24 PRIVATE core_interface)
# The sources are upstream's and are not held to Dash's warning set.
target_compile_options(relic_bls24 PRIVATE -w)
set_target_properties(relic_bls24 PROPERTIES
  C_STANDARD 99
  C_STANDARD_REQUIRED ON
  C_EXTENSIONS ON
  EXPORT_COMPILE_COMMANDS OFF
)
# RELIC's word arithmetic wraps unsigned numbers, shifts into the sign bit and
# converts between signed and unsigned words on purpose, and with those checks
# on every field operation would call the sanitizer's handler. Of them GCC has
# the check of the shifted value only. A source property, because only that
# comes after core_interface's -fsanitize on the command line. Every other
# check, signed overflow and shift-exponent included, stays on.
if(SANITIZERS)
  if(CMAKE_C_COMPILER_ID MATCHES "Clang")
    set(relic_bls24_no_sanitize -fno-sanitize=unsigned-integer-overflow,unsigned-shift-base,shift-base,implicit-integer-sign-change,implicit-signed-integer-truncation)
  else()
    set(relic_bls24_no_sanitize -fno-sanitize=shift-base)
  endif()
  set_source_files_properties(${BLS24_RELIC_SOURCES} PROPERTIES COMPILE_OPTIONS "${relic_bls24_no_sanitize}")
endif()

# The C++ interface. The library's flat C interface is for bindings and is
# built only for the library's own vector test below.
add_library(bls24 STATIC EXCLUDE_FROM_ALL ${BLS24_CXX_SOURCES})
target_include_directories(bls24 SYSTEM
  PUBLIC
    $<BUILD_INTERFACE:${BLS24_INCLUDE_DIR}>
)
target_link_libraries(bls24 PRIVATE core_interface relic_bls24)
set_target_properties(bls24 PROPERTIES
  EXPORT_COMPILE_COMMANDS OFF
)

if(BUILD_TESTS)
  # The library's own tests, which need nothing of this project but its flags:
  # the unit tests of the C++ interface, the vector suite written again through
  # the C interface and compared byte for byte, and the known-answer program,
  # whose transcript has one hash on every host.
  function(add_bls24_test name)
    add_executable(${name} ${ARGN})
    target_include_directories(${name} PRIVATE ${BLS24_SOURCE_DIR})
    target_link_libraries(${name} PRIVATE core_interface bls24 relic_bls24)
    target_compile_options(${name} PRIVATE -w)
    set_target_properties(${name} PROPERTIES
      EXPORT_COMPILE_COMMANDS OFF
      RUNTIME_OUTPUT_DIRECTORY ${PROJECT_BINARY_DIR}/src/test
    )
  endfunction()

  add_bls24_test(bls24_unit_tests
    ${BLS24_SOURCE_DIR}/test/bls24_tests.cpp
    ${BLS24_SOURCE_DIR}/test/compile_checks.cpp
  )
  add_test(NAME bls24_unit COMMAND bls24_unit_tests)

  add_bls24_test(bls24_vector_tests
    ${BLS24_SOURCE_DIR}/vectors/reproduce.cpp
    ${BLS24_C_INTERFACE_SOURCES}
  )
  add_test(NAME bls24_vectors COMMAND bls24_vector_tests ${BLS24_SOURCE_DIR}/vectors)

  if(PYTHON_COMMAND)
    set(bls24_kat_answers ${PROJECT_BINARY_DIR}/src/test/bls24_kat_answers/vectors.inc)
    file(MAKE_DIRECTORY ${PROJECT_BINARY_DIR}/src/test/bls24_kat_answers)
    add_custom_command(
      OUTPUT ${bls24_kat_answers}
      COMMAND ${CMAKE_COMMAND}
        -DPYTHON=${PYTHON_COMMAND}
        -DSOURCE_DIR=${BLS24_SOURCE_DIR}
        -DOUTPUT=${bls24_kat_answers}
        -P ${BLS24_SOURCE_DIR}/cmake/GenerateKatVectors.cmake
      DEPENDS
        ${BLS24_SOURCE_DIR}/reference/reference.py
        ${BLS24_SOURCE_DIR}/kat/gen_vectors.py
        ${BLS24_SOURCE_DIR}/cmake/GenerateKatVectors.cmake
      COMMENT "Writing the known answers of BLS24-509 with the reference script"
      VERBATIM
    )
    add_bls24_test(bls24_kat ${BLS24_SOURCE_DIR}/kat/kat.cpp ${bls24_kat_answers})
    target_include_directories(bls24_kat PRIVATE ${PROJECT_BINARY_DIR}/src/test/bls24_kat_answers)
    add_test(NAME bls24_kat COMMAND bls24_kat)
    add_test(NAME bls24_kat_transcript
      COMMAND ${CMAKE_COMMAND}
        -DPROGRAM=$<TARGET_FILE:bls24_kat>
        "-DEMULATOR=${CMAKE_CROSSCOMPILING_EMULATOR}"
        -DEXPECTED=${BLS24_SOURCE_DIR}/kat/transcript.sha256
        -P ${BLS24_SOURCE_DIR}/cmake/CheckTranscript.cmake
    )
  endif()
endif()
