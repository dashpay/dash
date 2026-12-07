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

# Applies what every build of the RELIC sources needs.
function(dash_configure_relic target)
  foreach(_dir IN LISTS BLS24_RELIC_INCLUDE_DIRS)
    target_include_directories(${target} SYSTEM PUBLIC $<BUILD_INTERFACE:${_dir}>)
  endforeach()
  target_include_directories(${target} SYSTEM PRIVATE ${BLS24_RELIC_PRIVATE_INCLUDE_DIRS})
  target_link_libraries(${target} PRIVATE core_interface)
  # The sources are upstream's and are not held to Dash's warning set.
  target_compile_options(${target} PRIVATE -w)
  set_target_properties(${target} PROPERTIES
    C_STANDARD 99
    C_STANDARD_REQUIRED ON
    C_EXTENSIONS ON
    EXPORT_COMPILE_COMMANDS OFF
  )
endfunction()

# Under sanitizers RELIC is built without the checks for unsigned wrap-around and for shifts of
# the base: its word arithmetic does both on purpose, and the checks would call the sanitizer's
# handler on every operation of the field. GCC has no unsigned checks. A source property, because
# only that comes after core_interface's -fsanitize on the command line. Every other ASan and
# UBSan check, signed overflow and shift-exponent included, stays on.
if(SANITIZERS)
  if(CMAKE_C_COMPILER_ID MATCHES "Clang")
    set(BLS24_RELIC_NO_INTEGER_CHECKS -fno-sanitize=unsigned-integer-overflow,unsigned-shift-base,shift-base)
  else()
    set(BLS24_RELIC_NO_INTEGER_CHECKS -fno-sanitize=shift-base)
  endif()
endif()
if(BLS24_RELIC_NO_INTEGER_CHECKS)
  set_source_files_properties(${BLS24_RELIC_SOURCES} PROPERTIES COMPILE_OPTIONS "${BLS24_RELIC_NO_INTEGER_CHECKS}")
endif()

add_library(relic_bls24 STATIC EXCLUDE_FROM_ALL ${BLS24_RELIC_SOURCES})
dash_configure_relic(relic_bls24)

# The C++ interface, which is what src/bls uses. The library's flat C
# interface is for bindings and is not built here.
add_library(bls24 STATIC EXCLUDE_FROM_ALL ${BLS24_CXX_SOURCES})
target_include_directories(bls24 SYSTEM
  PUBLIC
    $<BUILD_INTERFACE:${BLS24_INCLUDE_DIR}>
)
target_link_libraries(bls24 PRIVATE core_interface relic_bls24)
set_target_properties(bls24 PROPERTIES
  EXPORT_COMPILE_COMMANDS OFF
)

# RELIC's own test programs, built against exactly the configuration that
# Dash uses. They are RELIC's known-answer and consistency tests for the field
# tower, the curve groups and the pairing.
option(BUILD_RELIC_TESTS "Build and register RELIC's own test programs (src/bls24/relic/test)." OFF)
if(BUILD_RELIC_TESTS)
  add_library(relic_bls24_tests_lib STATIC EXCLUDE_FROM_ALL
    ${BLS24_RELIC_SOURCES}
    ${BLS24_RELIC_TEST_SUPPORT_SOURCE}
  )
  dash_configure_relic(relic_bls24_tests_lib)
  target_compile_definitions(relic_bls24_tests_lib PUBLIC DASH_RELIC_TESTS)
  if(BLS24_RELIC_NO_INTEGER_CHECKS)
    set_source_files_properties(${BLS24_RELIC_TEST_SUPPORT_SOURCE} PROPERTIES COMPILE_OPTIONS "${BLS24_RELIC_NO_INTEGER_CHECKS}")
  endif()
  foreach(_test IN LISTS BLS24_RELIC_TEST_NAMES)
    add_executable(relic_test_${_test} ${BLS24_SOURCE_DIR}/relic/test/test_${_test}.c)
    if(BLS24_RELIC_NO_INTEGER_CHECKS)
      set_source_files_properties(${BLS24_SOURCE_DIR}/relic/test/test_${_test}.c PROPERTIES COMPILE_OPTIONS "${BLS24_RELIC_NO_INTEGER_CHECKS}")
    endif()
    target_link_libraries(relic_test_${_test} PRIVATE core_interface relic_bls24_tests_lib)
    target_compile_options(relic_test_${_test} PRIVATE -w)
    set_target_properties(relic_test_${_test} PROPERTIES EXPORT_COMPILE_COMMANDS OFF)
    add_test(NAME relic_${_test} COMMAND relic_test_${_test})
  endforeach()
endif()
