# Copyright (c) 2026 The Dash Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit/.

cmake_minimum_required(VERSION 3.22)

project(bls24
  VERSION 0.1.0
  DESCRIPTION "BLS signatures on the pairing-friendly curve BLS24-509"
  LANGUAGES C CXX
)

if(CMAKE_SOURCE_DIR STREQUAL CMAKE_CURRENT_SOURCE_DIR)
  set(_bls24_top_level ON)
else()
  set(_bls24_top_level OFF)
endif()

option(BLS24_BUILD_TESTS "Build the known-answer program, the vector reproducer and the unit tests." ${_bls24_top_level})
option(BLS24_BUILD_RELIC_TESTS "Build RELIC's own test programs against the configuration of this library." OFF)
option(BLS24_BUILD_FUZZ "Build the fuzz targets. With a compiler that has libFuzzer they link it; otherwise each is a program that runs its corpus." OFF)
option(BLS24_WERROR "Treat warnings in the library's own sources as errors." OFF)

if(_bls24_top_level)
  set(CMAKE_CXX_STANDARD 20)
  set(CMAKE_CXX_STANDARD_REQUIRED ON)
  set(CMAKE_CXX_EXTENSIONS OFF)
  set(CMAKE_POSITION_INDEPENDENT_CODE ON)
  set(CMAKE_EXPORT_COMPILE_COMMANDS ON)
  if(NOT CMAKE_BUILD_TYPE AND NOT CMAKE_CONFIGURATION_TYPES)
    set(CMAKE_BUILD_TYPE RelWithDebInfo)
  endif()
endif()

set(BLS24_SOURCE_DIR ${CMAKE_CURRENT_SOURCE_DIR})
include(cmake/sources.cmake)

find_package(Threads REQUIRED)

# Applies what every build of the RELIC sources needs.
function(bls24_configure_relic target)
  target_include_directories(${target} SYSTEM
    PUBLIC
      ${BLS24_RELIC_INCLUDE_DIRS}
    PRIVATE
      ${BLS24_RELIC_PRIVATE_INCLUDE_DIRS}
  )
  # The sources are upstream's and are not held to this project's warning set.
  target_compile_options(${target} PRIVATE -w)
  set_target_properties(${target} PROPERTIES
    C_STANDARD 99
    C_STANDARD_REQUIRED ON
    C_EXTENSIONS ON
    EXPORT_COMPILE_COMMANDS OFF
  )
endfunction()

add_library(bls24_relic OBJECT ${BLS24_RELIC_SOURCES})
bls24_configure_relic(bls24_relic)

set(_bls24_warnings -Wall -Wextra -Wshadow)
if(BLS24_WERROR)
  list(APPEND _bls24_warnings -Werror)
endif()

add_library(bls24 STATIC
  ${BLS24_CXX_SOURCES}
  ${BLS24_C_INTERFACE_SOURCES}
  $<TARGET_OBJECTS:bls24_relic>
)
add_library(bls24::bls24 ALIAS bls24)
target_include_directories(bls24
  PUBLIC
    $<BUILD_INTERFACE:${BLS24_INCLUDE_DIR}>
    $<INSTALL_INTERFACE:include>
)
# RELIC's headers are an implementation detail of src/bls24.cpp.
target_include_directories(bls24 SYSTEM PRIVATE ${BLS24_RELIC_INCLUDE_DIRS})
target_compile_features(bls24 PUBLIC cxx_std_20)
# The library checks what it cannot go on without with assert(): a build type
# that defines NDEBUG must not take those checks out.
target_compile_options(bls24 PRIVATE ${_bls24_warnings} -UNDEBUG)
target_link_libraries(bls24 PUBLIC Threads::Threads)

if(BLS24_BUILD_TESTS OR BLS24_BUILD_RELIC_TESTS OR BLS24_BUILD_FUZZ)
  enable_testing()
endif()

if(BLS24_BUILD_TESTS)
  add_subdirectory(kat)
  add_subdirectory(test)
endif()

if(BLS24_BUILD_RELIC_TESTS)
  add_library(bls24_relic_tests_lib STATIC ${BLS24_RELIC_SOURCES} ${BLS24_RELIC_TEST_SUPPORT_SOURCE})
  bls24_configure_relic(bls24_relic_tests_lib)
  target_compile_definitions(bls24_relic_tests_lib PUBLIC DASH_RELIC_TESTS)
  target_link_libraries(bls24_relic_tests_lib PUBLIC Threads::Threads)
  foreach(_test IN LISTS BLS24_RELIC_TEST_NAMES)
    add_executable(relic_test_${_test} ${BLS24_SOURCE_DIR}/relic/test/test_${_test}.c)
    target_link_libraries(relic_test_${_test} PRIVATE bls24_relic_tests_lib)
    target_compile_options(relic_test_${_test} PRIVATE -w)
    set_target_properties(relic_test_${_test} PROPERTIES EXPORT_COMPILE_COMMANDS OFF)
    add_test(NAME relic_${_test} COMMAND relic_test_${_test})
  endforeach()
endif()

if(BLS24_BUILD_FUZZ)
  add_subdirectory(fuzz)
endif()

if(_bls24_top_level)
  include(GNUInstallDirs)
  install(TARGETS bls24 ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR})
  install(DIRECTORY include/bls24 DESTINATION ${CMAKE_INSTALL_INCLUDEDIR})
endif()
