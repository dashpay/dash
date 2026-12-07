# Copyright (c) 2026 The Dash Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit/.

# One program per fuzz target. BLS24_FUZZ_ENGINE=ON links libFuzzer (clang);
# otherwise each program runs the inputs it is given once, which is how the
# seed corpus is run as a test on any compiler.
option(BLS24_FUZZ_ENGINE "Link the fuzz targets with libFuzzer (-fsanitize=fuzzer)." OFF)

set(BLS24_FUZZ_TARGETS
  bls24_decode_g1
  bls24_decode_g2
  bls24_scalar_fields
  bls24_recover
  bls24_c_verify
  bls24_c_possession
  bls24_c_threshold
  bls24_c_sums
)

find_package(Python3 COMPONENTS Interpreter REQUIRED)
set(_corpus ${CMAKE_CURRENT_BINARY_DIR}/corpus)
add_custom_command(
  OUTPUT ${_corpus}/stamp
  COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/make_corpus.py ${BLS24_SOURCE_DIR}/vectors ${_corpus}
  COMMAND ${CMAKE_COMMAND} -E touch ${_corpus}/stamp
  DEPENDS ${CMAKE_CURRENT_SOURCE_DIR}/make_corpus.py ${BLS24_SOURCE_DIR}/vectors/MANIFEST.json
  COMMENT "Writing the seed corpus of the fuzz targets from the vectors"
  VERBATIM
)
add_custom_target(bls24_fuzz_corpus ALL DEPENDS ${_corpus}/stamp)

foreach(_target IN LISTS BLS24_FUZZ_TARGETS)
  add_executable(fuzz_${_target} main.cpp bls24.cpp c_api.cpp)
  target_include_directories(fuzz_${_target} PRIVATE ${BLS24_SOURCE_DIR})
  target_compile_definitions(fuzz_${_target} PRIVATE BLS24_FUZZ_TARGET=${_target})
  # The targets check with assert()
  target_compile_options(fuzz_${_target} PRIVATE -UNDEBUG)
  target_link_libraries(fuzz_${_target} PRIVATE bls24)
  if(BLS24_FUZZ_ENGINE)
    target_compile_definitions(fuzz_${_target} PRIVATE BLS24_FUZZ_WITH_LIBFUZZER)
    target_compile_options(fuzz_${_target} PRIVATE -fsanitize=fuzzer)
    target_link_options(fuzz_${_target} PRIVATE -fsanitize=fuzzer)
    add_test(NAME fuzz_corpus_${_target} COMMAND fuzz_${_target} -runs=0 ${_corpus}/${_target})
  else()
    add_test(NAME fuzz_corpus_${_target} COMMAND fuzz_${_target} ${_corpus}/${_target})
  endif()
endforeach()
