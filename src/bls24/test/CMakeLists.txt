# Copyright (c) 2026 The Dash Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit/.

# The unit tests of the C++ interface. The cases are those of Dash Core's
# bls24_tests.cpp that use the curve alone.
add_executable(bls24_tests bls24_tests.cpp compile_checks.cpp)
target_include_directories(bls24_tests PRIVATE ${BLS24_SOURCE_DIR})
target_include_directories(bls24_tests SYSTEM PRIVATE ${BLS24_RELIC_INCLUDE_DIRS})
target_link_libraries(bls24_tests PRIVATE bls24)
add_test(NAME unit COMMAND bls24_tests)

# The C interface, compiled as C.
add_executable(bls24_c_api_tests c_api_tests.c)
target_link_libraries(bls24_c_api_tests PRIVATE bls24)
set_target_properties(bls24_c_api_tests PROPERTIES C_STANDARD 99 C_STANDARD_REQUIRED ON C_EXTENSIONS OFF)
add_test(NAME c_api COMMAND bls24_c_api_tests)

# The vector suite, written again by the library and compared byte for byte.
add_executable(bls24_vectors ${BLS24_SOURCE_DIR}/vectors/reproduce.cpp)
target_include_directories(bls24_vectors SYSTEM PRIVATE ${BLS24_RELIC_INCLUDE_DIRS})
target_link_libraries(bls24_vectors PRIVATE bls24)
add_test(NAME vectors COMMAND bls24_vectors ${BLS24_SOURCE_DIR}/vectors)

# The suite as the reference script writes it: minutes of plain-integer
# pairings, so it runs only where it is asked for (ctest -L reference).
find_package(Python3 COMPONENTS Interpreter)
if(Python3_FOUND)
  add_test(NAME reference_vectors
    COMMAND ${Python3_EXECUTABLE} ${BLS24_SOURCE_DIR}/reference/reference.py --check-vectors ${BLS24_SOURCE_DIR}/vectors
  )
  set_tests_properties(reference_vectors PROPERTIES LABELS reference TIMEOUT 3600)
endif()
