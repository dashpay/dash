# Copyright (c) 2026 The Dash Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit/.

# Writes the include file of the known-answer program from the output of the
# reference script:  reference.py | gen_vectors.py > OUTPUT
execute_process(
  COMMAND ${PYTHON} ${SOURCE_DIR}/reference/reference.py
  COMMAND ${PYTHON} ${SOURCE_DIR}/kat/gen_vectors.py
  OUTPUT_FILE ${OUTPUT}
  RESULTS_VARIABLE _results
)
foreach(_result IN LISTS _results)
  if(NOT _result EQUAL 0)
    file(REMOVE ${OUTPUT})
    message(FATAL_ERROR "The reference script did not write the known answers: ${_results}")
  endif()
endforeach()
