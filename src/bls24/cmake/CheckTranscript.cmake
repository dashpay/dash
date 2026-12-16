# Copyright (c) 2026 The Dash Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit/.

# Runs `kat --transcript` and compares the SHA-256 of what it prints with the
# recorded one. EMULATOR is the list of what runs a program of the target on
# this machine, if anything is needed. A carriage return before a line feed,
# which a Windows program writes to a pipe, is not part of the transcript.
execute_process(
  COMMAND ${EMULATOR} ${PROGRAM} --transcript
  OUTPUT_VARIABLE _transcript
  RESULT_VARIABLE _result
)
if(NOT _result EQUAL 0)
  message(FATAL_ERROR "${PROGRAM} --transcript failed: ${_result}")
endif()
string(REPLACE "\r\n" "\n" _transcript "${_transcript}")
string(SHA256 _hash "${_transcript}")
file(READ ${EXPECTED} _expected)
string(STRIP "${_expected}" _expected)
if(NOT _hash STREQUAL _expected)
  message(FATAL_ERROR "The transcript has the SHA-256 ${_hash}, not ${_expected}")
endif()
message(STATUS "transcript ${_hash}")
