# Runs one test of SQLITE3MC_BUILD_TESTS (see CMakeLists.txt) in a fresh
# working directory, so that the tests do not depend on what an earlier run
# left behind and "ctest" can be repeated.
#
#   cmake -DWORKDIR=<dir> -DPROGRAM=<exe> [-DARGS=<a|b|...>] [-DTESTDATA=<dir>]
#         -P Sqlite3mcRunTest.cmake
#
# ARGS: the arguments of the program, separated by "|".
# TESTDATA: a directory whose *.db and *.db3 files are copied to <dir>/test.

file(REMOVE_RECURSE "${WORKDIR}")
file(MAKE_DIRECTORY "${WORKDIR}")
if(TESTDATA)
  file(COPY "${TESTDATA}/" DESTINATION "${WORKDIR}/test"
    FILES_MATCHING PATTERN "*.db" PATTERN "*.db3")
endif()
string(REPLACE "|" ";" _args "${ARGS}")
execute_process(COMMAND "${PROGRAM}" ${_args}
  WORKING_DIRECTORY "${WORKDIR}"
  RESULT_VARIABLE _rc)
# _rc is the exit status, or a text such as "Segmentation fault"
if(NOT _rc STREQUAL "0")
  message(FATAL_ERROR "${PROGRAM} ${ARGS}: ${_rc}")
endif()
