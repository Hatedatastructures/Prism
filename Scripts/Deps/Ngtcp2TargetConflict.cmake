# FetchContent patch for the check target shared by ngtcp2 and nghttp2.
if(NOT CMAKE_ARGC EQUAL 4 OR NOT EXISTS "${CMAKE_ARGV3}/CMakeLists.txt")
    message(FATAL_ERROR "Usage: cmake -P Ngtcp2TargetConflict.cmake <ngtcp2-source-dir>")
endif()

set(cmake_file "${CMAKE_ARGV3}/CMakeLists.txt")
file(READ "${cmake_file}" content)
string(REGEX REPLACE
    "(^|\n)([ \t]*)add_custom_target\\(check COMMAND \\$\\{CMAKE_CTEST_COMMAND\\}\\)([ \t]*)(\n|$)"
    "\\1\\2# Prism omits the duplicate ngtcp2 check target.\\3\\4" patched "${content}")
if(NOT patched STREQUAL content)
    file(WRITE "${cmake_file}" "${patched}")
endif()
