cmake_minimum_required(VERSION 3.23)

include("${CMAKE_CURRENT_LIST_DIR}/Traffic.cmake")

get_filename_component(_repository_root "${CMAKE_CURRENT_LIST_DIR}/../../.." ABSOLUTE)
set(_fixtures "${CMAKE_CURRENT_LIST_DIR}/Fixtures/TrafficBoundary")
set(_real_header "${_repository_root}/Include/Prism/Runtime/Network/TrafficCounter.hpp")
set(_real_implementation "${_repository_root}/Src/Prism/Runtime/TrafficCounter.cpp")

function(PrismExpectTrafficResult CaseName ExpectedStatus HeaderPath ImplementationPath)
    PrismEvaluateTrafficBoundary("${HeaderPath}" "${ImplementationPath}" _actual_status _actual_reasons)
    set(_expected_reasons ${ARGN})

    if(NOT _actual_status STREQUAL ExpectedStatus)
        message(FATAL_ERROR
            "Traffic gate self-test ${CaseName}: expected ${ExpectedStatus}, got ${_actual_status}")
    endif()
    list(SORT _actual_reasons)
    list(SORT _expected_reasons)
    if(NOT "${_actual_reasons}" STREQUAL "${_expected_reasons}")
        message(FATAL_ERROR
            "Traffic gate self-test ${CaseName}: expected reasons [${_expected_reasons}], "
            "got [${_actual_reasons}]")
    endif()

    if("${_actual_reasons}" STREQUAL "")
        set(_reason_text "<none>")
    else()
        set(_reason_text "${_actual_reasons}")
    endif()
    message(STATUS "PASS [${CaseName}] status=${_actual_status} reasons=${_reason_text}")
endfunction()

execute_process(
    COMMAND "${CMAKE_COMMAND}"
        -P "${CMAKE_CURRENT_LIST_DIR}/Traffic.cmake"
    RESULT_VARIABLE _direct_pass_result
    OUTPUT_VARIABLE _direct_pass_output
    ERROR_VARIABLE _direct_pass_error)
if(NOT _direct_pass_result EQUAL 0)
    message(FATAL_ERROR
        "Default direct module invocation must accept real Statistics: "
        "${_direct_pass_output}${_direct_pass_error}")
endif()
message(STATUS "PASS [DirectModuleDefaultRealStatistics]")

execute_process(
    COMMAND "${CMAKE_COMMAND}"
        "-DPRISM_TRAFFIC_HEADER=${_fixtures}/Valid.h.txt"
        "-DPRISM_TRAFFIC_IMPLEMENTATION=${_fixtures}/NoBound.c.txt"
        -P "${CMAKE_CURRENT_LIST_DIR}/Traffic.cmake"
    RESULT_VARIABLE _direct_fail_result
    OUTPUT_VARIABLE _direct_fail_output
    ERROR_VARIABLE _direct_fail_error)
if(_direct_fail_result EQUAL 0)
    message(FATAL_ERROR "Direct module invocation must reject missing bounded_push")
endif()
message(STATUS "PASS [DirectModuleMissingBoundedPush]")

PrismExpectTrafficResult("RealStatistics" PASS
    "${_real_header}" "${_real_implementation}")
PrismExpectTrafficResult("MissingEventCapacity" FAIL
    "${_fixtures}/NoEvent.h.txt" "${_fixtures}/Valid.c.txt" EventCapacity)
PrismExpectTrafficResult("MissingTerminalCapacity" FAIL
    "${_fixtures}/NoTerm.h.txt"
    "${_fixtures}/Valid.c.txt" TerminalCapacity)
PrismExpectTrafficResult("MissingCapacitySum" FAIL
    "${_fixtures}/NoSum.h.txt" "${_fixtures}/Valid.c.txt" QueueCapacitySum)
PrismExpectTrafficResult("MissingBoundedPush" FAIL
    "${_fixtures}/Valid.h.txt" "${_fixtures}/NoBound.c.txt" BoundedPush)
PrismExpectTrafficResult("CommentFalsePositive" FAIL
    "${_fixtures}/CommentFP.h.txt" "${_fixtures}/Valid.c.txt"
    ForbiddenTrafficShape)
PrismExpectTrafficResult("StringFalseNegative" PASS
    "${_fixtures}/StringFN.h.txt" "${_fixtures}/StringFN.c.txt")
PrismExpectTrafficResult("SlashSlashTruncation" FAIL
    "${_fixtures}/SlashCut.h.txt" "${_fixtures}/Valid.c.txt" EventCapacity)
PrismExpectTrafficResult("AliasUnsupported" FAIL
    "${_fixtures}/AliasBad.h.txt" "${_fixtures}/Valid.c.txt"
    EventCapacity TerminalCapacity)
PrismExpectTrafficResult("BraceInitUnsupported" FAIL
    "${_fixtures}/BraceBad.h.txt" "${_fixtures}/Valid.c.txt"
    EventCapacity TerminalCapacity)
PrismExpectTrafficResult("ImplementationLockBlindSpot" PASS
    "${_fixtures}/Valid.h.txt" "${_fixtures}/ImplLock.c.txt")

message(STATUS "Prism traffic boundary self-test passed: lexical behavior baseline")
