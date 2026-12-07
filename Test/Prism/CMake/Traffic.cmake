include_guard(GLOBAL)

# 评估 Statistics 的有界 traffic owner 源码契约。
function(PrismEvaluateTrafficBoundary HeaderPath ImplementationPath OutStatus OutReasons)
    file(READ "${HeaderPath}" _header)
    file(READ "${ImplementationPath}" _implementation)
    set(_reasons)

    string(CONCAT _forbidden_pattern
        "class (IdentityTraffic|PerWorkerTraffic)"
        "|unordered_map<.*string|std::mutex|lock_guard|scoped_lock|unique_lock")
    string(CONCAT _event_capacity_pattern
        "static[ \t\r\n]+constexpr[ \t\r\n]+std::size_t[ \t\r\n]+EventCapacity"
        "[ \t\r\n]*=[ \t\r\n]*768[ \t\r\n]*;")
    string(CONCAT _terminal_capacity_pattern
        "static[ \t\r\n]+constexpr[ \t\r\n]+std::size_t[ \t\r\n]+TerminalCapacity"
        "[ \t\r\n]*=[ \t\r\n]*256[ \t\r\n]*;")
    string(CONCAT _queue_pattern
        "boost::lockfree::queue<[ \t\r\n]*Prism::Foundation::TrafficEvent[ \t\r\n]*,"
        "[ \t\r\n]*boost::lockfree::capacity<[ \t\r\n]*EventCapacity[ \t\r\n]*[+]"
        "[ \t\r\n]*TerminalCapacity[ \t\r\n]*>[ \t\r\n]*>[ \t\r\n]*Events[ \t\r\n]*;")
    string(CONCAT _bounded_push_pattern
        "Queue[.]Events[.]bounded_push[(][ \t\r\n]*Event[ \t\r\n]*[)]")

    if(_header MATCHES "${_forbidden_pattern}")
        list(APPEND _reasons ForbiddenTrafficShape)
        set(${OutStatus} FAIL PARENT_SCOPE)
        set(${OutReasons} "${_reasons}" PARENT_SCOPE)
        return()
    endif()

    string(REGEX REPLACE "/\\*([^*]|\\*+[^*/])*\\*+/" "" _header_code "${_header}")
    string(REGEX REPLACE "//[^\r\n]*" "" _header_code "${_header_code}")
    string(REGEX REPLACE "/\\*([^*]|\\*+[^*/])*\\*+/" "" _implementation_code
        "${_implementation}")
    string(REGEX REPLACE "//[^\r\n]*" "" _implementation_code
        "${_implementation_code}")

    if(NOT _header_code MATCHES "${_event_capacity_pattern}")
        list(APPEND _reasons EventCapacity)
    endif()
    if(NOT _header_code MATCHES "${_terminal_capacity_pattern}")
        list(APPEND _reasons TerminalCapacity)
    endif()
    if(NOT _header_code MATCHES "${_queue_pattern}")
        list(APPEND _reasons QueueCapacitySum)
    endif()
    if(NOT _implementation_code MATCHES "${_bounded_push_pattern}")
        list(APPEND _reasons BoundedPush)
    endif()

    if(_reasons)
        set(${OutStatus} FAIL PARENT_SCOPE)
    else()
        set(${OutStatus} PASS PARENT_SCOPE)
    endif()
    set(${OutReasons} "${_reasons}" PARENT_SCOPE)
endfunction()

# 对真实或 fixture source 执行 traffic boundary 断言。
function(PrismAssertTrafficBoundary HeaderPath ImplementationPath)
    PrismEvaluateTrafficBoundary("${HeaderPath}" "${ImplementationPath}" _status _reasons)
    if(NOT _status STREQUAL "PASS")
        message(FATAL_ERROR
            "Prism traffic boundary check failed [${_reasons}]: ${HeaderPath}; ${ImplementationPath}")
    endif()
    message(STATUS "Prism traffic boundary check passed: bounded numeric traffic observations")
endfunction()

if(DEFINED CMAKE_SCRIPT_MODE_FILE AND
   "${CMAKE_CURRENT_LIST_FILE}" STREQUAL "${CMAKE_SCRIPT_MODE_FILE}")
    if(NOT DEFINED PRISM_TRAFFIC_HEADER AND NOT DEFINED PRISM_TRAFFIC_IMPLEMENTATION)
        get_filename_component(_repository_root "${CMAKE_CURRENT_LIST_DIR}/../../.." ABSOLUTE)
        set(PRISM_TRAFFIC_HEADER "${_repository_root}/Include/Prism/Runtime/Network/TrafficCounter.hpp")
        set(PRISM_TRAFFIC_IMPLEMENTATION "${_repository_root}/Src/Prism/Runtime/TrafficCounter.cpp")
    elseif(NOT DEFINED PRISM_TRAFFIC_HEADER OR NOT DEFINED PRISM_TRAFFIC_IMPLEMENTATION)
        message(FATAL_ERROR
            "Usage: cmake -DPRISM_TRAFFIC_HEADER=<header> "
            "-DPRISM_TRAFFIC_IMPLEMENTATION=<cpp> -P Traffic.cmake")
    endif()
    PrismAssertTrafficBoundary("${PRISM_TRAFFIC_HEADER}" "${PRISM_TRAFFIC_IMPLEMENTATION}")
endif()
