include(CMake/Targets.cmake)
include(CMake/Boundary.cmake)
include(CMake/Sqlite.cmake)

add_subdirectory(Infra)
add_subdirectory(Telemetry)
add_subdirectory(Contracts)
add_subdirectory(Network)
add_subdirectory(Protocols)
add_subdirectory(Account)
add_subdirectory(Runtime)
add_subdirectory(Application)

add_executable(Prism Application/PrismMain.cpp Application/FastAllocator.cpp)
if(WIN32 AND NOT PRISM_ENABLE_ASAN)
    target_sources(Prism PRIVATE Application/Prism.rc)
    set_property(SOURCE Application/Prism.rc APPEND PROPERTY OBJECT_DEPENDS
        "${CMAKE_CURRENT_SOURCE_DIR}/Application/Prism.manifest")
endif()
if(MINGW AND NOT PRISM_ENABLE_ASAN)
    set(_PrismMingwRuntimeOptions -static-libgcc -static-libstdc++)
    target_link_options(Prism PRIVATE ${_PrismMingwRuntimeOptions})

    function(CheckPrismMingwImports)
        include(CheckCXXSourceCompiles)
        include(CMakePushCheckState)
        cmake_push_check_state(RESET)
        set(CMAKE_TRY_COMPILE_TARGET_TYPE EXECUTABLE)
        set(CMAKE_REQUIRED_LINK_OPTIONS ${_PrismMingwRuntimeOptions})
        foreach(_PrismWideCall IN ITEMS btowc wctob)
            string(TOUPPER "${_PrismWideCall}" _PrismWideCallUpper)
            # 同一路径的 MinGW runtime 就地更新后也重新探测。
            unset(PRISM_MINGW_HAS_${_PrismWideCallUpper}_IMPORT CACHE)
            check_cxx_source_compiles("
                #include <cwchar>
                extern \"C\" decltype(&std::${_PrismWideCall}) __imp_${_PrismWideCall};
                int main() { return __imp_${_PrismWideCall}(0); }
            " PRISM_MINGW_HAS_${_PrismWideCallUpper}_IMPORT)
            if(NOT PRISM_MINGW_HAS_${_PrismWideCallUpper}_IMPORT)
                target_compile_definitions(Prism PRIVATE PRISM_MINGW_DEFINE_${_PrismWideCallUpper}_IMPORT)
            endif()
        endforeach()
        cmake_pop_check_state()
    endfunction()
    CheckPrismMingwImports()
endif()
target_include_directories(Prism PRIVATE
    "${PROJECT_SOURCE_DIR}/Include"
    "${PROJECT_SOURCE_DIR}/Src")
set(_PrismRuntimeDirectory "${CMAKE_BINARY_DIR}/src")
if(APPLE)
    # macOS 的大小写不敏感卷会让 src/Prism 与 Src/Prism 构建目录重名。
    set(_PrismRuntimeDirectory "${CMAKE_BINARY_DIR}/bin")
endif()
set_target_properties(Prism PROPERTIES
    OUTPUT_NAME "Prism"
    RUNTIME_OUTPUT_DIRECTORY "${_PrismRuntimeDirectory}")
foreach(_PrismConfiguration IN ITEMS Debug Release RelWithDebInfo MinSizeRel)
    string(TOUPPER "${_PrismConfiguration}" _PrismConfigurationUpper)
    set_target_properties(Prism PROPERTIES
        RUNTIME_OUTPUT_DIRECTORY_${_PrismConfigurationUpper} "${_PrismRuntimeDirectory}")
endforeach()
add_custom_command(TARGET Prism POST_BUILD
    COMMAND "${CMAKE_COMMAND}" -E copy_if_different
        "${PROJECT_SOURCE_DIR}/Include/Prism/Application/Configuration/Prism.json"
        "$<TARGET_FILE_DIR:Prism>/Prism.json"
    VERBATIM)

include(CMake/PrismLinks.cmake)
include(CMake/PrismWeb.cmake)

CollectPrismDirectoryTargets("${CMAKE_CURRENT_SOURCE_DIR}" _PrismProductionTargets)
foreach(_PrismTarget IN LISTS _PrismProductionTargets)
    if(_PrismTarget MATCHES "^Prism" AND NOT _PrismTarget STREQUAL "PrismSqlite")
        AssertPrismTargetSources(${_PrismTarget})
        AssertPrismTargetIncludes(${_PrismTarget})
    endif()
endforeach()
AssertPrismTargetGraph()
AssertPrismStandaloneClosure(Prism)
AssertPrismDiagnoseBackendBoundary()
