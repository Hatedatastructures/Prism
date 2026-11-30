AddPrismTest(ShutdownTest.cpp AnytlsShutdownTest)
target_link_libraries(AnytlsShutdownTest PRIVATE
    PrismFoundation PrismProtocolAnytls PrismRuntime PrismTransport)

AddPrismTest(AdmissionOwnerTest.cpp AnytlsAdmissionOwnerTest)
target_link_libraries(AnytlsAdmissionOwnerTest PRIVATE
    PrismAccount
    PrismFoundation
    PrismIngressModel
    PrismIngressContract
    PrismRuntime
    PrismStreamContract
    PrismNet
    PrismProtocolMux
    PrismProtocolAnytls
    PrismProtocolHttp
    PrismProtocolShadowsocks2022
    PrismProtocolSocks5
    PrismTransport)

if(PRISM_ENABLE_BENCHMARK)
    add_executable(AnytlsFrameSustainedBench T158FrameSustainedBench.cpp)
    target_sources(AnytlsFrameSustainedBench PRIVATE
        ${CMAKE_SOURCE_DIR}/Test/TestSupport/Runner/PrismGtestMain.cpp)
    target_include_directories(AnytlsFrameSustainedBench BEFORE PRIVATE
        ${CMAKE_SOURCE_DIR}
        ${CMAKE_SOURCE_DIR}/Test
        ${CMAKE_CURRENT_SOURCE_DIR}
        ${CMAKE_SOURCE_DIR}/Src
        ${CMAKE_SOURCE_DIR}/Include)
    target_link_libraries(AnytlsFrameSustainedBench PRIVATE
        GTest::gtest
        PrismFoundation
        PrismLifecycle
        PrismTransport
        PrismProtocolAnytls)
    if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
        target_compile_options(AnytlsFrameSustainedBench PRIVATE -g1 -Os)
    endif()
    if(MINGW)
        target_compile_options(AnytlsFrameSustainedBench PRIVATE
            -Wa,-mbig-obj
            -fno-keep-inline-dllexport)
        set_target_properties(AnytlsFrameSustainedBench PROPERTIES
            ENABLE_EXPORTS OFF
            CROSSCOMPILING_EMULATOR ""
            RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/tests")
    endif()
    set_property(TARGET AnytlsFrameSustainedBench PROPERTY
        PRISM_TEST_PURPOSE "ProtocolPerformance")
endif()
