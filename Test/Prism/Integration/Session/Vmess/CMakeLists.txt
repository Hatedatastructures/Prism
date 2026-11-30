# VMess 经真实 Runtime Session 的 TCP/UDP 纵向场景
AddPrismTest(E2ETest.cpp VMessE2ETest)
target_sources(VMessE2ETest PRIVATE
    DirectRelayTest.cpp
    TrafficTest.cpp
    TcpE2ETestSupport.hpp)
target_link_libraries(VMessE2ETest PRIVATE
    PrismFoundation PrismTransport PrismNet PrismRuntime PrismComposition PrismProtocolAnytls
    PrismProtocolTrojan PrismProtocolVless PrismProtocolVmess PrismTestSupport)
if(PRISM_ENABLE_BENCHMARK)
    add_executable(VMessSustainedPayloadBench
        T147SustainedPayloadBench.cpp)
    target_sources(VMessSustainedPayloadBench PRIVATE
        ${CMAKE_SOURCE_DIR}/Test/TestSupport/Runner/PrismGtestMain.cpp
        TcpE2ETestSupport.hpp)
    target_include_directories(VMessSustainedPayloadBench BEFORE PRIVATE
        ${CMAKE_SOURCE_DIR}
        ${CMAKE_SOURCE_DIR}/Test
        ${CMAKE_CURRENT_SOURCE_DIR}
        ${CMAKE_SOURCE_DIR}/Include)
    target_link_libraries(VMessSustainedPayloadBench PRIVATE
        GTest::gtest
        PrismFoundation
        PrismTransport
        PrismNet
        PrismRuntime
        PrismComposition
        PrismProtocolAnytls
        PrismProtocolTrojan
        PrismProtocolVless
        PrismProtocolVmess
        PrismTestSupport)
    if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
        target_compile_options(VMessSustainedPayloadBench PRIVATE -g1 -Os)
    endif()
    if(MINGW)
        target_compile_options(VMessSustainedPayloadBench PRIVATE
            -Wa,-mbig-obj
            -fno-keep-inline-dllexport)
        set_target_properties(VMessSustainedPayloadBench PROPERTIES
            ENABLE_EXPORTS OFF
            CROSSCOMPILING_EMULATOR ""
            RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/tests")
    endif()
    set_property(TARGET VMessSustainedPayloadBench PROPERTY
        PRISM_TEST_PURPOSE "ProtocolPerformance")
endif()
AddPrismTest(UdpE2ETest.cpp VMessUdpE2ETest)
target_link_libraries(VMessUdpE2ETest PRIVATE
    PrismFoundation PrismTransport PrismNet PrismRuntime PrismComposition PrismDatagramContract
    PrismProtocolAnytls PrismProtocolTrojan PrismProtocolVless PrismProtocolVmess PrismTestSupport)
