# Shadowsocks2022 经真实 Runtime Session 的 TCP 场景
if(PRISM_ENABLE_BENCHMARK)
    add_executable(SS2022SustainedPayloadBench T148SustainedPayloadBench.cpp)
    target_sources(SS2022SustainedPayloadBench PRIVATE
        ${CMAKE_SOURCE_DIR}/Test/TestSupport/Runner/PrismGtestMain.cpp)
    target_include_directories(SS2022SustainedPayloadBench BEFORE PRIVATE
        ${CMAKE_SOURCE_DIR}
        ${CMAKE_SOURCE_DIR}/Test
        ${CMAKE_CURRENT_SOURCE_DIR}
        ${CMAKE_SOURCE_DIR}/Include)
    target_link_libraries(SS2022SustainedPayloadBench PRIVATE
        GTest::gtest
        PrismFoundation
        PrismTransport
        PrismNet
        PrismRuntime
        PrismComposition
        PrismProtocolShadowsocks2022
        PrismTestSupport)
    if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
        target_compile_options(SS2022SustainedPayloadBench PRIVATE -g1 -Os)
    endif()
    if(MINGW)
        target_compile_options(SS2022SustainedPayloadBench PRIVATE
            -Wa,-mbig-obj
            -fno-keep-inline-dllexport)
        set_target_properties(SS2022SustainedPayloadBench PROPERTIES
            ENABLE_EXPORTS OFF
            CROSSCOMPILING_EMULATOR ""
            RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/tests")
    endif()
    set_property(TARGET SS2022SustainedPayloadBench PROPERTY
        PRISM_TEST_PURPOSE "ProtocolPerformance")

    add_executable(Ss2022UdpGatewayBench T159UdpAssociationBench.cpp)
    target_sources(Ss2022UdpGatewayBench PRIVATE
        ${CMAKE_SOURCE_DIR}/Test/TestSupport/Runner/PrismGtestMain.cpp)
    target_include_directories(Ss2022UdpGatewayBench BEFORE PRIVATE
        ${CMAKE_SOURCE_DIR}
        ${CMAKE_SOURCE_DIR}/Test
        ${CMAKE_CURRENT_SOURCE_DIR}
        ${CMAKE_SOURCE_DIR}/Include)
    target_link_libraries(Ss2022UdpGatewayBench PRIVATE
        GTest::gtest
        PrismFoundation
        PrismAccount
        PrismNet
        PrismBoundary
        PrismDatagramContract
        PrismIngressContract
        PrismProtocolHttp
        PrismProtocolSocks5
        PrismRuntime
        PrismProtocolShadowsocks2022)
    if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
        target_compile_options(Ss2022UdpGatewayBench PRIVATE -g1 -Os)
    endif()
    if(MINGW)
        target_compile_options(Ss2022UdpGatewayBench PRIVATE
            -Wa,-mbig-obj
            -fno-keep-inline-dllexport)
        set_target_properties(Ss2022UdpGatewayBench PROPERTIES
            ENABLE_EXPORTS OFF
            CROSSCOMPILING_EMULATOR ""
            RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/tests")
    endif()
    set_property(TARGET Ss2022UdpGatewayBench PROPERTY
        PRISM_TEST_PURPOSE "ProtocolPerformance")
endif()

AddPrismTest(SS2022E2ETest.cpp)
target_link_libraries(SS2022E2ETest PRIVATE
    PrismFoundation PrismTransport PrismNet PrismRuntime PrismComposition
    PrismProtocolAnytls PrismProtocolShadowsocks2022 PrismProtocolTrojan PrismProtocolVless
    PrismProtocolVmess PrismTestSupport)

AddPrismTest(DirectRelayTest.cpp SS2022DirectRelayTest)
target_link_libraries(SS2022DirectRelayTest PRIVATE
    PrismFoundation
    PrismTransport
    PrismNet
    PrismRuntime
    PrismComposition
    PrismProtocolShadowsocks2022
    PrismTestSupport)

AddPrismTest(Ss2022GatewayTest.cpp)
target_sources(Ss2022GatewayTest PRIVATE Ss2022GatewayFixture.hpp)
target_link_libraries(Ss2022GatewayTest PRIVATE
    PrismFoundation
    PrismAccount
    PrismNet
    PrismBoundary
    PrismDatagramContract
    PrismIngressContract
    PrismProtocolHttp
    PrismProtocolSocks5
    PrismRuntime
    PrismProtocolShadowsocks2022)

AddPrismTest(T160UdpPersistentAssociationKillTest.cpp)
target_link_libraries(T160UdpPersistentAssociationKillTest PRIVATE
    PrismFoundation
    PrismNet
    PrismDatagramContract)
