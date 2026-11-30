# SOCKS5 经真实 Runtime Session 的 TCP/UDP 纵向场景
AddPrismTest(TcpE2ETest.cpp Socks5TcpE2ETest)
target_link_libraries(Socks5TcpE2ETest PRIVATE
    PrismFoundation PrismTransport PrismNet PrismRuntime PrismComposition PrismProtocolAnytls
    PrismProtocolTrojan PrismProtocolVless PrismProtocolVmess PrismTestSupport)
AddPrismTest(LongitudinalCoverage.cpp Socks5LongitudinalCoverage)
target_link_libraries(Socks5LongitudinalCoverage PRIVATE
    PrismFoundation PrismTransport PrismNet PrismRuntime PrismComposition PrismProtocolAnytls
    PrismProtocolSocks5 PrismProtocolTrojan PrismProtocolVless PrismProtocolVmess PrismTestSupport)
AddPrismTest(TypedHandoffTest.cpp Socks5TypedHandoffTest)
target_sources(Socks5TypedHandoffTest PRIVATE PlaneTransferTest.cpp)
target_link_libraries(Socks5TypedHandoffTest PRIVATE
    PrismFoundation PrismTransport PrismRuntime PrismComposition PrismAccount PrismIngressContract
    PrismProtocolAnytls PrismProtocolSocks5 PrismProtocolTrojan PrismProtocolVless PrismProtocolVmess
    PrismTestSupport)
AddPrismTest(UdpE2ETest.cpp Socks5UdpE2ETest)
target_link_libraries(Socks5UdpE2ETest PRIVATE
    PrismFoundation PrismTransport PrismNet PrismRuntime PrismComposition PrismDatagramContract
    PrismProtocolAnytls PrismProtocolSocks5 PrismProtocolTrojan PrismProtocolVless PrismProtocolVmess
    PrismTestSupport)
if(PRISM_ENABLE_BENCHMARK)
    add_executable(T359Socks5UdpHolDiagnostic UdpHolTest.cpp)
    target_sources(T359Socks5UdpHolDiagnostic PRIVATE
        ${CMAKE_SOURCE_DIR}/Test/TestSupport/Runner/PrismGtestMain.cpp)
    target_include_directories(T359Socks5UdpHolDiagnostic BEFORE PRIVATE
        ${CMAKE_SOURCE_DIR}
        ${CMAKE_SOURCE_DIR}/Test
        ${CMAKE_CURRENT_SOURCE_DIR}
        ${CMAKE_SOURCE_DIR}/Include)
    target_link_libraries(T359Socks5UdpHolDiagnostic PRIVATE
        GTest::gtest
        PrismFoundation
        PrismTransport
        PrismNet
        PrismRuntime
        PrismComposition
        PrismDatagramContract
        PrismProtocolAnytls
        PrismProtocolSocks5
        PrismProtocolTrojan
        PrismProtocolVless
        PrismProtocolVmess
        PrismTestSupport)
    if(MINGW)
        target_compile_options(T359Socks5UdpHolDiagnostic PRIVATE
            -Wa,-mbig-obj
            -fno-keep-inline-dllexport)
        set_target_properties(T359Socks5UdpHolDiagnostic PROPERTIES
            ENABLE_EXPORTS OFF
            CROSSCOMPILING_EMULATOR ""
            RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/tests")
    endif()
    set_property(TARGET T359Socks5UdpHolDiagnostic PROPERTY
        PRISM_TEST_PURPOSE "ProtocolDiagnostic")

    add_executable(T359Socks5UdpAssociationBench T359Socks5UdpAssociationBench.cpp)
    target_sources(T359Socks5UdpAssociationBench PRIVATE
        ${CMAKE_SOURCE_DIR}/Test/TestSupport/Runner/PrismGtestMain.cpp)
    target_include_directories(T359Socks5UdpAssociationBench BEFORE PRIVATE
        ${CMAKE_SOURCE_DIR}
        ${CMAKE_SOURCE_DIR}/Test
        ${CMAKE_CURRENT_SOURCE_DIR}
        ${CMAKE_SOURCE_DIR}/Include)
    target_link_libraries(T359Socks5UdpAssociationBench PRIVATE
        GTest::gtest
        PrismFoundation
        PrismTransport
        PrismNet
        PrismRuntime
        PrismComposition
        PrismDatagramContract
        PrismProtocolAnytls
        PrismProtocolSocks5
        PrismProtocolTrojan
        PrismProtocolVless
        PrismProtocolVmess
        PrismTestSupport)
    if(MINGW)
        target_compile_options(T359Socks5UdpAssociationBench PRIVATE
            -Wa,-mbig-obj
            -fno-keep-inline-dllexport)
        set_target_properties(T359Socks5UdpAssociationBench PROPERTIES
            ENABLE_EXPORTS OFF
            CROSSCOMPILING_EMULATOR ""
            RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/tests")
    endif()
    set_property(TARGET T359Socks5UdpAssociationBench PROPERTY
        PRISM_TEST_PURPOSE "ProtocolPerformance")
    add_executable(T214Socks5UdpScatterBench T214Socks5UdpScatterBench.cpp)
    target_sources(T214Socks5UdpScatterBench PRIVATE
        ${CMAKE_SOURCE_DIR}/Test/TestSupport/Runner/PrismGtestMain.cpp)
    target_include_directories(T214Socks5UdpScatterBench BEFORE PRIVATE
        ${CMAKE_SOURCE_DIR}
        ${CMAKE_SOURCE_DIR}/Test
        ${CMAKE_CURRENT_SOURCE_DIR}
        ${CMAKE_SOURCE_DIR}/Include)
    target_link_libraries(T214Socks5UdpScatterBench PRIVATE
        GTest::gtest
        PrismFoundation
        PrismTransport
        PrismNet
        PrismRuntime
        PrismComposition
        PrismDatagramContract
        PrismProtocolAnytls
        PrismProtocolSocks5
        PrismProtocolTrojan
        PrismProtocolVless
        PrismProtocolVmess
        PrismTestSupport)
    if(MINGW)
        target_compile_options(T214Socks5UdpScatterBench PRIVATE
            -Wa,-mbig-obj
            -fno-keep-inline-dllexport)
        set_target_properties(T214Socks5UdpScatterBench PROPERTIES
            ENABLE_EXPORTS OFF
            CROSSCOMPILING_EMULATOR ""
            RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/tests")
    endif()
    set_property(TARGET T214Socks5UdpScatterBench PROPERTY
        PRISM_TEST_PURPOSE "ProtocolPerformance")
endif()
