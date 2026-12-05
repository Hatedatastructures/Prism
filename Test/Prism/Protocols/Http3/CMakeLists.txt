# http3 子模块测试
AddPrismTest(Core/QuicCover.cpp HttpQuicCoverage)
target_link_libraries(HttpQuicCoverage PRIVATE
    PrismFoundation PrismProtocolHttp3Core PrismProtocolHttp3)
AddPrismTest(Codec/QpackOut.cpp QpackEncodeOut)
target_link_libraries(QpackEncodeOut PRIVATE PrismFoundation PrismProtocolHttp3Core)
AddPrismTest(Codec/QpackPeer.cpp QpackInteropTest)
target_link_libraries(QpackInteropTest PRIVATE PrismFoundation PrismProtocolHttp3Core)
AddPrismTest(Connection/NativeH3.cpp NativeHttp3Session)
target_link_libraries(NativeHttp3Session PRIVATE PrismFoundation PrismIoContracts PrismLifecycle
    PrismProtocolHttp3 PrismProtocolQuic PrismProtocolQuicNative)
if((MINGW OR (UNIX AND NOT APPLE)) AND CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
    AddPrismTest(Connection/RandomTest.cpp Http3RandomLifecycleTest)
    target_include_directories(Http3RandomLifecycleTest PRIVATE
        ${PROJECT_SOURCE_DIR}/Src "${nghttp3_SOURCE_DIR}/lib/includes")
    target_compile_definitions(Http3RandomLifecycleTest PRIVATE NGHTTP3_STATICLIB)
    target_link_libraries(Http3RandomLifecycleTest PRIVATE
        PrismFoundation PrismIoContracts PrismLifecycle PrismProtocolHttp3 PrismProtocolQuic PrismProtocolQuicNative)
    target_link_options(Http3RandomLifecycleTest PRIVATE "-Wl,--wrap=nghttp3_conn_del" "-Wl,--wrap=RAND_bytes")
endif()
AddPrismTest(Connection/ReadLoop.cpp NativeHttp3ReadLoopTest)
target_include_directories(NativeHttp3ReadLoopTest PRIVATE
    ${PROJECT_SOURCE_DIR}/Src
    "${nghttp3_SOURCE_DIR}/lib/includes")
target_link_libraries(NativeHttp3ReadLoopTest PRIVATE PrismFoundation PrismIoContracts PrismLifecycle
    PrismProtocolHttp3 PrismProtocolQuic PrismProtocolQuicNative)
AddPrismTest(Connection/HeaderTest.cpp SessionHeaderContractTest)
target_include_directories(SessionHeaderContractTest PRIVATE
    ${PROJECT_SOURCE_DIR}/Src
    "${nghttp3_SOURCE_DIR}/lib/includes")
target_link_libraries(SessionHeaderContractTest PRIVATE PrismFoundation PrismProtocolHttp3)
AddPrismTest(Codec/QpackFuzz.cpp Http3QpackFuzzTest)
target_link_libraries(Http3QpackFuzzTest PRIVATE PrismProtocolHttp3Core PrismProtocolHttpCompression)

set(_http3_loopback_sources
    Connection/Loopback.hpp
    ../Quic/Core/LoopHelp.hpp)
set(_http3_loopback_libraries
    PrismFoundation PrismIngressContract PrismTransport PrismProtocolHttp3
    PrismProtocolQuic PrismProtocolQuicNative PrismTestSupport
    OpenSSL::SSL OpenSSL::Crypto Threads::Threads)

AddPrismTest(Connection/ReuseTest.cpp Http3RequestLifecycleTest 120)
target_sources(Http3RequestLifecycleTest PRIVATE ${_http3_loopback_sources})
target_include_directories(Http3RequestLifecycleTest PRIVATE
    ${PROJECT_SOURCE_DIR}/Src
    "${nghttp3_SOURCE_DIR}/lib/includes")
target_link_libraries(Http3RequestLifecycleTest PRIVATE ${_http3_loopback_libraries})

if(PRISM_ENABLE_BENCHMARK)
    AddPrismPerfTest(../../../Performance/Protocol/Http3/H3Req.cpp Http3RequestPerf)
    target_sources(Http3RequestPerf PRIVATE
        ${_http3_loopback_sources}
        ../../../Performance/Protocol/Http3/H3Bench.hpp)
    target_include_directories(Http3RequestPerf PRIVATE
        ${PROJECT_SOURCE_DIR}/Src
        "${nghttp3_SOURCE_DIR}/lib/includes")
    target_link_libraries(Http3RequestPerf PRIVATE ${_http3_loopback_libraries})
endif()

target_sources(NativeHttp3ReadLoopTest PRIVATE Connection/ReadAccess.hpp)
