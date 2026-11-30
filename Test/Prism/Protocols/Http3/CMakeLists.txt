# http3 子模块测试
AddPrismTest(Core/HttpQuicCoverage.cpp)
target_link_libraries(HttpQuicCoverage PRIVATE
    PrismFoundation PrismProtocolHttp3Core PrismProtocolHttp3)
AddPrismTest(Codec/QpackEncodeOut.cpp)
target_link_libraries(QpackEncodeOut PRIVATE PrismFoundation PrismProtocolHttp3Core)
AddPrismTest(Codec/QpackInteropTest.cpp)
target_link_libraries(QpackInteropTest PRIVATE PrismFoundation PrismProtocolHttp3Core)
AddPrismTest(Connection/NativeHttp3Session.cpp)
target_link_libraries(NativeHttp3Session PRIVATE PrismFoundation PrismIoContracts PrismLifecycle
    PrismProtocolHttp3 PrismProtocolQuic PrismProtocolQuicNative)
AddPrismTest(Connection/ReadLoopTest.cpp NativeHttp3ReadLoopTest)
target_include_directories(NativeHttp3ReadLoopTest PRIVATE
    ${PROJECT_SOURCE_DIR}/Src
    "${nghttp3_SOURCE_DIR}/lib/includes")
target_link_libraries(NativeHttp3ReadLoopTest PRIVATE PrismFoundation PrismIoContracts PrismLifecycle
    PrismProtocolHttp3 PrismProtocolQuic PrismProtocolQuicNative)
AddPrismTest(Connection/HeaderContractTest.cpp SessionHeaderContractTest)
target_include_directories(SessionHeaderContractTest PRIVATE
    ${PROJECT_SOURCE_DIR}/Src
    "${nghttp3_SOURCE_DIR}/lib/includes")
target_link_libraries(SessionHeaderContractTest PRIVATE PrismFoundation PrismProtocolHttp3)
AddPrismTest(Codec/QpackFuzzTest.cpp Http3QpackFuzzTest)
target_link_libraries(Http3QpackFuzzTest PRIVATE PrismProtocolHttp3Core PrismProtocolHttpCompression)

if(PRISM_ENABLE_BENCHMARK)
    AddPrismPerfTest(Performance/Http3RequestPerf.cpp Http3RequestPerf)
    target_sources(Http3RequestPerf PRIVATE
        ../Quic/Core/LoopbackSupport.hpp
        Performance/Http3BenchmarkSupport.hpp)
    target_include_directories(Http3RequestPerf PRIVATE
        ${PROJECT_SOURCE_DIR}/Src
        "${nghttp3_SOURCE_DIR}/lib/includes")
    target_link_libraries(Http3RequestPerf PRIVATE
        PrismFoundation PrismIngressContract PrismTransport PrismProtocolHttp3
        PrismProtocolQuic PrismProtocolQuicNative PrismTestSupport
        OpenSSL::SSL OpenSSL::Crypto Threads::Threads)
endif()
