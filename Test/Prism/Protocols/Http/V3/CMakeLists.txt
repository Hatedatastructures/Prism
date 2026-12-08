# http3 子模块性能测试
set(_http3_loopback_sources
    Header/Loopback.hpp
    ../../Quic/EngLoop/LoopHelp.hpp)
set(_http3_loopback_libraries
    PrismFoundation PrismIngressContract PrismTransport PrismProtocolHttp3
    PrismProtocolQuic PrismProtocolQuicNative PrismTestSupport
    OpenSSL::SSL OpenSSL::Crypto Threads::Threads)

if(PRISM_ENABLE_BENCHMARK)
    AddPrismPerfTest(../../../../Performance/Protocol/Http/Http3H3Req.cpp Http3RequestPerf)
    target_sources(Http3RequestPerf PRIVATE
        ${_http3_loopback_sources}
        ${PROJECT_SOURCE_DIR}/Test/TestSupport/Clients/Http3/Calls.cpp
        ${PROJECT_SOURCE_DIR}/Test/TestSupport/Clients/Http3/Life.cpp
        ${PROJECT_SOURCE_DIR}/Test/TestSupport/Clients/Http3/NativeClient.cpp
        ../../../../Performance/Protocol/Http/Http3H3Bench.hpp)
    target_include_directories(Http3RequestPerf PRIVATE
        ${PROJECT_SOURCE_DIR}/Src
        "${nghttp3_SOURCE_DIR}/lib/includes")
    target_link_libraries(Http3RequestPerf PRIVATE ${_http3_loopback_libraries} nghttp3_static)
endif()
