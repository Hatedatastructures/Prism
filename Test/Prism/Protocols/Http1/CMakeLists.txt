# http 子模块测试
AddPrismTest(Admission/BasicAuthTest.cpp Http11BasicAuthTest)
target_include_directories(Http11BasicAuthTest PRIVATE "${PROJECT_SOURCE_DIR}/Src")
target_link_libraries(Http11BasicAuthTest PRIVATE PrismAccount PrismRuntime PrismProtocolHttp
    PrismProtocolShadowsocks2022 PrismProtocolSocks5)
AddPrismTest(Connection/ConnectTest.cpp Http11ConnectTest)
target_sources(Http11ConnectTest PRIVATE Connection/ConnectParsingTest.cpp)
target_link_libraries(Http11ConnectTest PRIVATE PrismFoundation PrismAccount PrismTransport PrismNet
    PrismProtocolHttp PrismProtocolShadowsocks2022 PrismProtocolSocks5 PrismRuntime)
AddPrismTest(Core/ForwardRequestTest.cpp Http11ForwardRequestTest)
target_sources(Http11ForwardRequestTest PRIVATE Core/RequestFramingTest.cpp)
target_sources(Http11ForwardRequestTest PRIVATE Core/IoResultOrderingTest.cpp)
target_link_libraries(Http11ForwardRequestTest PRIVATE PrismFoundation PrismAccount PrismTransport PrismNet PrismProtocolHttp)
AddPrismTest(Connection/ConnectResponseTest.cpp Http11ForwardResponseTest)
target_link_libraries(Http11ForwardResponseTest PRIVATE PrismFoundation PrismAccount PrismTransport PrismNet
    PrismProtocolHttp PrismProtocolShadowsocks2022 PrismProtocolSocks5 PrismRuntime)
AddPrismTest(Connection/ResponseFramingTest.cpp HttpForwardResponseTest)
target_link_libraries(HttpForwardResponseTest PRIVATE PrismFoundation PrismTransport PrismNet PrismProtocolHttp)
AddPrismTest(Core/ForwardSecurityTest.cpp HttpForwardSecurityTest)
target_link_libraries(HttpForwardSecurityTest PRIVATE PrismFoundation PrismAccount PrismTransport PrismNet
    PrismRuntime PrismComposition PrismProtocolHttp PrismProtocolShadowsocks2022 PrismProtocolSocks5)

if(PRISM_ENABLE_BENCHMARK)
    AddPrismPerfTest(Performance/ChunkedForwardPerf.cpp Http1ChunkedForwardPerf)
    target_include_directories(Http1ChunkedForwardPerf PRIVATE
        ${PROJECT_SOURCE_DIR}/Src
        ${CMAKE_CURRENT_SOURCE_DIR}/Core)
    target_link_libraries(Http1ChunkedForwardPerf PRIVATE
        PrismFoundation PrismProtocolHttp PrismTestSupport PrismTransport)
endif()

# 同一 owner 的正式职责头与行为场景，复用既有 target。
target_sources(Http11ForwardResponseTest PRIVATE
    Admission/BindingRetireTest.cpp
)
