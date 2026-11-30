# trusttunnel 子模块
AddPrismTest(Datagram/Session.cpp TrusttunnelDgramSession)
target_link_libraries(TrusttunnelDgramSession PRIVATE
    PrismFoundation PrismIoContracts PrismTransport PrismProtocolTrusttunnel)

AddPrismTest(Datagram/EndTest.cpp TrustTunnelDgramEndTest)
target_link_libraries(TrustTunnelDgramEndTest PRIVATE
    PrismFoundation PrismIoContracts PrismTransport PrismProtocolTrusttunnel)

AddPrismTest(Codec/Deep.cpp TrusttunnelCodecDeep)
target_link_libraries(TrusttunnelCodecDeep PRIVATE PrismProtocolTrusttunnel)

AddPrismTest(Datagram/BasicAuthTest.cpp TrusttunnelBasicAuthTest)
target_link_libraries(TrusttunnelBasicAuthTest PRIVATE PrismProtocolTrusttunnel)

AddPrismTest(Datagram/Http2Transport.cpp TrusttunnelHttp2Transport)
target_sources(TrusttunnelHttp2Transport PRIVATE Datagram/DirectReceiveTest.cpp)
target_include_directories(TrusttunnelHttp2Transport PRIVATE ${PROJECT_SOURCE_DIR}/Src)
target_link_libraries(TrusttunnelHttp2Transport PRIVATE
    PrismFoundation PrismAccount PrismIoContracts PrismIngressContract PrismTransport
    PrismProtocolHttp PrismProtocolHttp2 PrismProtocolShadowsocks2022 PrismProtocolSocks5 PrismRuntime
    PrismProtocolTrusttunnel OpenSSL::SSL OpenSSL::Crypto)
AddPrismTest(Datagram/ReadTest.cpp TrustTunnelReadTest)
target_include_directories(TrustTunnelReadTest PRIVATE ${PROJECT_SOURCE_DIR}/Src)
target_link_libraries(TrustTunnelReadTest PRIVATE
    PrismFoundation PrismIoContracts PrismTransport PrismProtocolHttp2 PrismProtocolTrusttunnel)
AddPrismTest(Datagram/DataWriterTest.cpp TrusttunnelHttp2DataWriter)
target_include_directories(TrusttunnelHttp2DataWriter PRIVATE ${PROJECT_SOURCE_DIR}/Src)
target_link_libraries(TrusttunnelHttp2DataWriter PRIVATE
    PrismFoundation PrismIoContracts PrismTransport PrismProtocolHttp2 PrismProtocolTrusttunnel)
AddPrismTest(Datagram/IngressTest.cpp TrustTunnelIngressTest)
target_include_directories(TrustTunnelIngressTest PRIVATE ${PROJECT_SOURCE_DIR}/Src)
target_sources(TrustTunnelIngressTest PRIVATE Datagram/HalfCloseTest.cpp)
target_link_libraries(TrustTunnelIngressTest PRIVATE
    PrismFoundation PrismAccount PrismIngressContract PrismIoContracts PrismTransport PrismProtocolHttp2
    PrismProtocolHttp PrismProtocolShadowsocks2022 PrismProtocolSocks5 PrismRuntime
    PrismProtocolTrusttunnel
    OpenSSL::SSL OpenSSL::Crypto)

if(PRISM_ENABLE_BENCHMARK)
    AddPrismPerfTest(Datagram/T414SubmitBlockPerf.cpp TrusttunnelSubmitBlockPerf)
    target_sources(TrusttunnelSubmitBlockPerf PRIVATE Datagram/T414SubmitBlockPerfSupport.hpp)
    target_include_directories(TrusttunnelSubmitBlockPerf PRIVATE ${PROJECT_SOURCE_DIR}/Src)
    target_link_libraries(TrusttunnelSubmitBlockPerf PRIVATE
        PrismFoundation PrismAccount PrismIngressContract PrismIoContracts PrismTransport
        PrismNet PrismProtocolHttp2 PrismProtocolHttp PrismProtocolShadowsocks2022
        PrismProtocolSocks5 PrismRuntime PrismProtocolTrusttunnel
        OpenSSL::SSL OpenSSL::Crypto)
    if(WIN32)
        target_link_libraries(TrusttunnelSubmitBlockPerf PRIVATE psapi)
    endif()
    set_property(TARGET TrusttunnelSubmitBlockPerf PROPERTY PRISM_TEST_PURPOSE "ProtocolPerformance")
endif()
