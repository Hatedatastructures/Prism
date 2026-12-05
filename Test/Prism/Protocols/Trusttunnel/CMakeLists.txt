# trusttunnel 子模块
AddPrismTest(Datagram/Session.cpp TrusttunnelDgramSession)
target_link_libraries(TrusttunnelDgramSession PRIVATE
    PrismFoundation PrismIoContracts PrismTransport PrismProtocolTrusttunnel)

AddPrismTest(Datagram/EndTest.cpp TrustTunnelDgramEndTest)
target_link_libraries(TrustTunnelDgramEndTest PRIVATE
    PrismFoundation PrismIoContracts PrismTransport PrismProtocolTrusttunnel)

AddPrismTest(Codec/Deep.cpp TrusttunnelCodecDeep)
target_link_libraries(TrusttunnelCodecDeep PRIVATE PrismProtocolTrusttunnel)

AddPrismTest(Datagram/BasicAuth.cpp TrusttunnelBasicAuthTest)
target_link_libraries(TrusttunnelBasicAuthTest PRIVATE PrismProtocolTrusttunnel)

AddPrismTest(Datagram/H2Trans.cpp TrusttunnelHttp2Transport)
target_sources(TrusttunnelHttp2Transport PRIVATE
    Datagram/DirectRecv.cpp Datagram/WriteFail.cpp
    Datagram/DgramHelp.hpp Datagram/DgramKit.hpp Datagram/TlsHelp.hpp)
target_include_directories(TrusttunnelHttp2Transport PRIVATE ${PROJECT_SOURCE_DIR}/Src)
target_link_libraries(TrusttunnelHttp2Transport PRIVATE
    PrismFoundation PrismAccount PrismIoContracts PrismIngressContract PrismTransport
    PrismProtocolHttp PrismProtocolHttp2 PrismProtocolShadowsocks2022 PrismProtocolSocks5 PrismRuntime
    PrismProtocolTrusttunnel OpenSSL::SSL OpenSSL::Crypto)
AddPrismTest(Datagram/ReadTest.cpp TrustTunnelReadTest)
target_include_directories(TrustTunnelReadTest PRIVATE ${PROJECT_SOURCE_DIR}/Src)
target_link_libraries(TrustTunnelReadTest PRIVATE
    PrismFoundation PrismIoContracts PrismTransport PrismProtocolHttp2 PrismProtocolTrusttunnel)
AddPrismTest(Datagram/DataWrite.cpp TrusttunnelHttp2DataWriter)
target_include_directories(TrusttunnelHttp2DataWriter PRIVATE ${PROJECT_SOURCE_DIR}/Src)
target_link_libraries(TrusttunnelHttp2DataWriter PRIVATE
    PrismFoundation PrismIoContracts PrismTransport PrismProtocolHttp2 PrismProtocolTrusttunnel)
AddPrismTest(Datagram/Ingress.cpp TrustTunnelIngressTest)
target_include_directories(TrustTunnelIngressTest PRIVATE ${PROJECT_SOURCE_DIR}/Src)
target_sources(TrustTunnelIngressTest PRIVATE Datagram/HalfClose.cpp
    Datagram/DgramHelp.hpp Datagram/DgramKit.hpp Datagram/TlsHelp.hpp)
target_link_libraries(TrustTunnelIngressTest PRIVATE
    PrismFoundation PrismAccount PrismIngressContract PrismIoContracts PrismTransport PrismProtocolHttp2
    PrismProtocolHttp PrismProtocolShadowsocks2022 PrismProtocolSocks5 PrismRuntime
    PrismProtocolTrusttunnel
    OpenSSL::SSL OpenSSL::Crypto)
