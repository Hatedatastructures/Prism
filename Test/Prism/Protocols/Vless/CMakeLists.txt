# vless 子模块测试
if(PRISM_ENABLE_BENCHMARK)
    AddPrismPerfTest(../../../Performance/Protocol/Vless/ClientSrv.cpp VlessClientServerPerf)
    target_link_libraries(VlessClientServerPerf PRIVATE PrismFoundation PrismIoContracts PrismTransport PrismProtocolVless)
endif()
AddPrismTest(Connection/Errors.cpp VlessConnErrorMatrix)
target_link_libraries(VlessConnErrorMatrix PRIVATE PrismFoundation PrismIoContracts PrismTransport PrismProtocolVless)
AddPrismTest(Connection/TermRdTest.cpp VlessConnTerminalReadTest)
target_link_libraries(VlessConnTerminalReadTest PRIVATE
    PrismAccount
    PrismFoundation
    PrismIoContracts
    PrismTransport
    PrismProtocolVless)
target_sources(VlessConnTerminalReadTest PRIVATE Connection/RelayTest.cpp)
AddPrismTest(Datagram/UdpEndTest.cpp VlessUdpTunnelTerminalTest)
target_link_libraries(VlessUdpTunnelTerminalTest PRIVATE
    PrismAccount
    PrismFoundation
    PrismIoContracts
    PrismTransport
    PrismProtocolVless)
AddPrismTest(Connection/HsTimeTest.cpp VlessHandshakeTimeoutTest)
target_link_libraries(VlessHandshakeTimeoutTest PRIVATE PrismFoundation PrismTransport PrismProtocolVless PrismIngressContract)
target_sources(VlessHandshakeTimeoutTest PRIVATE Connection/SessHelp.hpp)
AddPrismTest(Connection/Session.cpp VlessConnSession)
target_link_libraries(VlessConnSession PRIVATE
    PrismAccount
    PrismFoundation
    PrismDatagramContract
    PrismTransport
    PrismComposition
    PrismIngressContract
    PrismStreamContract
    PrismRuntime
    PrismProtocolHttp
    PrismProtocolShadowsocks2022
    PrismProtocolSocks5
    PrismProtocolTrojan
    PrismProtocolVmess
    PrismProtocolVless)
target_sources(VlessConnSession PRIVATE Connection/SessHelp.hpp)
AddPrismTest(Datagram/Session.cpp VlessDgramSession)
target_link_libraries(VlessDgramSession PRIVATE PrismFoundation PrismTransport PrismProtocolVless PrismIngressContract)
target_sources(VlessDgramSession PRIVATE Connection/SessHelp.hpp)
AddPrismTest(Datagram/ErrorTest.cpp VlessDatagramErrorTest)
target_link_libraries(VlessDatagramErrorTest PRIVATE
    PrismFoundation
    PrismNet
    PrismDatagramContract
    PrismTransport
    PrismProtocolVless
    PrismIngressContract)
target_compile_options(VlessDatagramErrorTest PRIVATE -O0 -fno-inline)
AddPrismTest(Codec/FuzzTest.cpp VlessCodecFuzzTest)
target_link_libraries(VlessCodecFuzzTest PRIVATE PrismFoundation PrismProtocolVless)
AddPrismTest(Codec/DeepTest.cpp VlessCodecDeepTest)
target_link_libraries(VlessCodecDeepTest PRIVATE PrismFoundation PrismProtocolVless)
target_compile_options(VlessCodecDeepTest PRIVATE -O0 -fno-inline)
AddPrismTest(Codec/GoldenTest.cpp VlessGoldenVectorTest)
target_link_libraries(VlessGoldenVectorTest PRIVATE PrismFoundation PrismProtocolVless)
AddPrismTest(Codec/ParserTest.cpp VlessParserTest)
target_link_libraries(VlessParserTest PRIVATE PrismFoundation PrismProtocolVless)

AddPrismTest(Datagram/XudpTest.cpp VlessXudpTest)
target_sources(VlessXudpTest PRIVATE Datagram/NatWrTest.cpp Datagram/BufRdTest.cpp
    Datagram/BatchTest.cpp Datagram/SendTest.cpp Datagram/FaultTest.cpp Datagram/XudpIo.hpp)
target_include_directories(VlessXudpTest PRIVATE "${PROJECT_SOURCE_DIR}/Src")
target_link_libraries(VlessXudpTest PRIVATE PrismFoundation PrismTransport PrismNet PrismRuntime
    PrismLifecycle PrismNetworkModel PrismProtocolVless)
AddPrismTest(Datagram/OwnerTest.cpp XudpSessionOwnerTest)
target_sources(XudpSessionOwnerTest PRIVATE Datagram/ExpiryTest.cpp Datagram/LifeTest.cpp Datagram/XudpFix.hpp)
target_include_directories(XudpSessionOwnerTest PRIVATE "${PROJECT_SOURCE_DIR}/Src")
target_link_libraries(XudpSessionOwnerTest PRIVATE
    PrismAccount
    PrismFoundation
    PrismLifecycle
    PrismNet
    PrismNetworkModel
    PrismTransport
    PrismDatagramContract
    PrismIngressContract
    PrismStreamContract
    PrismComposition
    PrismRuntime
    PrismProtocolHttp
    PrismProtocolShadowsocks2022
    PrismProtocolSocks5
    PrismProtocolTrojan
    PrismProtocolVmess
    PrismProtocolVless)
AddPrismTest(Datagram/AcctIdTest.cpp CanonicalAccountTest)
target_include_directories(CanonicalAccountTest PRIVATE
    "${PROJECT_SOURCE_DIR}/Src")
target_link_libraries(CanonicalAccountTest PRIVATE
    PrismAccount
    PrismFoundation
    PrismDatagramContract
    PrismIngressModel
    PrismIngressContract
    PrismTransport
    PrismNet
    PrismStreamContract
    PrismComposition
    PrismDiagnoseBackend
    PrismRuntime
    PrismApplication
    PrismNetworkModel
    PrismProtocolHttp
    PrismProtocolShadowsocks2022
    PrismProtocolSocks5
    PrismProtocolTrojan
    PrismProtocolVmess
    PrismProtocolVless
    spdlog::spdlog)
