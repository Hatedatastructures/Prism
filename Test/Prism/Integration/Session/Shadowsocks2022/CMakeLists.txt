# Shadowsocks2022 经真实 Runtime Session 的 TCP 场景
AddPrismTest(Session/SS2022E2ETest.cpp)
target_link_libraries(SS2022E2ETest PRIVATE
    PrismFoundation PrismTransport PrismNet PrismRuntime PrismComposition
    PrismProtocolAnytls PrismProtocolShadowsocks2022 PrismProtocolTrojan PrismProtocolVless
    PrismProtocolVmess PrismTestSupport)

AddPrismTest(Gateway/Direct.cpp SS2022DirectRelayTest)
target_link_libraries(SS2022DirectRelayTest PRIVATE
    PrismFoundation
    PrismTransport
    PrismNet
    PrismRuntime
    PrismComposition
    PrismProtocolShadowsocks2022
    PrismTestSupport)

AddPrismTest(Session/GateTest.cpp Ss2022GatewayTest)
target_sources(Ss2022GatewayTest PRIVATE
    Gateway/GateFix.hpp Gateway/GateNet.cpp Gateway/BatchTest.cpp Session/ReuseTest.cpp)
target_include_directories(Ss2022GatewayTest PRIVATE "${CMAKE_SOURCE_DIR}/Src")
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

AddPrismTest(Gateway/AssocIso.cpp DatagramAssociationIsolationTest)
target_link_libraries(DatagramAssociationIsolationTest PRIVATE
    PrismFoundation
    PrismNet
    PrismDatagramContract)

target_sources(Ss2022GatewayTest PRIVATE Session/TrafficSig.hpp)
