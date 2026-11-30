# VMess 经真实 Runtime Session 的 TCP/UDP 纵向场景
AddPrismTest(E2ETest.cpp VMessE2ETest)
target_sources(VMessE2ETest PRIVATE
    DirectRelayTest.cpp
    TrafficTest.cpp
    TcpE2ETestSupport.hpp)
target_link_libraries(VMessE2ETest PRIVATE
    PrismFoundation PrismTransport PrismNet PrismRuntime PrismComposition PrismProtocolAnytls
    PrismProtocolTrojan PrismProtocolVless PrismProtocolVmess PrismTestSupport)
AddPrismTest(UdpE2ETest.cpp VMessUdpE2ETest)
target_link_libraries(VMessUdpE2ETest PRIVATE
    PrismFoundation PrismTransport PrismNet PrismRuntime PrismComposition PrismDatagramContract
    PrismProtocolAnytls PrismProtocolTrojan PrismProtocolVless PrismProtocolVmess PrismTestSupport)
