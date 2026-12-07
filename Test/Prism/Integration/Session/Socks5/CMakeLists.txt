# SOCKS5 经真实 Runtime Session 的 TCP/UDP 纵向场景
AddPrismTest(Stream/TcpE2ETest.cpp Socks5TcpE2ETest)
target_link_libraries(Socks5TcpE2ETest PRIVATE
    PrismFoundation PrismTransport PrismNet PrismRuntime PrismComposition PrismProtocolAnytls
    PrismProtocolTrojan PrismProtocolVless PrismProtocolVmess PrismTestSupport)
AddPrismTest(Stream/ChainTest.cpp Socks5LongitudinalCoverage)
target_link_libraries(Socks5LongitudinalCoverage PRIVATE
    PrismFoundation PrismTransport PrismNet PrismRuntime PrismComposition PrismProtocolAnytls
    PrismProtocolSocks5 PrismProtocolTrojan PrismProtocolVless PrismProtocolVmess PrismTestSupport)
AddPrismTest(Stream/Handoff.cpp Socks5TypedHandoffTest)
target_sources(Socks5TypedHandoffTest PRIVATE Stream/Plane.cpp)
target_link_libraries(Socks5TypedHandoffTest PRIVATE
    PrismFoundation PrismTransport PrismRuntime PrismComposition PrismAccount PrismIngressContract
    PrismProtocolAnytls PrismProtocolSocks5 PrismProtocolTrojan PrismProtocolVless PrismProtocolVmess
    PrismTestSupport)
AddPrismTest(Datagram/UdpE2ETest.cpp Socks5UdpE2ETest)
target_sources(Socks5UdpE2ETest PRIVATE Datagram/UdpHelp.hpp Datagram/UdpBase.hpp)
target_link_libraries(Socks5UdpE2ETest PRIVATE
    PrismFoundation PrismTransport PrismNet PrismRuntime PrismComposition PrismDatagramContract
    PrismProtocolAnytls PrismProtocolSocks5 PrismProtocolTrojan PrismProtocolVless PrismProtocolVmess
    PrismTestSupport)
