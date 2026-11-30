# Prism Common Address/Framing/Read 契约测试
AddPrismTest(Core/FramingTest.cpp PrismProtocolTest)
target_link_libraries(PrismProtocolTest PRIVATE PrismFoundation PrismProtocolsCommon PrismTestSupport)
AddPrismTest(Codec/AddressTest.cpp CommonAddressTest)
target_link_libraries(CommonAddressTest PRIVATE PrismFoundation PrismProtocolsCommon PrismTestSupport)
target_compile_options(CommonAddressTest PRIVATE -O0 -fno-inline)
AddPrismTest(Connection/ReadTest.cpp CommonReadTest)
target_link_libraries(CommonReadTest PRIVATE
    PrismFoundation PrismProtocolsCommon PrismIngressContract PrismTransport PrismTestSupport)
target_compile_options(CommonReadTest PRIVATE -O0 -fno-inline)
AddPrismTest(Admission/MuxRootStateTest.cpp ProviderMuxRootStateTest)
target_link_libraries(ProviderMuxRootStateTest PRIVATE PrismFoundation PrismProtocolsCommon PrismTestSupport)
AddPrismTest(Datagram/RelayCloseTest.cpp DatagramRelayCloseTest)
target_link_libraries(DatagramRelayCloseTest PRIVATE
    PrismFoundation PrismNetworkModel PrismProtocolsCommon PrismTestSupport)
if(PRISM_ENABLE_BENCHMARK)
    AddPrismPerfTest(Performance/EndpointAddressRouteProbe.cpp UdpReplyEndpointRouteProbe)
    target_sources(UdpReplyEndpointRouteProbe PRIVATE
        ../Mux/Performance/PerfAllocation.cpp
        ../Mux/Performance/PerfAllocation.hpp)
    target_link_libraries(UdpReplyEndpointRouteProbe PRIVATE
        PrismFoundation
        PrismProtocolSocks5
        PrismProtocolTrojan
        PrismTestSupport)
endif()
