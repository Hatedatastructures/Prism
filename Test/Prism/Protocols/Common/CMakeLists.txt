# Prism 公共地址与精确 I/O 契约测试
AddPrismTest(Codec/AddrTest.cpp CommonAddressTest)
target_link_libraries(CommonAddressTest PRIVATE PrismFoundation PrismProtocolsCommon PrismTestSupport)
target_compile_options(CommonAddressTest PRIVATE -O0 -fno-inline)
AddPrismTest(Connection/ReadTest.cpp CommonReadTest)
target_link_libraries(CommonReadTest PRIVATE
    PrismFoundation PrismProtocolsCommon PrismTransport PrismTestSupport)
target_compile_options(CommonReadTest PRIVATE -O0 -fno-inline)
AddPrismTest(Admission/MuxRoot.cpp ProviderMuxRootStateTest)
target_link_libraries(ProviderMuxRootStateTest PRIVATE PrismFoundation PrismProtocolsCommon PrismTestSupport)
AddPrismTest(Datagram/RelayClose.cpp DatagramRelayCloseTest)
target_link_libraries(DatagramRelayCloseTest PRIVATE
    PrismFoundation PrismNetworkModel PrismProtocolsCommon PrismTestSupport)
if(PRISM_ENABLE_BENCHMARK)
    AddPrismBenchmarkTest(../../Benchmark/Protocol/Common/AddrRoute.cpp UdpReplyEndpointRouteProbe 1800 RUN_SERIAL)
    target_sources(UdpReplyEndpointRouteProbe PRIVATE
        ${PROJECT_SOURCE_DIR}/Test/TestSupport/Benchmark/PerfAlloc.cpp
        ${PROJECT_SOURCE_DIR}/Test/TestSupport/Benchmark/PerfAlloc.hpp)
    target_link_libraries(UdpReplyEndpointRouteProbe PRIVATE
        PrismFoundation
        PrismProtocolSocks5
        PrismProtocolTrojan
        PrismTestSupport)
endif()
