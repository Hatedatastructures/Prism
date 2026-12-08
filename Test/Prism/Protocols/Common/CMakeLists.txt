if(PRISM_ENABLE_BENCHMARK)
    AddPrismBenchmarkTest(../../Benchmark/Protocol/Transport/CommonAddrRoute.cpp UdpReplyEndpointRouteProbe 1800 RUN_SERIAL)
    target_sources(UdpReplyEndpointRouteProbe PRIVATE
        ${PROJECT_SOURCE_DIR}/Test/TestSupport/Benchmark/PerfAlloc.cpp
        ${PROJECT_SOURCE_DIR}/Test/TestSupport/Benchmark/PerfAlloc.hpp)
    target_link_libraries(UdpReplyEndpointRouteProbe PRIVATE
        PrismFoundation
        PrismProtocolSocks5
        PrismProtocolTrojan
        PrismTestSupport)
endif()
