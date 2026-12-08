# tuic 子模块性能测试
if(PRISM_ENABLE_BENCHMARK)
    AddPrismPerfTest(../../../../Performance/Protocol/Proxy/Tunnel/TuicClientSrv.cpp TuicClientServerPerf)
    target_sources(TuicClientServerPerf PRIVATE Datagram/PairHelp.hpp)
    target_link_libraries(TuicClientServerPerf PRIVATE PrismFoundation PrismIoContracts PrismTransport PrismProtocolTuic PrismTestSupport)
    AddPrismBenchmarkTest(../../../Benchmark/Protocol/Proxy/Datagram/TuicDgramAlloc.cpp TuicDatagramAllocationProbe 1800 RUN_SERIAL)
    target_sources(TuicDatagramAllocationProbe PRIVATE
        ${PROJECT_SOURCE_DIR}/Test/TestSupport/Benchmark/PerfAlloc.cpp
        ${PROJECT_SOURCE_DIR}/Test/TestSupport/Benchmark/PerfAlloc.hpp)
    target_link_libraries(TuicDatagramAllocationProbe PRIVATE
        PrismFoundation PrismIoContracts PrismTransport PrismProtocolTuic PrismTestSupport)
    AddPrismBenchmarkTest(../../../Benchmark/Protocol/Proxy/Datagram/TuicReplyRoute.cpp TuicReplyEndpointRouteProbe 1800 RUN_SERIAL)
    target_sources(TuicReplyEndpointRouteProbe PRIVATE
        ${PROJECT_SOURCE_DIR}/Test/TestSupport/Benchmark/PerfAlloc.cpp
        ${PROJECT_SOURCE_DIR}/Test/TestSupport/Benchmark/PerfAlloc.hpp)
    target_link_libraries(TuicReplyEndpointRouteProbe PRIVATE
        PrismFoundation PrismProtocolTuic PrismTestSupport)
endif()
