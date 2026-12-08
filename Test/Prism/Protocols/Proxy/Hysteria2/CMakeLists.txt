# hysteria2 子模块性能测试
if(PRISM_ENABLE_BENCHMARK)
    AddPrismPerfTest(../../../../Performance/Protocol/Proxy/Baseline/Hy2ClientSrv.cpp Hysteria2ClientServerPerf)
    target_sources(Hysteria2ClientServerPerf PRIVATE ../../../../Performance/Protocol/Proxy/Baseline/Hysteria2PeerKit.hpp)
    target_link_libraries(Hysteria2ClientServerPerf PRIVATE PrismFoundation PrismIoContracts PrismTransport PrismProtocolHysteria2 PrismProtocolQuic PrismTestSupport)
    AddPrismBenchmarkTest(../../../Benchmark/Protocol/Proxy/Codec/Hy2FragProbe.cpp Hysteria2FragmentReassemblyProbe 1800 RUN_SERIAL)
    target_sources(Hysteria2FragmentReassemblyProbe PRIVATE
        ${PROJECT_SOURCE_DIR}/Test/TestSupport/Benchmark/PerfAlloc.cpp
        ${PROJECT_SOURCE_DIR}/Test/TestSupport/Benchmark/PerfAlloc.hpp)
    target_link_libraries(Hysteria2FragmentReassemblyProbe PRIVATE PrismProtocolHysteria2)
    AddPrismPerfTest(../../../../Performance/Protocol/Proxy/Baseline/Hy2FragPerf.cpp Hysteria2FragmentReassemblyPerf)
    target_link_libraries(Hysteria2FragmentReassemblyPerf PRIVATE PrismFoundation PrismTransport
        PrismProtocolHysteria2 PrismProtocolQuic PrismTestSupport)
endif()
