# shadowsocks2022 子模块性能测试
if(PRISM_ENABLE_BENCHMARK)
    AddPrismPerfTest(../../../../Performance/Protocol/Proxy/Tunnel/Ss2022ClientSrv.cpp Ss2022ClientServerPerf)
    target_link_libraries(Ss2022ClientServerPerf PRIVATE PrismFoundation PrismIoContracts PrismTransport PrismProtocolShadowsocks2022)
    AddPrismBenchmarkTest(../../../Benchmark/Protocol/Proxy/Datagram/Ss2022ReplyStage.cpp Ss2022UdpReplyStagingProbe 1800 RUN_SERIAL)
    target_sources(Ss2022UdpReplyStagingProbe PRIVATE
        ${PROJECT_SOURCE_DIR}/Test/TestSupport/Benchmark/PerfAlloc.cpp
        ${PROJECT_SOURCE_DIR}/Test/TestSupport/Benchmark/PerfAlloc.hpp)
    target_link_libraries(Ss2022UdpReplyStagingProbe PRIVATE
        PrismFoundation
        PrismProtocolShadowsocks2022)
    AddPrismBenchmarkTest(../../../Benchmark/Protocol/Proxy/Codec/Ss2022PeerKey.cpp Ss2022PeerKeyProbe 1800 RUN_SERIAL)
    target_sources(Ss2022PeerKeyProbe PRIVATE Datagram/EndptHash.hpp)
    target_sources(Ss2022PeerKeyProbe PRIVATE
        ${PROJECT_SOURCE_DIR}/Test/TestSupport/Benchmark/PerfAlloc.cpp
        ${PROJECT_SOURCE_DIR}/Test/TestSupport/Benchmark/PerfAlloc.hpp)
    target_link_libraries(Ss2022PeerKeyProbe PRIVATE
        PrismFoundation
        PrismProtocolShadowsocks2022)
endif()
