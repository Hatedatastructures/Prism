# shadowsocks2022 子模块测试
AddPrismTest(Datagram/PeerIdTest.cpp Ss2022PeerKeyIdentityTest 1800)
target_sources(Ss2022PeerKeyIdentityTest PRIVATE Datagram/EndptHash.hpp)
target_link_libraries(Ss2022PeerKeyIdentityTest PRIVATE PrismFoundation PrismProtocolShadowsocks2022)
AddPrismTest(Decode/BeastTest.cpp Shadowsocks2022BeastTest)
target_link_libraries(Shadowsocks2022BeastTest PRIVATE PrismFoundation PrismProtocolShadowsocks2022)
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
AddPrismTest(Decode/CodecDeep.cpp Ss2022CodecDeep)
target_sources(Ss2022CodecDeep PRIVATE Decode/AddrDeep.cpp Encode/ReuseTest.cpp)
target_link_libraries(Ss2022CodecDeep PRIVATE PrismFoundation PrismTransport PrismProtocolShadowsocks2022)
AddPrismTest(Connection/ErrMatrix.cpp Ss2022ConnErrorMatrix)
target_link_libraries(Ss2022ConnErrorMatrix PRIVATE
    PrismAccount
    PrismFoundation
    PrismProtocolHttp
    PrismProtocolSocks5
    PrismProtocolTrojan
    PrismProtocolVless
    PrismProtocolVmess
    PrismRuntime
    PrismTransport
    PrismProtocolShadowsocks2022)
AddPrismTest(Connection/ReadTest.cpp Ss2022ConnTerminalReadTest)
target_link_libraries(Ss2022ConnTerminalReadTest PRIVATE
    PrismFoundation
    PrismIoContracts
    PrismTransport
    PrismProtocolShadowsocks2022)
AddPrismTest(Connection/WinCapTest.cpp Ss2022ReceiveWindowCapacityTest)
target_link_libraries(Ss2022ReceiveWindowCapacityTest PRIVATE
    PrismFoundation
    PrismIoContracts
    PrismTransport
    PrismProtocolShadowsocks2022)
AddPrismTest(Datagram/ConnDgram.cpp Ss2022ConnDatagramTest)
target_link_libraries(Ss2022ConnDatagramTest PRIVATE
    PrismFoundation
    PrismIoContracts
    PrismTransport
    PrismProtocolShadowsocks2022)
AddPrismTest(Datagram/BoundsTest.cpp Ss2022UdpPacketBoundsTest)
target_link_libraries(Ss2022UdpPacketBoundsTest PRIVATE
    PrismFoundation
    PrismProtocolShadowsocks2022)
target_compile_options(Ss2022CodecDeep PRIVATE -O0 -fno-inline)
AddPrismTest(Connection/StructTest.cpp Ss2022StructureTest)
AddPrismTest(Decode/FuzzTest.cpp Ss2022CodecFuzzTest)
target_link_libraries(Ss2022CodecFuzzTest PRIVATE PrismFoundation PrismProtocolShadowsocks2022)
AddPrismTest(Encode/GoldenTest.cpp Ss2022GoldenVectorTest)
target_link_libraries(Ss2022GoldenVectorTest PRIVATE PrismFoundation PrismProtocolShadowsocks2022)
AddPrismTest(Encode/WireOrder.cpp Ss2022UdpWireOrder)
target_link_libraries(Ss2022UdpWireOrder PRIVATE PrismFoundation PrismProtocolShadowsocks2022)

AddPrismTest(Datagram/Deadline.cpp Ss2022GatewayDeadlineTest)
target_include_directories(Ss2022GatewayDeadlineTest PRIVATE "${PROJECT_SOURCE_DIR}/Src")
target_link_libraries(Ss2022GatewayDeadlineTest PRIVATE
    PrismFoundation PrismAccount PrismNet PrismBoundary PrismDatagramContract PrismIngressContract
    PrismProtocolHttp PrismProtocolSocks5 PrismRuntime PrismProtocolShadowsocks2022)
