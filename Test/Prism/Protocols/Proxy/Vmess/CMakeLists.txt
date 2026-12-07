# vmess 子模块测试
AddPrismTest(Codec/BeastTest.cpp VmessBeastTest)
target_link_libraries(VmessBeastTest PRIVATE PrismFoundation PrismProtocolVmess)
if(PRISM_ENABLE_BENCHMARK)
    AddPrismPerfTest(../../../../Performance/Protocol/Proxy/Vmess/VmessClientSrv.cpp VmessClientServerPerf)
    target_link_libraries(VmessClientServerPerf PRIVATE PrismFoundation PrismIoContracts PrismTransport PrismProtocolVmess)
    AddPrismBenchmarkTest(../../../Benchmark/Protocol/Proxy/Datagram/VmessDgramBuf.cpp VmessDatagramBufferPerf 1800 RUN_SERIAL)
    target_link_libraries(VmessDatagramBufferPerf PRIVATE
        PrismFoundation
        PrismIoContracts
        PrismTransport
        PrismProtocolVmess)
endif()
AddPrismTest(Codec/Deep.cpp VmessCodecDeep)
target_sources(VmessCodecDeep PRIVATE Codec/NonceTest.cpp)
target_link_libraries(VmessCodecDeep PRIVATE PrismFoundation PrismProtocolVmess)
AddPrismTest(Handshake/ErrMatrix.cpp VmessConnErrorMatrix)
target_link_libraries(VmessConnErrorMatrix PRIVATE PrismAccount PrismFoundation PrismRuntime PrismTransport
    PrismProtocolHttp PrismProtocolShadowsocks2022 PrismProtocolSocks5 PrismProtocolVmess)
target_sources(VmessConnErrorMatrix PRIVATE Handshake/SessHelp.hpp)
AddPrismTest(Handshake/ReadTest.cpp VmessConnTerminalReadTest)
target_sources(VmessConnTerminalReadTest PRIVATE Session/WriteTest.cpp Handshake/MemoryTest.cpp)
target_link_libraries(VmessConnTerminalReadTest PRIVATE
    PrismAccount
    PrismFoundation
    PrismIoContracts
    PrismTransport
    PrismProtocolVmess)
AddPrismTest(Datagram/EndTest.cpp VmessDatagramTerminalTest)
target_sources(VmessDatagramTerminalTest PRIVATE
    Datagram/TermRun.cpp
    Datagram/TermRun.hpp
)
target_link_libraries(VmessDatagramTerminalTest PRIVATE
    PrismAccount
    PrismFoundation
    PrismIoContracts
    PrismProtocolsCommon
    PrismTransport
    PrismProtocolVmess)
AddPrismTest(Session/Session.cpp VmessConnSession)
target_link_libraries(VmessConnSession PRIVATE
    PrismAccount
    PrismFoundation
    PrismRuntime
    PrismTransport
    PrismProtocolHttp
    PrismProtocolShadowsocks2022
    PrismProtocolSocks5
    PrismProtocolVmess)
target_sources(VmessConnSession PRIVATE Handshake/SessHelp.hpp)
AddPrismTest(Datagram/Session.cpp VmessDgramSession)
target_link_libraries(VmessDgramSession PRIVATE PrismAccount PrismFoundation PrismRuntime PrismTransport
    PrismProtocolHttp PrismProtocolShadowsocks2022 PrismProtocolSocks5 PrismProtocolVmess)
target_sources(VmessDgramSession PRIVATE Handshake/SessHelp.hpp)
AddPrismTest(Datagram/ErrorTest.cpp VmessDatagramErrorTest)
target_link_libraries(VmessDatagramErrorTest PRIVATE PrismAccount PrismFoundation PrismNet PrismRuntime PrismTransport
    PrismProtocolHttp PrismProtocolShadowsocks2022 PrismProtocolSocks5 PrismProtocolVmess)
target_sources(VmessDatagramErrorTest PRIVATE Handshake/SessHelp.hpp Datagram/NativeFail.hpp)
target_compile_options(VmessDatagramErrorTest PRIVATE -O0 -fno-inline)
AddPrismTest(Codec/FuzzTest.cpp VmessCodecFuzzTest)
target_link_libraries(VmessCodecFuzzTest PRIVATE PrismFoundation PrismProtocolVmess)
AddPrismTest(Codec/GoldTest.cpp VmessGoldenVectorTest)
target_link_libraries(VmessGoldenVectorTest PRIVATE PrismFoundation PrismProtocolVmess)
target_compile_options(VmessCodecDeep PRIVATE -O0 -fno-inline)

target_sources(VmessConnTerminalReadTest PRIVATE Session/TermRead.hpp)
