# vmess 子模块性能测试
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
