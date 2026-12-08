# trojan 子模块性能测试
if(PRISM_ENABLE_BENCHMARK)
    AddPrismPerfTest(../../../../Performance/Protocol/Proxy/Tunnel/TrojanClientSrv.cpp TrojanClientServerPerf)
    target_link_libraries(TrojanClientServerPerf PRIVATE PrismFoundation PrismIoContracts PrismTransport PrismProtocolTrojan)
endif()
