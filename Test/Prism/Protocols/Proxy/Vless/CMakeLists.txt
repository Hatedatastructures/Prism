# vless 子模块性能测试
if(PRISM_ENABLE_BENCHMARK)
    AddPrismPerfTest(../../../../Performance/Protocol/Proxy/Vmess/VlessClientSrv.cpp VlessClientServerPerf)
    target_link_libraries(VlessClientServerPerf PRIVATE PrismFoundation PrismIoContracts PrismTransport PrismProtocolVless)
endif()
