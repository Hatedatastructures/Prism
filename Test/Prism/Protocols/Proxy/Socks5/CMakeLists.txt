# socks5 子模块性能测试
if(PRISM_ENABLE_BENCHMARK)
    AddPrismPerfTest(../../../../Performance/Protocol/Proxy/Baseline/Socks5ClientSrv.cpp Socks5ClientServerPerf)
    target_link_libraries(Socks5ClientServerPerf PRIVATE PrismFoundation PrismIoContracts PrismTransport PrismProtocolSocks5)
endif()
