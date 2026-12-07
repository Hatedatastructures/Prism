# 压力测试子模块。
if(PRISM_ENABLE_STRESS)
    AddPrismStressTest(Protocol/Hysteria2.cpp Hysteria2StressTest)
    target_link_libraries(Hysteria2StressTest PRIVATE PrismTransport PrismProtocolHysteria2 PrismTestSupport)
    AddPrismStressTest(Protocol/Socks5.cpp Socks5StressTest)
    target_link_libraries(Socks5StressTest PRIVATE PrismFoundation PrismTransport PrismProtocolSocks5)
    AddPrismStressTest(Protocol/Trojan.cpp TrojanStressTest)
    target_link_libraries(TrojanStressTest PRIVATE PrismFoundation PrismTransport PrismProtocolTrojan)
    AddPrismStressTest(Protocol/Vless.cpp VlessStressTest)
    target_link_libraries(VlessStressTest PRIVATE PrismFoundation PrismTransport PrismProtocolVless)
    AddPrismStressTest(Protocol/Vmess.cpp VmessStressTest)
    target_link_libraries(VmessStressTest PRIVATE PrismFoundation PrismTransport PrismProtocolVmess)

    AddPrismStressTest(Runtime/Transport.cpp CarrierThroughputTest 300 RUN_SERIAL)
    target_include_directories(CarrierThroughputTest PRIVATE
        ${PROJECT_SOURCE_DIR}/Src ${PROJECT_SOURCE_DIR}/Test/Prism/Integration/Transport/Errors ${PROJECT_SOURCE_DIR}/Test/Prism/Integration/Transport/Sessions)
    target_sources(CarrierThroughputTest PRIVATE
        ../Prism/Integration/Transport/Sessions/WsFactory.cpp ../Prism/Integration/Transport/Sessions/WsFactory.hpp
        ../Prism/Integration/Transport/Errors/BenchRes.hpp ../Prism/Protocols/Transport/WebSocket/Codec/FactHelp.hpp)
    target_link_libraries(CarrierThroughputTest PRIVATE PrismFoundation PrismTransport PrismProtocolAnytls
        PrismProtocolGun PrismProtocolReality PrismProtocolRestls PrismProtocolShadowtls
        PrismProtocolSocks5 PrismProtocolTrojan PrismProtocolTrusttunnel PrismProtocolVless PrismProtocolWs)

    # 网络压力测试。
    AddPrismStressTest(Runtime/Network.cpp NetworkingStressTest)
    target_link_libraries(NetworkingStressTest PRIVATE
        PrismTransport PrismNet PrismTestSupport)

    # 识别路径稳定性压力测试。
    AddPrismStressTest(Runtime/Stable.cpp RecognitionStabilityTest)
    target_link_libraries(RecognitionStabilityTest PRIVATE
        PrismFoundation PrismTransport PrismRuntime PrismComposition
        PrismProtocolHttp PrismProtocolVless PrismProtocolVmess PrismTestSupport)

endif()
