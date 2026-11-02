# 多协议套接分别验证内存数据一致性、真实 TCP 完整性与吞吐对照。
if(PRISM_ENABLE_BENCHMARK)
    AddPrismTest(MemoryBenchmark.cpp CarrierMemoryBenchmark)
    AddPrismTest(CarrierIntegrityTest.cpp CarrierIntegrityTest)
    AddPrismTest(CarrierThroughputTest.cpp CarrierThroughputTest)
    foreach(_target IN ITEMS CarrierMemoryBenchmark CarrierIntegrityTest CarrierThroughputTest)
        target_include_directories(${_target} PRIVATE ${PROJECT_SOURCE_DIR}/Src)
        target_sources(${_target} PRIVATE WsFactory.cpp
            WsFactory.hpp CarrierBenchResult.hpp
            ../../Protocols/Ws/Admission/FactorySupport.hpp)
        target_link_libraries(${_target} PRIVATE PrismFoundation PrismTransport PrismProtocolAnytls
            PrismProtocolGun PrismProtocolReality PrismProtocolRestls PrismProtocolShadowtls
            PrismProtocolSocks5 PrismProtocolTrojan PrismProtocolTrusttunnel PrismProtocolVless
            PrismProtocolWs)
        set_property(TARGET ${_target} PROPERTY PRISM_TEST_PURPOSE "CrossProtocolPerformance")
    endforeach()
endif()

# 同一 owner 的正式职责头与行为场景，复用既有 target。
if(TARGET CarrierMemoryBenchmark)
target_sources(CarrierMemoryBenchmark PRIVATE
    CarrierMemoryTtTest.cpp
)
endif()
