AddPrismStressTest(CarrierThroughputTest.cpp CarrierThroughputTest 300 RUN_SERIAL)
target_include_directories(CarrierThroughputTest PRIVATE
    ${PROJECT_SOURCE_DIR}/Src ${PROJECT_SOURCE_DIR}/Test/Prism/Integration/Carrier)
target_sources(CarrierThroughputTest PRIVATE
    ../../Integration/Carrier/WsFactory.cpp ../../Integration/Carrier/WsFactory.hpp
    ../../Integration/Carrier/CarrierBenchResult.hpp ../../Protocols/Ws/Admission/FactorySupport.hpp)
target_link_libraries(CarrierThroughputTest PRIVATE PrismFoundation PrismTransport PrismProtocolAnytls
    PrismProtocolGun PrismProtocolReality PrismProtocolRestls PrismProtocolShadowtls
    PrismProtocolSocks5 PrismProtocolTrojan PrismProtocolTrusttunnel PrismProtocolVless PrismProtocolWs)
