AddPrismStressTest(CarrTest.cpp CarrierThroughputTest 300 RUN_SERIAL)
target_include_directories(CarrierThroughputTest PRIVATE
    ${PROJECT_SOURCE_DIR}/Src ${PROJECT_SOURCE_DIR}/Test/Prism/Integration/Carrier)
target_sources(CarrierThroughputTest PRIVATE
    ../../Prism/Integration/Carrier/WsFactory.cpp ../../Prism/Integration/Carrier/WsFactory.hpp
    ../../Prism/Integration/Carrier/BenchRes.hpp ../../Prism/Protocols/Ws/Admission/FactHelp.hpp)
target_link_libraries(CarrierThroughputTest PRIVATE PrismFoundation PrismTransport PrismProtocolAnytls
    PrismProtocolGun PrismProtocolReality PrismProtocolRestls PrismProtocolShadowtls
    PrismProtocolSocks5 PrismProtocolTrojan PrismProtocolTrusttunnel PrismProtocolVless PrismProtocolWs)
