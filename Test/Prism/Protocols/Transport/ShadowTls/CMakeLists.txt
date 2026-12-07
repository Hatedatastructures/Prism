# shadowtls 子模块
AddPrismTest(Wire/WireTest.cpp ShadowtlsCarrierTest)
target_include_directories(ShadowtlsCarrierTest PRIVATE ${PROJECT_SOURCE_DIR}/Src)
target_link_libraries(ShadowtlsCarrierTest PRIVATE
    PrismFoundation PrismIoContracts PrismTransport PrismComposition PrismProtocolShadowtls)
AddPrismTest(Session/Session.cpp ShadowtlsConnSession)
target_include_directories(ShadowtlsConnSession PRIVATE ${PROJECT_SOURCE_DIR}/Src)
target_link_libraries(ShadowtlsConnSession PRIVATE PrismFoundation PrismTransport PrismProtocolShadowtls)

AddPrismTest(Wire/RecEnd.cpp ShadowtlsRecordEndTest)
target_sources(ShadowtlsRecordEndTest PRIVATE ../../../Network/Transport/Layer/LeaseProbe.hpp)
target_include_directories(ShadowtlsRecordEndTest PRIVATE ${PROJECT_SOURCE_DIR}/Src)
target_link_libraries(ShadowtlsRecordEndTest PRIVATE
    PrismFoundation PrismIoContracts PrismTransport PrismProtocolShadowtls OpenSSL::Crypto)

AddPrismTest(Wire/Deep.cpp ShadowtlsCodecDeep)
target_include_directories(ShadowtlsCodecDeep PRIVATE ${PROJECT_SOURCE_DIR}/Src)
target_link_libraries(ShadowtlsCodecDeep PRIVATE PrismProtocolShadowtls)

AddPrismTest(Session/Relay.cpp ShadowtlsRelay)
target_include_directories(ShadowtlsRelay PRIVATE ${PROJECT_SOURCE_DIR}/Src)
target_link_libraries(ShadowtlsRelay PRIVATE PrismProtocolShadowtls PrismTransport)

AddPrismTest(Session/SessIdTest.cpp ShadowtlsSessionIdTest)
target_include_directories(ShadowtlsSessionIdTest PRIVATE ${PROJECT_SOURCE_DIR}/Src)
target_link_libraries(ShadowtlsSessionIdTest PRIVATE PrismProtocolShadowtls)

target_sources(ShadowtlsRecordEndTest PRIVATE Wire/RecFake.hpp)
