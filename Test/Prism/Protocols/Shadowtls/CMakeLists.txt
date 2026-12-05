# shadowtls 子模块
AddPrismTest(Core/CarrTest.cpp ShadowtlsCarrierTest)
target_include_directories(ShadowtlsCarrierTest PRIVATE ${PROJECT_SOURCE_DIR}/Src)
target_link_libraries(ShadowtlsCarrierTest PRIVATE
    PrismFoundation PrismIoContracts PrismTransport PrismComposition PrismProtocolShadowtls)
AddPrismTest(Connection/Session.cpp ShadowtlsConnSession)
target_include_directories(ShadowtlsConnSession PRIVATE ${PROJECT_SOURCE_DIR}/Src)
target_link_libraries(ShadowtlsConnSession PRIVATE PrismFoundation PrismTransport PrismProtocolShadowtls)

AddPrismTest(Connection/RecEnd.cpp ShadowtlsRecordEndTest)
target_sources(ShadowtlsRecordEndTest PRIVATE ../../Transport/Core/LeaseProbe.hpp)
target_include_directories(ShadowtlsRecordEndTest PRIVATE ${PROJECT_SOURCE_DIR}/Src)
target_link_libraries(ShadowtlsRecordEndTest PRIVATE
    PrismFoundation PrismIoContracts PrismTransport PrismProtocolShadowtls OpenSSL::Crypto)

AddPrismTest(Codec/Deep.cpp ShadowtlsCodecDeep)
target_include_directories(ShadowtlsCodecDeep PRIVATE ${PROJECT_SOURCE_DIR}/Src)
target_link_libraries(ShadowtlsCodecDeep PRIVATE PrismProtocolShadowtls)

AddPrismTest(Connection/Relay.cpp ShadowtlsRelay)
target_include_directories(ShadowtlsRelay PRIVATE ${PROJECT_SOURCE_DIR}/Src)
target_link_libraries(ShadowtlsRelay PRIVATE PrismProtocolShadowtls PrismTransport)

AddPrismTest(Connection/SessIdTest.cpp ShadowtlsSessionIdTest)
target_include_directories(ShadowtlsSessionIdTest PRIVATE ${PROJECT_SOURCE_DIR}/Src)
target_link_libraries(ShadowtlsSessionIdTest PRIVATE PrismProtocolShadowtls)

target_sources(ShadowtlsRecordEndTest PRIVATE Connection/RecFake.hpp)
