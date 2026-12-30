# 属性测试：将历史缺陷与已验证反例收敛为快速确定性随机属性检查。

AddPrismTest(CryptoProp.cpp CryptoPropertyTest)
target_include_directories(CryptoPropertyTest PRIVATE ${PROJECT_SOURCE_DIR}/Src)
target_link_libraries(CryptoPropertyTest PRIVATE
    PrismFoundation
    PrismProtocolReality
    PrismProtocolWs
    OpenSSL::Crypto
    Threads::Threads)

AddPrismTest(ProtocolCodecProp.cpp ProtocolCodecPropertyTest)
target_include_directories(ProtocolCodecPropertyTest PRIVATE ${PROJECT_SOURCE_DIR}/Src)
target_link_libraries(ProtocolCodecPropertyTest PRIVATE
    PrismFoundation
    PrismTransport
    PrismProtocolVmess
    PrismProtocolShadowsocks2022
    PrismProtocolTrojan
    PrismProtocolTrusttunnel
    PrismProtocolRestls
    PrismProtocolHysteria2
    Blake3C)

AddPrismTest(TransportProp.cpp TransportPropertyTest)
target_include_directories(TransportPropertyTest PRIVATE ${PROJECT_SOURCE_DIR}/Src)
target_link_libraries(TransportPropertyTest PRIVATE
    PrismFoundation
    PrismTransport
    PrismRuntime
    PrismProtocolXhttp)

AddPrismTest(LifecycleProp.cpp LifecyclePropertyTest)
target_link_libraries(LifecyclePropertyTest PRIVATE
    PrismFoundation
    PrismIngressContract
    PrismTransport
    PrismProtocolsCommon
    PrismProtocolQuic
    PrismProtocolQuicNative
    PrismRuntime
    PrismNet
    Threads::Threads)

AddPrismTest(RecoveryProp.cpp RecoveryPropertyTest 15)
target_include_directories(RecoveryPropertyTest PRIVATE ${PROJECT_SOURCE_DIR}/Src)
target_link_libraries(RecoveryPropertyTest PRIVATE
    PrismApplication
    PrismDiagnostic
    PrismProtocolMux
    PrismProtocolRestls
    PrismProtocolQuicNative
    PrismProtocolHysteria2
    PrismProtocolTuic
    PrismTestMemoryStream
    Threads::Threads)

AddPrismTest(ConcurrencyProp.cpp ConcurrencyPropertyTest)
target_include_directories(ConcurrencyPropertyTest PRIVATE ${PROJECT_SOURCE_DIR}/Src)
target_link_libraries(ConcurrencyPropertyTest PRIVATE
    PrismFoundation
    PrismAccount
    PrismRuntime
    Threads::Threads)

AddPrismTest(RecognitionProp.cpp RecognitionPropertyTest)
target_include_directories(RecognitionPropertyTest PRIVATE ${PROJECT_SOURCE_DIR}/Src)
target_compile_definitions(RecognitionPropertyTest PRIVATE PRISM_ENABLE_ASAN=$<BOOL:${PRISM_ENABLE_ASAN}>)
target_link_libraries(RecognitionPropertyTest PRIVATE
    PrismFoundation
    PrismTransport
    PrismRuntime
    PrismBoundary
    PrismComposition
    PrismProtocolAnytls
    PrismProtocolTrojan
    OpenSSL::Crypto)

AddPrismTest(CompositeProp.cpp CompositePropertyTest)
target_link_libraries(CompositePropertyTest PRIVATE
    PrismFoundation
    PrismIoContracts
    PrismIngressContract
    PrismNetworkModel
    PrismTransport
    PrismRuntime
    PrismComposition
    PrismProtocolMux
    PrismProtocolSocks5
    PrismProtocolVless
    PrismProtocolTrojan
    PrismProtocolShadowsocks2022
    PrismTestMemoryStream)

AddPrismTest(SecurityProp.cpp SecurityPropertyTest)
target_include_directories(SecurityPropertyTest PRIVATE ${PROJECT_SOURCE_DIR}/Src)
target_link_libraries(SecurityPropertyTest PRIVATE
    PrismFoundation
    PrismNetworkModel
    PrismNet
    PrismTransport
    PrismConfiguration
    PrismOperations
    PrismComposition
    PrismProtocolReality
    PrismApplication)

AddPrismTest(PublicNetProp.cpp PublicNetPropertyTest 30)
target_link_libraries(PublicNetPropertyTest PRIVATE
    PrismFoundation
    PrismRuntime
    Threads::Threads)

AddPrismTest(QuicNetProp.cpp QuicNetPropertyTest 30)
target_link_libraries(QuicNetPropertyTest PRIVATE
    PrismFoundation
    PrismIngressContract
    PrismBoundary
    PrismNet
    PrismProtocolQuic
    PrismProtocolQuicNative
    OpenSSL::Crypto
    OpenSSL::SSL
    Threads::Threads)

AddPrismTest(AuditProp.cpp AuditPropertyTest 30)
target_include_directories(AuditPropertyTest PRIVATE ${PROJECT_SOURCE_DIR}/Src)
target_link_libraries(AuditPropertyTest PRIVATE
    PrismApplication
    PrismConfiguration
    PrismAccount
    PrismRuntime
    PrismStatistics
    PrismProtocolQuic
    PrismProtocolQuicNative
    PrismOperations
    Threads::Threads)

AddPrismTest(GovernProp.cpp GovernPropertyTest 30)
target_include_directories(GovernPropertyTest PRIVATE ${PROJECT_SOURCE_DIR}/Src)
target_link_libraries(GovernPropertyTest PRIVATE
    PrismApplication
    PrismFoundation
    PrismNet
    PrismRuntime
    PrismStatistics
    Threads::Threads)

AddPrismTest(AuditCoreProp.cpp AuditCorePropertyTest 30)
target_include_directories(AuditCorePropertyTest PRIVATE ${PROJECT_SOURCE_DIR}/Src)
target_link_libraries(AuditCorePropertyTest PRIVATE
    PrismApplication
    PrismComposition
    PrismConfiguration
    PrismFoundation
    PrismLifecycle
    PrismNet
    PrismNetworkModel
    PrismOperations
    PrismResource
    PrismStorageExec
    PrismSqlite
    Threads::Threads)

AddPrismTest(AuditProtoProp.cpp AuditProtoPropertyTest 30)
target_include_directories(AuditProtoPropertyTest PRIVATE ${PROJECT_SOURCE_DIR}/Src)
target_link_libraries(AuditProtoPropertyTest PRIVATE
    PrismBoundary
    PrismFoundation
    PrismIngressContract
    PrismIoContracts
    PrismNet
    PrismProtocolHttp
    PrismProtocolHttp2
    PrismProtocolVmess
    PrismProtocolXhttp
    PrismRuntime
    PrismTestMemoryStream
    PrismTransport
    OpenSSL::Crypto
    Threads::Threads)
