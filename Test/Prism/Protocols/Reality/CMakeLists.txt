# reality 子模块
AddPrismTest(Codec/KeygenTest.cpp RealityKeygenTest)
target_include_directories(RealityKeygenTest PRIVATE ${PROJECT_SOURCE_DIR}/Src)
target_link_libraries(RealityKeygenTest PRIVATE PrismProtocolReality)
if((MINGW OR (UNIX AND NOT APPLE)) AND CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
    AddPrismTest(Codec/CtxLife.cpp RealityContextLifetimeTest)
    target_include_directories(RealityContextLifetimeTest PRIVATE ${PROJECT_SOURCE_DIR}/Src)
    target_link_libraries(RealityContextLifetimeTest PRIVATE PrismProtocolReality OpenSSL::Crypto Threads::Threads)
    target_link_options(RealityContextLifetimeTest PRIVATE
        "-Wl,--wrap=EVP_CIPHER_CTX_new" "-Wl,--wrap=EVP_CIPHER_CTX_free")
endif()
AddPrismTest(Codec/CertTest.cpp RealityCertificateTest)
target_include_directories(RealityCertificateTest PRIVATE ${PROJECT_SOURCE_DIR}/Src)
target_link_libraries(RealityCertificateTest PRIVATE PrismFoundation PrismProtocolReality OpenSSL::Crypto)
AddPrismTest(Connection/RespTest.cpp RealityResponseTest)
target_include_directories(RealityResponseTest PRIVATE ${PROJECT_SOURCE_DIR}/Src)
target_link_libraries(RealityResponseTest PRIVATE PrismProtocolReality OpenSSL::Crypto)
AddPrismTest(Codec/DeepTest.cpp RealityCodecDeepTest)
target_include_directories(RealityCodecDeepTest PRIVATE ${PROJECT_SOURCE_DIR}/Src)
target_link_libraries(RealityCodecDeepTest PRIVATE PrismProtocolReality)
target_compile_options(RealityCodecDeepTest PRIVATE -O0 -fno-inline)
AddPrismTest(Core/CarrTest.cpp RealityCarrierTest)
target_include_directories(RealityCarrierTest PRIVATE ${PROJECT_SOURCE_DIR}/Src)
target_link_libraries(RealityCarrierTest PRIVATE
    PrismFoundation PrismIoContracts PrismTransport PrismProtocolReality OpenSSL::Crypto)

# 同一实际owner的源文件，复用现有target。
target_sources(RealityCarrierTest PRIVATE
    Core/TlsProbe.hpp
    Core/CarrHelp.hpp
    Admission/PrepTest.cpp
    Codec/TlsBufTest.cpp
    Connection/RecEnd.cpp
    ../../Transport/Core/LeaseProbe.hpp
)

AddPrismTest(Codec/KeyMatTest.cpp RealityKeyMaterialTest)
target_include_directories(RealityKeyMaterialTest PRIVATE ${PROJECT_SOURCE_DIR}/Src)
target_link_libraries(RealityKeyMaterialTest PRIVATE PrismProtocolReality)

if(PRISM_ENABLE_BENCHMARK)
    AddPrismPerfTest(../../../Performance/Protocol/Reality/RecordBulk.cpp RealityRecordBulkPerf)
    target_include_directories(RealityRecordBulkPerf PRIVATE ${PROJECT_SOURCE_DIR}/Src)
    target_link_libraries(RealityRecordBulkPerf PRIVATE
        PrismFoundation PrismIoContracts PrismTransport PrismProtocolReality OpenSSL::Crypto)
endif()
