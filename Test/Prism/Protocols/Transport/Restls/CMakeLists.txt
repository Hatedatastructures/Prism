# restls 子模块
if(PRISM_ENABLE_BENCHMARK)
    AddPrismBenchmarkTest(../../../Benchmark/Protocol/Transport/RestlsRecBuild.cpp RestlsRecordBuildProbe 1800 RUN_SERIAL)
    target_sources(RestlsRecordBuildProbe PRIVATE
        ${PROJECT_SOURCE_DIR}/Test/TestSupport/Benchmark/PerfAlloc.cpp
        ${PROJECT_SOURCE_DIR}/Test/TestSupport/Benchmark/PerfAlloc.hpp
        Codec/FrameBuild.hpp)
    target_include_directories(RestlsRecordBuildProbe PRIVATE ${PROJECT_SOURCE_DIR}/Src)
    target_link_libraries(RestlsRecordBuildProbe PRIVATE
        PrismFoundation PrismIoContracts PrismProtocolRestls PrismTransport)
    AddPrismPerfTest(../../../../Performance/Protocol/Transport/Tls/RestlsConnStream.cpp RestlsConnStreamPerf)
    target_include_directories(RestlsConnStreamPerf PRIVATE ${PROJECT_SOURCE_DIR}/Src)
    target_link_libraries(RestlsConnStreamPerf PRIVATE
        PrismFoundation PrismIoContracts PrismProtocolRestls PrismTransport)
endif()

AddPrismTest(Codec/CodecTest.cpp RestlsCodecTest)
target_include_directories(RestlsCodecTest PRIVATE ${PROJECT_SOURCE_DIR}/Src)
target_link_libraries(RestlsCodecTest PRIVATE PrismFoundation PrismProtocolRestls)
AddPrismTest(Connection/Session.cpp RestlsConnSession)
target_sources(RestlsConnSession PRIVATE Connection/RecEnd.cpp)
target_include_directories(RestlsConnSession PRIVATE ${PROJECT_SOURCE_DIR}/Src)
target_link_libraries(RestlsConnSession PRIVATE
    PrismFoundation PrismIoContracts PrismTransport PrismProtocolRestls)

AddPrismTest(Codec/Deep.cpp RestlsCodecDeep)
target_include_directories(RestlsCodecDeep PRIVATE ${PROJECT_SOURCE_DIR}/Src)
target_link_libraries(RestlsCodecDeep PRIVATE PrismProtocolRestls)

AddPrismTest(Connection/Handshake.cpp RestlsServerHandshakeTest)
target_include_directories(RestlsServerHandshakeTest PRIVATE ${PROJECT_SOURCE_DIR}/Src)
target_link_libraries(RestlsServerHandshakeTest PRIVATE PrismProtocolRestls)

AddPrismTest(Connection/RelayTest.cpp RestlsServerRelayTest)
target_include_directories(RestlsServerRelayTest PRIVATE ${PROJECT_SOURCE_DIR}/Src)
target_link_libraries(RestlsServerRelayTest PRIVATE PrismFoundation PrismTransport PrismProtocolRestls)

AddPrismTest(Codec/CarrTest.cpp RestlsCarrierTest)
target_include_directories(RestlsCarrierTest PRIVATE ${PROJECT_SOURCE_DIR}/Src)
target_link_libraries(RestlsCarrierTest PRIVATE PrismTransport PrismProtocolRestls)

AddPrismTest(Codec/AuthKey.cpp RestlsAuthKeyTest)
target_include_directories(RestlsAuthKeyTest PRIVATE ${PROJECT_SOURCE_DIR}/Src)
target_link_libraries(RestlsAuthKeyTest PRIVATE PrismFoundation PrismProtocolRestls)
