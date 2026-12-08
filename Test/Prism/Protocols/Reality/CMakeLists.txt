# reality 子模块性能测试
if(PRISM_ENABLE_BENCHMARK)
    AddPrismPerfTest(../../../Performance/Protocol/Transport/Tls/RealityRecBulk.cpp RealityRecordBulkPerf)
    target_include_directories(RealityRecordBulkPerf PRIVATE ${PROJECT_SOURCE_DIR}/Src)
    target_link_libraries(RealityRecordBulkPerf PRIVATE
        PrismFoundation PrismIoContracts PrismTransport PrismProtocolReality OpenSSL::Crypto)
endif()
