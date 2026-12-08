# restls 子模块性能测试
if(PRISM_ENABLE_BENCHMARK)
    AddPrismBenchmarkTest(../../Benchmark/Protocol/Transport/RestlsRecBuild.cpp RestlsRecordBuildProbe 1800 RUN_SERIAL)
    target_sources(RestlsRecordBuildProbe PRIVATE
        ${PROJECT_SOURCE_DIR}/Test/TestSupport/Benchmark/PerfAlloc.cpp
        ${PROJECT_SOURCE_DIR}/Test/TestSupport/Benchmark/PerfAlloc.hpp
        Codec/FrameBuild.hpp)
    target_include_directories(RestlsRecordBuildProbe PRIVATE ${PROJECT_SOURCE_DIR}/Src)
    target_link_libraries(RestlsRecordBuildProbe PRIVATE
        PrismFoundation PrismIoContracts PrismProtocolRestls PrismTransport)
    AddPrismPerfTest(../../../Performance/Protocol/Transport/Tls/RestlsConnStream.cpp RestlsConnStreamPerf)
    target_include_directories(RestlsConnStreamPerf PRIVATE ${PROJECT_SOURCE_DIR}/Src)
    target_link_libraries(RestlsConnStreamPerf PRIVATE
        PrismFoundation PrismIoContracts PrismProtocolRestls PrismTransport)
endif()
