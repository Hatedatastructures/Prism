if(PRISM_ENABLE_BENCHMARK)
    AddPrismPerfTest(../../../Performance/Protocol/Transport/Socket/QuicHy2Perf.cpp NativeHysteria2Perf)
    target_sources(NativeHysteria2Perf PRIVATE
        EngLoop/LoopHelp.hpp
        EngLoop/LoopBase.hpp
        EngBatch/DgSendAcc.hpp
        ../../../Performance/Protocol/Transport/Socket/QuicQuicResult.hpp)
    target_include_directories(NativeHysteria2Perf PRIVATE ${PROJECT_SOURCE_DIR}/Src)
    target_link_libraries(NativeHysteria2Perf PRIVATE
        PrismFoundation PrismIngressContract PrismTransport PrismProtocolQuic
        PrismProtocolQuicNative PrismProtocolHysteria2 PrismTestSupport
        OpenSSL::SSL OpenSSL::Crypto Threads::Threads)

    AddPrismPerfTest(../../../Performance/Protocol/Transport/Socket/QuicUdpCost.cpp NativeUdpSendCostPerf)
    target_link_libraries(NativeUdpSendCostPerf PRIVATE
        PrismFoundation PrismTestSupport Threads::Threads)

    AddPrismBenchmarkTest(../../Benchmark/Protocol/Transport/QuicTimerProbe.cpp QuicHighResolutionPumpTimerProbe 1800 RUN_SERIAL)
    target_link_libraries(QuicHighResolutionPumpTimerProbe PRIVATE
        PrismFoundation Threads::Threads)
endif()
