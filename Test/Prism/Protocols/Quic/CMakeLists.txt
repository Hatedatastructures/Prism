AddPrismTest(Connection/OwnershipTest.cpp QuicOwnershipTest)
target_link_libraries(QuicOwnershipTest PRIVATE
    PrismFoundation PrismIngressContract PrismTransport PrismProtocolQuic PrismProtocolQuicNative)
target_sources(QuicOwnershipTest PRIVATE
    Connection/ConcurrentCloseRetryTest.cpp
    Connection/FacadeDrainFailureTest.cpp
    Connection/LifecycleFailureTest.cpp
    Connection/PeerChangeContractTest.cpp
    Connection/IngressTest.cpp
    Connection/SelectionTest.cpp
    Connection/StartFailureTest.cpp
    ../../../TestSupport/Prism/QuicFactory.hpp)
target_include_directories(QuicOwnershipTest PRIVATE ${PROJECT_SOURCE_DIR}/Src)
if(PRISM_ENABLE_BENCHMARK)
    AddPrismPerfTest(Performance/NativeHysteria2Perf.cpp NativeHysteria2Perf)
    target_sources(NativeHysteria2Perf PRIVATE
        Core/LoopbackSupport.hpp
        Core/NativeDatagramSendTestAccess.hpp)
    target_include_directories(NativeHysteria2Perf PRIVATE ${PROJECT_SOURCE_DIR}/Src)
    target_link_libraries(NativeHysteria2Perf PRIVATE
        PrismFoundation PrismIngressContract PrismTransport PrismProtocolQuic
        PrismProtocolQuicNative PrismProtocolHysteria2 PrismTestSupport
        OpenSSL::SSL OpenSSL::Crypto Threads::Threads)

    AddPrismPerfTest(Performance/NativeUdpSendCost.cpp NativeUdpSendCostPerf)
    target_link_libraries(NativeUdpSendCostPerf PRIVATE
        PrismFoundation PrismTestSupport Threads::Threads)

    AddPrismPerfTest(Performance/HighResolutionPumpTimerProbe.cpp QuicHighResolutionPumpTimerProbe)
    target_link_libraries(QuicHighResolutionPumpTimerProbe PRIVATE
        PrismFoundation Threads::Threads)
endif()
AddPrismTest(Core/NativeQuicLoopback.cpp)
target_sources(NativeQuicLoopback PRIVATE
    Core/LoopbackSupport.hpp
    Core/NativeDatagramSendTestAccess.hpp
    Core/NativeSendLifecycleTestSupport.hpp
    Core/NativeDatagramCrossExecutorTest.cpp
    Core/NativeDatagramDrainCancelTest.cpp
    Core/NativeFinPermitIsolationTest.cpp
    Core/NativeFinPermitWorkloadTest.cpp
    Core/NativeFlowWakeFanoutTest.cpp
    Core/NativeFlowWakeFanoutCostTest.cpp
    Core/NativeTargetedFlowWakeTest.cpp
    Core/NativePathMigrationTest.cpp
    Core/NativeDatagramSendWakeTest.cpp
    Core/NativeDatagramSpaceIsolationTest.cpp
    Core/NativeMixedWorkloadTest.cpp
    Core/NativeStreamCreditIsolationTest.cpp)
target_link_libraries(NativeQuicLoopback PRIVATE
    PrismFoundation PrismIngressContract PrismProtocolQuic PrismProtocolQuicNative
    OpenSSL::SSL OpenSSL::Crypto Threads::Threads)
AddPrismTest(Connection/LoopbackOwnerTest.cpp QuicLoopbackOwnerTest)
target_link_libraries(QuicLoopbackOwnerTest PRIVATE
    PrismFoundation PrismIngressContract PrismIoContracts PrismLifecycle
    PrismProtocolQuic PrismProtocolQuicNative
    OpenSSL::SSL OpenSSL::Crypto)
target_sources(QuicLoopbackOwnerTest PRIVATE
    Core/LoopbackSupport.hpp ../../../TestSupport/Prism/QuicFactory.hpp)
if (CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
    if (CMAKE_BUILD_TYPE STREQUAL "Debug")
        # Match the unoptimized PrismProtocolQuicNative library used by Debug builds.
        target_compile_options(NativeQuicLoopback PRIVATE -U_FORTIFY_SOURCE)
        target_compile_options(QuicLoopbackOwnerTest PRIVATE -U_FORTIFY_SOURCE)
    else()
        # Match the optimized Release QUIC library ABI.
        target_compile_options(NativeQuicLoopback PRIVATE -O3)
        target_compile_options(QuicLoopbackOwnerTest PRIVATE -O3)
    endif()
endif()
AddPrismTest(Connection/AdapterHalfCloseTest.cpp QuicAdapterHalfCloseTest)
target_link_libraries(QuicAdapterHalfCloseTest PRIVATE
    PrismFoundation PrismIoContracts PrismTransport PrismNet PrismProtocolQuic
    PrismProtocolQuicNative)
AddPrismTest(Datagram/InboxTest.cpp NativeDatagramInboxTest)
target_link_libraries(NativeDatagramInboxTest PRIVATE
    PrismFoundation PrismProtocolQuic PrismProtocolQuicNative PrismTestSupport)
AddPrismTest(Core/NativeBatchCloseTest.cpp NativeBatchCloseTest)
target_link_libraries(NativeBatchCloseTest PRIVATE
    PrismFoundation PrismProtocolQuic PrismProtocolQuicNative PrismTestSupport)
target_sources(NativeDatagramInboxTest PRIVATE
    Datagram/ConcurrentReceiveWaitTest.cpp
    Datagram/ProviderLifetimeTest.cpp)
