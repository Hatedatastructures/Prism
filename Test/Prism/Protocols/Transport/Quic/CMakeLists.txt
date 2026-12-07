AddPrismTest(ConnOwner/OwnerTest.cpp QuicOwnershipTest)
target_link_libraries(QuicOwnershipTest PRIVATE
    PrismFoundation PrismIngressContract PrismTransport PrismProtocolQuic PrismProtocolQuicNative)
target_sources(QuicOwnershipTest PRIVATE
    ConnOwner/OwnerProbe.hpp
    ConnState/SrvCbTest.cpp
    ConnOwner/RaceClTest.cpp
    ConnFlow/DrainFTest.cpp
    ConnFlow/LifeFTest.cpp
    ConnState/TrafficErr.hpp
    ConnOwner/PeerChTest.cpp
    ConnFlow/IngrTest.cpp
    ConnState/SelectTest.cpp
    ConnState/StartFTest.cpp
    ../../../../TestSupport/Prism/Provider/QuicFact.hpp)
target_include_directories(QuicOwnershipTest PRIVATE ${PROJECT_SOURCE_DIR}/Src)
if(PRISM_ENABLE_BENCHMARK)
    AddPrismPerfTest(../../../../Performance/Protocol/Transport/Socket/QuicHy2Perf.cpp NativeHysteria2Perf)
    target_sources(NativeHysteria2Perf PRIVATE
        EngLoop/LoopHelp.hpp
        EngLoop/LoopBase.hpp
        EngBatch/DgSendAcc.hpp
        ../../../../Performance/Protocol/Transport/Socket/QuicQuicResult.hpp)
    target_include_directories(NativeHysteria2Perf PRIVATE ${PROJECT_SOURCE_DIR}/Src)
    target_link_libraries(NativeHysteria2Perf PRIVATE
        PrismFoundation PrismIngressContract PrismTransport PrismProtocolQuic
        PrismProtocolQuicNative PrismProtocolHysteria2 PrismTestSupport
        OpenSSL::SSL OpenSSL::Crypto Threads::Threads)

    AddPrismPerfTest(../../../../Performance/Protocol/Transport/Socket/QuicUdpCost.cpp NativeUdpSendCostPerf)
    target_link_libraries(NativeUdpSendCostPerf PRIVATE
        PrismFoundation PrismTestSupport Threads::Threads)

    AddPrismBenchmarkTest(../../../Benchmark/Protocol/Transport/QuicTimerProbe.cpp QuicHighResolutionPumpTimerProbe 1800 RUN_SERIAL)
    target_link_libraries(QuicHighResolutionPumpTimerProbe PRIVATE
        PrismFoundation Threads::Threads)
endif()
AddPrismTest(EngLoop/LoopTest.cpp NativeQuicLoopback)
target_include_directories(NativeQuicLoopback PRIVATE ${PROJECT_SOURCE_DIR}/Src)
target_sources(NativeQuicLoopback PRIVATE
    EngLoop/LoopHelp.hpp
    EngLoop/LoopBase.hpp
    EngFin/GateHelp.hpp
    EngBatch/DgSendAcc.hpp
    EngPath/SendHelp.hpp
    EngBatch/DgExecTest.cpp
    EngBatch/DgCanTest.cpp
    EngFin/FinIsoTest.cpp
    EngFin/FinLoad.cpp
    EngFin/FanOutTest.cpp
    EngPath/WakeCost.cpp
    EngPath/WakeOne.cpp
    EngLoop/PathCbTest.cpp
    EngPath/PathMove.cpp
    EngFin/DgWakeTest.cpp
    EngBatch/DgSlotTest.cpp
    EngLoop/MixedTest.cpp
    EngPath/StreamIso.cpp)
target_link_libraries(NativeQuicLoopback PRIVATE
    PrismFoundation PrismIngressContract PrismBoundary PrismProtocolQuic PrismProtocolQuicNative
    OpenSSL::SSL OpenSSL::Crypto Threads::Threads)
AddPrismTest(ConnOwner/LoopOwTest.cpp QuicLoopbackOwnerTest)
target_link_libraries(QuicLoopbackOwnerTest PRIVATE
    PrismFoundation PrismIngressContract PrismIoContracts PrismLifecycle
    PrismProtocolQuic PrismProtocolQuicNative
    OpenSSL::SSL OpenSSL::Crypto)
target_sources(QuicLoopbackOwnerTest PRIVATE
    EngLoop/LoopHelp.hpp
    EngLoop/LoopBase.hpp
    EngFin/GateHelp.hpp
    ../../../../TestSupport/Prism/Provider/QuicFact.hpp)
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
AddPrismTest(ConnFlow/HalfClTest.cpp QuicAdapterHalfCloseTest)
target_link_libraries(QuicAdapterHalfCloseTest PRIVATE
    PrismFoundation PrismIoContracts PrismTransport PrismNet PrismProtocolQuic
    PrismProtocolQuicNative)
AddPrismTest(Datagram/InboxTest.cpp NativeDatagramInboxTest)
target_link_libraries(NativeDatagramInboxTest PRIVATE
    PrismFoundation PrismProtocolQuic PrismProtocolQuicNative PrismTestSupport)
AddPrismTest(EngBatch/BatchCTest.cpp NativeBatchCloseTest)
target_include_directories(NativeBatchCloseTest PRIVATE ${PROJECT_SOURCE_DIR}/Src)
target_link_libraries(NativeBatchCloseTest PRIVATE
    PrismFoundation PrismProtocolQuic PrismProtocolQuicNative PrismTestSupport)
target_sources(NativeDatagramInboxTest PRIVATE
    Datagram/WaitRxTest.cpp
    Datagram/LifeTest.cpp)

target_sources(QuicOwnershipTest PRIVATE ConnFlow/LifeTools.hpp)
target_sources(QuicLoopbackOwnerTest PRIVATE ConnState/StopProbe.hpp)
target_sources(NativeDatagramInboxTest PRIVATE Datagram/InboxAcc.hpp)
