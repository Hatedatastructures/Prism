AddPrismTest(Connection/OwnerTest.cpp QuicOwnershipTest)
target_link_libraries(QuicOwnershipTest PRIVATE
    PrismFoundation PrismIngressContract PrismTransport PrismProtocolQuic PrismProtocolQuicNative)
target_sources(QuicOwnershipTest PRIVATE
    Connection/OwnerProbe.hpp
    Connection/SrvCbTest.cpp
    Connection/RaceClTest.cpp
    Connection/DrainFTest.cpp
    Connection/LifeFTest.cpp
    Connection/TrafficErr.hpp
    Connection/PeerChTest.cpp
    Connection/IngrTest.cpp
    Connection/SelectTest.cpp
    Connection/StartFTest.cpp
    ../../../TestSupport/Prism/QuicFact.hpp)
target_include_directories(QuicOwnershipTest PRIVATE ${PROJECT_SOURCE_DIR}/Src)
if(PRISM_ENABLE_BENCHMARK)
    AddPrismPerfTest(../../../Performance/Protocol/Quic/Hy2Perf.cpp NativeHysteria2Perf)
    target_sources(NativeHysteria2Perf PRIVATE
        Core/LoopHelp.hpp
        Core/LoopBase.hpp
        Core/DgSendAcc.hpp
        ../../../Performance/Protocol/Quic/QuicResult.hpp)
    target_include_directories(NativeHysteria2Perf PRIVATE ${PROJECT_SOURCE_DIR}/Src)
    target_link_libraries(NativeHysteria2Perf PRIVATE
        PrismFoundation PrismIngressContract PrismTransport PrismProtocolQuic
        PrismProtocolQuicNative PrismProtocolHysteria2 PrismTestSupport
        OpenSSL::SSL OpenSSL::Crypto Threads::Threads)

    AddPrismPerfTest(../../../Performance/Protocol/Quic/UdpCost.cpp NativeUdpSendCostPerf)
    target_link_libraries(NativeUdpSendCostPerf PRIVATE
        PrismFoundation PrismTestSupport Threads::Threads)

    AddPrismBenchmarkTest(../../Benchmark/Protocol/Quic/TimerProbe.cpp QuicHighResolutionPumpTimerProbe 1800 RUN_SERIAL)
    target_link_libraries(QuicHighResolutionPumpTimerProbe PRIVATE
        PrismFoundation Threads::Threads)
endif()
AddPrismTest(Core/LoopTest.cpp NativeQuicLoopback)
target_include_directories(NativeQuicLoopback PRIVATE ${PROJECT_SOURCE_DIR}/Src)
target_sources(NativeQuicLoopback PRIVATE
    Core/LoopHelp.hpp
    Core/LoopBase.hpp
    Core/GateHelp.hpp
    Core/DgSendAcc.hpp
    Core/SendHelp.hpp
    Core/DgExecTest.cpp
    Core/DgCanTest.cpp
    Core/FinIsoTest.cpp
    Core/FinLoad.cpp
    Core/FanOutTest.cpp
    Core/WakeCost.cpp
    Core/WakeOne.cpp
    Core/PathCbTest.cpp
    Core/PathMove.cpp
    Core/DgWakeTest.cpp
    Core/DgSlotTest.cpp
    Core/MixedTest.cpp
    Core/StreamIso.cpp)
target_link_libraries(NativeQuicLoopback PRIVATE
    PrismFoundation PrismIngressContract PrismBoundary PrismProtocolQuic PrismProtocolQuicNative
    OpenSSL::SSL OpenSSL::Crypto Threads::Threads)
AddPrismTest(Connection/LoopOwTest.cpp QuicLoopbackOwnerTest)
target_link_libraries(QuicLoopbackOwnerTest PRIVATE
    PrismFoundation PrismIngressContract PrismIoContracts PrismLifecycle
    PrismProtocolQuic PrismProtocolQuicNative
    OpenSSL::SSL OpenSSL::Crypto)
target_sources(QuicLoopbackOwnerTest PRIVATE
    Core/LoopHelp.hpp
    Core/LoopBase.hpp
    Core/GateHelp.hpp
    ../../../TestSupport/Prism/QuicFact.hpp)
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
AddPrismTest(Connection/HalfClTest.cpp QuicAdapterHalfCloseTest)
target_link_libraries(QuicAdapterHalfCloseTest PRIVATE
    PrismFoundation PrismIoContracts PrismTransport PrismNet PrismProtocolQuic
    PrismProtocolQuicNative)
AddPrismTest(Datagram/InboxTest.cpp NativeDatagramInboxTest)
target_link_libraries(NativeDatagramInboxTest PRIVATE
    PrismFoundation PrismProtocolQuic PrismProtocolQuicNative PrismTestSupport)
AddPrismTest(Core/BatchCTest.cpp NativeBatchCloseTest)
target_include_directories(NativeBatchCloseTest PRIVATE ${PROJECT_SOURCE_DIR}/Src)
target_link_libraries(NativeBatchCloseTest PRIVATE
    PrismFoundation PrismProtocolQuic PrismProtocolQuicNative PrismTestSupport)
target_sources(NativeDatagramInboxTest PRIVATE
    Datagram/WaitRxTest.cpp
    Datagram/LifeTest.cpp)

target_sources(QuicOwnershipTest PRIVATE Connection/LifeTools.hpp)
target_sources(QuicLoopbackOwnerTest PRIVATE Connection/StopProbe.hpp)
target_sources(NativeDatagramInboxTest PRIVATE Datagram/InboxAcc.hpp)
