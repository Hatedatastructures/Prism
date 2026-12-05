AddPrismTest(Codec/CodecTest.cpp MuxCodecTest)
target_link_libraries(MuxCodecTest PRIVATE PrismProtocolMux PrismTestSupport)
AddPrismTest(Codec/AnyWire.cpp AnytlsWireTest)
target_include_directories(AnytlsWireTest PRIVATE "${PROJECT_SOURCE_DIR}/Src")
target_link_libraries(AnytlsWireTest PRIVATE PrismProtocolMux)

AddPrismTest(Mux/RootWake.cpp MuxRealRootWakeTest 60 RUN_SERIAL)
target_sources(MuxRealRootWakeTest PRIVATE Mux/RootState.hpp)
target_link_libraries(MuxRealRootWakeTest PRIVATE
    PrismFoundation PrismAccount PrismIoContracts PrismIngressContract PrismLifecycle
    PrismTransport PrismProtocolHttp PrismProtocolShadowsocks2022 PrismProtocolSocks5
    PrismProtocolHttp2 PrismProtocolMux PrismProtocolTrojan PrismRuntime PrismTestSupport)

AddPrismTest(Mux/RootLife.cpp MuxRealRootLifecycleTest 60 RUN_SERIAL)
target_link_libraries(MuxRealRootLifecycleTest PRIVATE
    PrismFoundation PrismAccount PrismIoContracts PrismIngressContract PrismLifecycle
    PrismTransport PrismProtocolHttp PrismProtocolShadowsocks2022 PrismProtocolSocks5
    PrismProtocolHttp2 PrismProtocolMux PrismProtocolTrojan PrismRuntime PrismTestSupport)
set(_mux_root_fixture_targets MuxRealRootLifecycleTest)

if(PRISM_ENABLE_BENCHMARK)
    AddPrismPerfTest(../../../Performance/Protocol/Mux/MuxPerf.cpp)
    target_link_libraries(MuxPerf PRIVATE PrismFoundation PrismAccount PrismIoContracts
        PrismIngressContract PrismTransport PrismProtocolHttp PrismProtocolShadowsocks2022
        PrismProtocolSocks5 PrismProtocolMux PrismProtocolTrojan PrismProtocolHttp2
        PrismRuntime PrismTestSupport)
    AddPrismPerfTest(../../../Performance/Protocol/Mux/H2Multi.cpp H2MuxMultiStreamPerf)
    target_sources(H2MuxMultiStreamPerf PRIVATE ../../../Performance/Protocol/Mux/CpuTime.hpp)
    target_link_libraries(H2MuxMultiStreamPerf PRIVATE PrismFoundation PrismTransport
        PrismProtocolHttp2 PrismProtocolMux PrismTestSupport)
    AddPrismPerfTest(../../../Performance/Protocol/Mux/SmuxMulti.cpp SmuxMultiStreamPerf 300 RUN_SERIAL)
    target_sources(SmuxMultiStreamPerf PRIVATE
        ../../../Performance/Protocol/Mux/SmuxDiag.hpp)
    target_link_libraries(SmuxMultiStreamPerf PRIVATE PrismFoundation PrismTransport
        PrismProtocolMux PrismTestSupport)
    AddPrismPerfTest(../../../Performance/Protocol/Mux/YamuxMulti.cpp YamuxMultiStreamPerf 300 RUN_SERIAL)
    target_sources(YamuxMultiStreamPerf PRIVATE
        ../../../Performance/Protocol/Mux/YamuxAux.hpp
        ../../../Performance/Protocol/Mux/YamuxDiag.hpp
        ../../../Performance/Protocol/Mux/CpuTime.hpp)
    target_link_libraries(YamuxMultiStreamPerf PRIVATE PrismFoundation PrismTransport
        PrismProtocolMux PrismTestSupport)
    AddPrismPerfTest(../../../Performance/Protocol/Mux/RootMatrix.cpp MuxRealRootMatrix 300 RUN_SERIAL)
    target_link_libraries(MuxRealRootMatrix PRIVATE
        PrismFoundation PrismAccount PrismIoContracts PrismIngressContract PrismLifecycle
        PrismTransport PrismProtocolHttp PrismProtocolShadowsocks2022 PrismProtocolSocks5
        PrismProtocolHttp2 PrismProtocolMux PrismProtocolTrojan PrismRuntime PrismTestSupport)
    AddPrismPerfTest(../../../Performance/Protocol/Mux/TopoPerf.cpp MuxEgressTopologyPerf)
    target_sources(MuxEgressTopologyPerf PRIVATE Mux/TopoSelect.hpp
        ../../../Performance/Protocol/Mux/TopoData.hpp)
    target_link_libraries(MuxEgressTopologyPerf PRIVATE
        PrismFoundation PrismAccount PrismIoContracts PrismIngressContract PrismLifecycle
        PrismTransport PrismProtocolHttp PrismProtocolShadowsocks2022 PrismProtocolSocks5
        PrismProtocolHttp2 PrismProtocolMux PrismProtocolTrojan PrismRuntime PrismTestSupport)
    list(APPEND _mux_root_fixture_targets MuxPerf MuxRealRootMatrix MuxEgressTopologyPerf)
endif()

foreach(_case IN LISTS _mux_root_fixture_targets)
    target_sources(${_case} PRIVATE
        ${PROJECT_SOURCE_DIR}/Test/TestSupport/Benchmark/PerfAlloc.cpp
        ${PROJECT_SOURCE_DIR}/Test/TestSupport/Benchmark/PerfAlloc.hpp
        Mux/RootFix.hpp
        Mux/RootDiag.hpp
        Mux/RootState.hpp
        Mux/RootMetric.hpp
        Mux/MuxClient.hpp
        Mux/H2Metric.hpp
        Mux/RootTrace.hpp
        Mux/RootXfer.hpp
        Mux/AcceptKit.hpp
        Mux/RootWork.hpp
        Mux/RootStats.hpp
        Mux/MatrixCtrl.hpp
        Mux/PathObs.hpp
        Mux/PinCore.hpp
        Mux/TopoEgress.hpp
        Mux/TopoModes.hpp)
endforeach()

AddPrismTest(Mux/SessTest.cpp MuxSessionTest)
target_sources(MuxSessionTest PRIVATE Mux/SessKit.hpp)
target_link_libraries(MuxSessionTest PRIVATE
    PrismTransport PrismProtocolMux PrismLifecycle PrismTestSupport)
target_compile_options(MuxSessionTest PRIVATE -O0 -fno-inline)

AddPrismTest(Mux/YamuxFlow.cpp MuxYamuxFlowControlTest)
target_sources(MuxYamuxFlowControlTest PRIVATE Mux/SessKit.hpp)
target_link_libraries(MuxYamuxFlowControlTest PRIVATE
    PrismTransport PrismProtocolMux PrismLifecycle PrismTestSupport)

AddPrismTest(Mux/ReadDone.cpp MuxReadCompletionTest)
target_include_directories(MuxReadCompletionTest PRIVATE "${PROJECT_SOURCE_DIR}/Src")
target_link_libraries(MuxReadCompletionTest PRIVATE PrismFoundation PrismTransport
    PrismIoContracts PrismNetworkModel PrismNet PrismProtocolHttp2 PrismProtocolMux)

AddPrismTest(Mux/StreamStop.cpp MuxStreamCancellationTest)
target_sources(MuxStreamCancellationTest PRIVATE Mux/CancelExec.cpp)
target_link_libraries(MuxStreamCancellationTest PRIVATE
    PrismFoundation PrismLifecycle PrismProtocolMux PrismTransport)

AddPrismTest(Mux/EndCause.cpp MuxTeardownCauseTest)
target_link_libraries(MuxTeardownCauseTest PRIVATE PrismFoundation PrismTransport
    PrismIoContracts PrismIngressContract PrismProtocolMux)

AddPrismTest(Codec/SessDeep2.cpp MuxSessionDeep2)
target_link_libraries(MuxSessionDeep2 PRIVATE
    PrismTransport PrismProtocolMux PrismLifecycle PrismTestSupport)
target_compile_options(MuxSessionDeep2 PRIVATE -O0 -fno-inline)

AddPrismTest(Codec/SessDeep.cpp MuxSessionDeep)
target_link_libraries(MuxSessionDeep PRIVATE PrismTransport PrismProtocolMux PrismTestSupport)
target_compile_options(MuxSessionDeep PRIVATE -O0 -fno-inline)

AddPrismTest(Mux/WriteSpec.cpp MuxWriteContract)
target_sources(MuxWriteContract PRIVATE Mux/WriteLife.cpp)
target_link_libraries(MuxWriteContract PRIVATE PrismFoundation PrismTransport PrismProtocolMux PrismTestSupport)

AddPrismTest(Mux/WriteProg.cpp MuxSingWriteProgressTest)
target_link_libraries(MuxSingWriteProgressTest PRIVATE
    PrismFoundation PrismIoContracts PrismNetworkModel PrismTransport PrismProtocolMux)

AddPrismTest(Mux/OwnerAudit.cpp MuxOwnershipAuditTest)
target_sources(MuxOwnershipAuditTest PRIVATE Mux/SessKit.hpp Mux/RootAccess.hpp)
target_link_libraries(MuxOwnershipAuditTest PRIVATE
    PrismProtocolMux PrismTransport PrismTestSupport)

add_subdirectory(H2Mux)
target_link_libraries(H2MuxEngineRetirementTest PRIVATE PrismProtocolMux)
foreach(_case IN ITEMS H2MuxReadLifetimeTest H2MuxWriteLifetimeTest
        H2MuxRequestAdmissionTest)
    target_link_libraries(${_case} PRIVATE PrismProtocolMux)
endforeach()
add_subdirectory(Smux)
add_subdirectory(Yamux)

AddPrismTest(Mux/RootFinish.cpp MuxRootFinishTest)
target_sources(MuxRootFinishTest PRIVATE Mux/RootAccess.hpp)
target_link_libraries(MuxRootFinishTest PRIVATE
    PrismFoundation PrismTransport PrismProtocolMux)
AddPrismTest(Mux/ResetFail.cpp MuxResetFailureTest)
target_include_directories(MuxResetFailureTest PRIVATE "${PROJECT_SOURCE_DIR}/Src")
target_link_libraries(MuxResetFailureTest PRIVATE
    PrismFoundation PrismLifecycle PrismIngressContract PrismProtocolMux)
AddPrismTest(Mux/RootClose.cpp MuxRootCloseTest)
target_sources(MuxRootCloseTest PRIVATE Mux/RootAccess.hpp)
target_link_libraries(MuxRootCloseTest PRIVATE
    PrismFoundation PrismTransport PrismProtocolTrojan PrismProtocolMux
    PrismProtocolHttp2 PrismTestSupport)
AddPrismTest(Mux/SvcTest.cpp MuxServiceTest)
target_sources(MuxServiceTest PRIVATE
    Mux/BootPrio.cpp
    Mux/DialCancel.cpp
    Mux/BudgetTest.cpp
    Mux/RootAccess.hpp
    Mux/FailWire.hpp)
target_link_libraries(MuxServiceTest PRIVATE
    PrismAccount PrismFoundation PrismIngressContract PrismStreamContract PrismProtocolsCommon
    PrismLifecycle PrismTransport PrismProtocolHttp PrismProtocolShadowsocks2022 PrismProtocolSocks5
    PrismProtocolTrojan PrismProtocolMux PrismRuntime)

AddPrismPerfTest(../../../Performance/Protocol/Mux/SingFirst.cpp SingMuxFirstResponsePerf 60 RUN_SERIAL)
target_link_libraries(SingMuxFirstResponsePerf PRIVATE
    PrismAccount PrismFoundation PrismLifecycle PrismRuntime PrismTransport
    PrismProtocolTrojan PrismProtocolMux PrismTestSupport)

target_sources(MuxServiceTest PRIVATE Mux/SvcFail.hpp)
target_sources(MuxReadCompletionTest PRIVATE Mux/ReadFeed.hpp)
