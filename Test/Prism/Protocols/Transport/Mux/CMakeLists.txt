AddPrismTest(Codec/CodecTest.cpp MuxCodecTest)
target_link_libraries(MuxCodecTest PRIVATE PrismProtocolMux PrismTestSupport)
AddPrismTest(Codec/AnyWire.cpp AnytlsWireTest)
target_include_directories(AnytlsWireTest PRIVATE "${PROJECT_SOURCE_DIR}/Src")
target_link_libraries(AnytlsWireTest PRIVATE PrismProtocolMux)

AddPrismTest(State/RootWake.cpp MuxRealRootWakeTest 60)
target_sources(MuxRealRootWakeTest PRIVATE State/RootState.hpp)
target_link_libraries(MuxRealRootWakeTest PRIVATE
    PrismFoundation PrismAccount PrismIoContracts PrismIngressContract PrismLifecycle
    PrismTransport PrismProtocolHttp PrismProtocolShadowsocks2022 PrismProtocolSocks5
    PrismProtocolHttp2 PrismProtocolMux PrismProtocolTrojan PrismRuntime PrismTestSupport)

AddPrismTest(Root/RootLife.cpp MuxRealRootLifecycleTest 60)
target_link_libraries(MuxRealRootLifecycleTest PRIVATE
    PrismFoundation PrismAccount PrismIoContracts PrismIngressContract PrismLifecycle
    PrismTransport PrismProtocolHttp PrismProtocolShadowsocks2022 PrismProtocolSocks5
    PrismProtocolHttp2 PrismProtocolMux PrismProtocolTrojan PrismRuntime PrismTestSupport)
set(_mux_root_fixture_targets MuxRealRootLifecycleTest)

if(PRISM_ENABLE_BENCHMARK)
    AddPrismPerfTest(../../../../Performance/Protocol/Mux/Multi/MuxPerf.cpp)
    target_link_libraries(MuxPerf PRIVATE PrismFoundation PrismAccount PrismIoContracts
        PrismIngressContract PrismTransport PrismProtocolHttp PrismProtocolShadowsocks2022
        PrismProtocolSocks5 PrismProtocolMux PrismProtocolTrojan PrismProtocolHttp2
        PrismRuntime PrismTestSupport)
    AddPrismPerfTest(../../../../Performance/Protocol/Mux/Multi/H2Multi.cpp H2MuxMultiStreamPerf)
    target_sources(H2MuxMultiStreamPerf PRIVATE ../../../../Performance/Protocol/Mux/Multi/CpuTime.hpp)
    target_link_libraries(H2MuxMultiStreamPerf PRIVATE PrismFoundation PrismTransport
        PrismProtocolHttp2 PrismProtocolMux PrismTestSupport)
    AddPrismPerfTest(../../../../Performance/Protocol/Mux/Smux/SmuxMulti.cpp SmuxMultiStreamPerf 300 RUN_SERIAL)
    target_sources(SmuxMultiStreamPerf PRIVATE
        ../../../../Performance/Protocol/Mux/Smux/SmuxDiag.hpp)
    target_link_libraries(SmuxMultiStreamPerf PRIVATE PrismFoundation PrismTransport
        PrismProtocolMux PrismTestSupport)
    AddPrismPerfTest(../../../../Performance/Protocol/Mux/Yamux/YamuxMulti.cpp YamuxMultiStreamPerf 300 RUN_SERIAL)
    target_sources(YamuxMultiStreamPerf PRIVATE
        ../../../../Performance/Protocol/Mux/Yamux/YamuxAux.hpp
        ../../../../Performance/Protocol/Mux/Yamux/YamuxDiag.hpp
        ../../../../Performance/Protocol/Mux/Multi/CpuTime.hpp)
    target_link_libraries(YamuxMultiStreamPerf PRIVATE PrismFoundation PrismTransport
        PrismProtocolMux PrismTestSupport)
    AddPrismPerfTest(../../../../Performance/Protocol/Mux/Multi/RootMatrix.cpp MuxRealRootMatrix 300 RUN_SERIAL)
    target_link_libraries(MuxRealRootMatrix PRIVATE
        PrismFoundation PrismAccount PrismIoContracts PrismIngressContract PrismLifecycle
        PrismTransport PrismProtocolHttp PrismProtocolShadowsocks2022 PrismProtocolSocks5
        PrismProtocolHttp2 PrismProtocolMux PrismProtocolTrojan PrismRuntime PrismTestSupport)
    AddPrismPerfTest(../../../../Performance/Protocol/Mux/Yamux/TopoPerf.cpp MuxEgressTopologyPerf)
    target_sources(MuxEgressTopologyPerf PRIVATE Topo/TopoSelect.hpp
        ../../../../Performance/Protocol/Mux/Smux/TopoData.hpp)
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
        Root/RootFix.hpp
        Root/RootDiag.hpp
        State/RootState.hpp
        Root/RootMetric.hpp
        Cause/MuxClient.hpp
        Cause/H2Metric.hpp
        State/RootTrace.hpp
        State/RootXfer.hpp
        Boot/AcceptKit.hpp
        State/RootWork.hpp
        State/RootStats.hpp
        Cause/MatrixCtrl.hpp
        Read/PathObs.hpp
        Read/PinCore.hpp
        Session/TopoEgress.hpp
        Topo/TopoModes.hpp)
endforeach()

AddPrismTest(Session/SessTest.cpp MuxSessionTest)
target_sources(MuxSessionTest PRIVATE Session/SessKit.hpp)
target_link_libraries(MuxSessionTest PRIVATE
    PrismTransport PrismProtocolMux PrismLifecycle PrismTestSupport)
target_compile_options(MuxSessionTest PRIVATE -O0 -fno-inline)

AddPrismTest(Boot/AcceptProp.cpp MuxAcceptTest)
target_sources(MuxAcceptTest PRIVATE Session/SessKit.hpp)
target_link_libraries(MuxAcceptTest PRIVATE PrismTransport PrismProtocolMux PrismLifecycle PrismTestSupport)

AddPrismTest(Topo/YamuxFlow.cpp MuxYamuxFlowControlTest)
target_sources(MuxYamuxFlowControlTest PRIVATE Session/SessKit.hpp)
target_link_libraries(MuxYamuxFlowControlTest PRIVATE
    PrismTransport PrismProtocolMux PrismLifecycle PrismTestSupport)

AddPrismTest(Read/ReadDone.cpp MuxReadCompletionTest)
target_include_directories(MuxReadCompletionTest PRIVATE "${PROJECT_SOURCE_DIR}/Src")
target_link_libraries(MuxReadCompletionTest PRIVATE PrismFoundation PrismTransport
    PrismIoContracts PrismNetworkModel PrismNet PrismProtocolHttp2 PrismProtocolMux)

AddPrismTest(Session/StreamStop.cpp MuxStreamCancellationTest)
target_sources(MuxStreamCancellationTest PRIVATE Boot/CancelExec.cpp)
target_link_libraries(MuxStreamCancellationTest PRIVATE
    PrismFoundation PrismLifecycle PrismProtocolMux PrismTransport)

AddPrismTest(Cause/EndCause.cpp MuxTeardownCauseTest)
target_link_libraries(MuxTeardownCauseTest PRIVATE PrismFoundation PrismTransport
    PrismIoContracts PrismIngressContract PrismProtocolMux)

AddPrismTest(Codec/SessDeep2.cpp MuxSessionDeep2)
target_link_libraries(MuxSessionDeep2 PRIVATE
    PrismTransport PrismProtocolMux PrismLifecycle PrismTestSupport)
target_compile_options(MuxSessionDeep2 PRIVATE -O0 -fno-inline)

AddPrismTest(Codec/SessDeep.cpp MuxSessionDeep)
target_link_libraries(MuxSessionDeep PRIVATE PrismTransport PrismProtocolMux PrismTestSupport)
target_compile_options(MuxSessionDeep PRIVATE -O0 -fno-inline)

AddPrismTest(Topo/WriteSpec.cpp MuxWriteContract)
target_sources(MuxWriteContract PRIVATE Topo/WriteLife.cpp)
target_link_libraries(MuxWriteContract PRIVATE PrismFoundation PrismTransport PrismProtocolMux PrismTestSupport)

AddPrismTest(Topo/WriteProg.cpp MuxSingWriteProgressTest)
target_link_libraries(MuxSingWriteProgressTest PRIVATE
    PrismFoundation PrismIoContracts PrismNetworkModel PrismTransport PrismProtocolMux)

AddPrismTest(Cause/OwnerAudit.cpp MuxOwnershipAuditTest)
target_sources(MuxOwnershipAuditTest PRIVATE Session/SessKit.hpp Read/RootAccess.hpp)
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

AddPrismTest(Root/RootFinish.cpp MuxRootFinishTest)
target_sources(MuxRootFinishTest PRIVATE Read/RootAccess.hpp)
target_link_libraries(MuxRootFinishTest PRIVATE
    PrismFoundation PrismTransport PrismProtocolMux)
AddPrismTest(Read/ResetFail.cpp MuxResetFailureTest)
target_include_directories(MuxResetFailureTest PRIVATE "${PROJECT_SOURCE_DIR}/Src")
target_link_libraries(MuxResetFailureTest PRIVATE
    PrismFoundation PrismLifecycle PrismIngressContract PrismProtocolMux)
AddPrismTest(Root/RootClose.cpp MuxRootCloseTest)
target_sources(MuxRootCloseTest PRIVATE Read/RootAccess.hpp)
target_link_libraries(MuxRootCloseTest PRIVATE
    PrismFoundation PrismTransport PrismProtocolTrojan PrismProtocolMux
    PrismProtocolHttp2 PrismTestSupport)
AddPrismTest(Session/SvcTest.cpp MuxServiceTest)
target_sources(MuxServiceTest PRIVATE
    Boot/BootPrio.cpp
    Boot/DialCancel.cpp
    Boot/BudgetTest.cpp
    Read/RootAccess.hpp
    Cause/FailWire.hpp)
target_link_libraries(MuxServiceTest PRIVATE
    PrismAccount PrismFoundation PrismIngressContract PrismStreamContract PrismProtocolsCommon
    PrismLifecycle PrismTransport PrismProtocolHttp PrismProtocolShadowsocks2022 PrismProtocolSocks5
    PrismProtocolTrojan PrismProtocolMux PrismRuntime)

AddPrismPerfTest(../../../../Performance/Protocol/Mux/Multi/SingFirst.cpp SingMuxFirstResponsePerf 60 RUN_SERIAL)
target_link_libraries(SingMuxFirstResponsePerf PRIVATE
    PrismAccount PrismFoundation PrismLifecycle PrismRuntime PrismTransport
    PrismProtocolTrojan PrismProtocolMux PrismTestSupport)

target_sources(MuxServiceTest PRIVATE Session/SvcFail.hpp)
target_sources(MuxReadCompletionTest PRIVATE Read/ReadFeed.hpp)
