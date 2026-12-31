set(_mux_root_fixture_targets)

if(PRISM_ENABLE_BENCHMARK)
    AddPrismPerfTest(../../../Performance/Protocol/Mux/Multi/MuxPerf.cpp)
    target_link_libraries(MuxPerf PRIVATE PrismFoundation PrismAccount PrismIoContracts
        PrismIngressContract PrismTransport PrismProtocolHttp PrismProtocolShadowsocks2022
        PrismProtocolSocks5 PrismProtocolMux PrismProtocolTrojan PrismProtocolHttp2
        PrismRuntime PrismTestSupport)
    AddPrismPerfTest(../../../Performance/Protocol/Mux/Multi/H2Multi.cpp H2MuxMultiStreamPerf)
    target_sources(H2MuxMultiStreamPerf PRIVATE ../../../Performance/Protocol/Mux/Multi/CpuTime.hpp)
    target_link_libraries(H2MuxMultiStreamPerf PRIVATE PrismFoundation PrismTransport
        PrismProtocolHttp2 PrismProtocolMux PrismTestSupport)
    AddPrismPerfTest(../../../Performance/Protocol/Mux/Smux/SmuxMulti.cpp SmuxMultiStreamPerf 300 RUN_SERIAL)
    target_sources(SmuxMultiStreamPerf PRIVATE
        ../../../Performance/Protocol/Mux/Smux/SmuxDiag.hpp)
    target_link_libraries(SmuxMultiStreamPerf PRIVATE PrismFoundation PrismTransport
        PrismProtocolMux PrismTestSupport)
    AddPrismPerfTest(../../../Performance/Protocol/Mux/Yamux/YamuxMulti.cpp YamuxMultiStreamPerf 300 RUN_SERIAL)
    target_sources(YamuxMultiStreamPerf PRIVATE
        ../../../Performance/Protocol/Mux/Yamux/YamuxAux.hpp
        ../../../Performance/Protocol/Mux/Yamux/YamuxDiag.hpp
        ../../../Performance/Protocol/Mux/Multi/CpuTime.hpp)
    target_link_libraries(YamuxMultiStreamPerf PRIVATE PrismFoundation PrismTransport
        PrismProtocolMux PrismTestSupport)
    AddPrismPerfTest(../../../Performance/Protocol/Mux/Multi/RootMatrix.cpp MuxRealRootMatrix 300 RUN_SERIAL)
    target_link_libraries(MuxRealRootMatrix PRIVATE
        PrismFoundation PrismAccount PrismIoContracts PrismIngressContract PrismLifecycle
        PrismTransport PrismProtocolHttp PrismProtocolShadowsocks2022 PrismProtocolSocks5
        PrismProtocolHttp2 PrismProtocolMux PrismProtocolTrojan PrismRuntime PrismTestSupport)
    AddPrismPerfTest(../../../Performance/Protocol/Mux/Yamux/TopoPerf.cpp MuxEgressTopologyPerf)
    target_sources(MuxEgressTopologyPerf PRIVATE Topo/TopoSelect.hpp
        ../../../Performance/Protocol/Mux/Smux/TopoData.hpp)
    target_link_libraries(MuxEgressTopologyPerf PRIVATE
        PrismFoundation PrismAccount PrismIoContracts PrismIngressContract PrismLifecycle
        PrismTransport PrismProtocolHttp PrismProtocolShadowsocks2022 PrismProtocolSocks5
        PrismProtocolHttp2 PrismProtocolMux PrismProtocolTrojan PrismRuntime PrismTestSupport)
    AddPrismPerfTest(../../../Performance/Protocol/Mux/Multi/SingFirst.cpp SingMuxFirstResponsePerf 60 RUN_SERIAL)
    target_link_libraries(SingMuxFirstResponsePerf PRIVATE
        PrismAccount PrismFoundation PrismLifecycle PrismRuntime PrismTransport
        PrismProtocolTrojan PrismProtocolMux PrismTestSupport)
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
