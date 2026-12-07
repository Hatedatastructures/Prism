# hysteria2 子模块测试
if(PRISM_ENABLE_BENCHMARK)
    AddPrismPerfTest(../../../../Performance/Protocol/Proxy/Baseline/Hy2ClientSrv.cpp Hysteria2ClientServerPerf)
    target_sources(Hysteria2ClientServerPerf PRIVATE ../../../../Performance/Protocol/Proxy/Baseline/Hysteria2PeerKit.hpp)
    target_link_libraries(Hysteria2ClientServerPerf PRIVATE PrismFoundation PrismIoContracts PrismTransport PrismProtocolHysteria2 PrismProtocolQuic PrismTestSupport)
    AddPrismBenchmarkTest(../../../Benchmark/Protocol/Proxy/Codec/Hy2FragProbe.cpp Hysteria2FragmentReassemblyProbe 1800 RUN_SERIAL)
    target_sources(Hysteria2FragmentReassemblyProbe PRIVATE
        ${PROJECT_SOURCE_DIR}/Test/TestSupport/Benchmark/PerfAlloc.cpp
        ${PROJECT_SOURCE_DIR}/Test/TestSupport/Benchmark/PerfAlloc.hpp)
    target_link_libraries(Hysteria2FragmentReassemblyProbe PRIVATE PrismProtocolHysteria2)
    AddPrismPerfTest(../../../../Performance/Protocol/Proxy/Baseline/Hy2FragPerf.cpp Hysteria2FragmentReassemblyPerf)
    target_link_libraries(Hysteria2FragmentReassemblyPerf PRIVATE PrismFoundation PrismTransport
        PrismProtocolHysteria2 PrismProtocolQuic PrismTestSupport)
endif()
AddPrismTest(Connection/ErrMatrix.cpp Hysteria2ConnErrorMatrix)
target_sources(Hysteria2ConnErrorMatrix PRIVATE Connection/ConnIo.hpp)
target_link_libraries(Hysteria2ConnErrorMatrix PRIVATE
    PrismFoundation
    PrismTransport
    PrismProtocolHysteria2
    PrismTestSupport)
AddPrismTest(Connection/EndTest.cpp Hysteria2ConnEndTest)
target_link_libraries(Hysteria2ConnEndTest PRIVATE
    PrismAccount
    PrismFoundation
    PrismIoContracts
    PrismTransport
    PrismProtocolHysteria2)
AddPrismTest(Connection/ExecSplit.cpp Hysteria2ConnSession)
target_include_directories(Hysteria2ConnSession PRIVATE ${PROJECT_SOURCE_DIR}/Src)
target_link_libraries(Hysteria2ConnSession PRIVATE
    PrismAccount
    PrismComposition
    PrismFoundation
    PrismIngressContract
    PrismNet
    PrismProtocolHysteria2
    PrismProtocolHttp3
    PrismProtocolQuic
    PrismProtocolQuicNative
    PrismRuntime
    PrismTestSupport
    PrismTransport
)
AddPrismTest(Session/Session.cpp Hysteria2DgramSession)
target_sources(Hysteria2DgramSession PRIVATE Fragment/Provider.cpp)
target_link_libraries(Hysteria2DgramSession PRIVATE PrismFoundation PrismTransport PrismProtocolHysteria2 PrismProtocolQuic PrismTestSupport)
AddPrismTest(Fragment/FragTest.cpp Hysteria2FragmentTest)
target_link_libraries(Hysteria2FragmentTest PRIVATE PrismProtocolHysteria2 PrismTestSupport)
AddPrismTest(Fragment/ErrorTest.cpp Hysteria2DatagramErrorTest)
target_link_libraries(Hysteria2DatagramErrorTest PRIVATE PrismFoundation PrismTransport PrismProtocolHysteria2 PrismTestSupport)
target_compile_options(Hysteria2DatagramErrorTest PRIVATE -O0 -fno-inline)
AddPrismTest(Codec/FuzzTest.cpp Hysteria2CodecFuzzTest)
target_link_libraries(Hysteria2CodecFuzzTest PRIVATE PrismProtocolHysteria2 PrismTestSupport)
AddPrismTest(Codec/DeepTest.cpp Hysteria2CodecDeepTest)
target_include_directories(Hysteria2CodecDeepTest PRIVATE ${PROJECT_SOURCE_DIR}/Src)
target_link_libraries(Hysteria2CodecDeepTest PRIVATE PrismFoundation PrismProtocolHysteria2 PrismTestSupport)
target_compile_options(Hysteria2CodecDeepTest PRIVATE -O0 -fno-inline)
AddPrismTest(Codec/RoundTest.cpp Hysteria2RoundtripTest)
target_include_directories(Hysteria2RoundtripTest PRIVATE ${PROJECT_SOURCE_DIR}/Src)
target_link_libraries(Hysteria2RoundtripTest PRIVATE PrismFoundation PrismProtocolHysteria2)
# Hysteria2 HTTP/3 认证 owner 契约测试。
AddPrismTest(Admission/H3AuthTest.cpp Hysteria2Http3AuthTest)
target_link_libraries(Hysteria2Http3AuthTest PRIVATE
    PrismAccount PrismProtocolHysteria2 PrismRuntime PrismTestSupport)
AddPrismTest(Admission/AdmitTest.cpp Hysteria2AdmissionTest)
target_sources(Hysteria2AdmissionTest PRIVATE Admission/AdmitKit.hpp)
target_link_libraries(Hysteria2AdmissionTest PRIVATE PrismAccount PrismFoundation
    PrismIoContracts PrismLifecycle PrismProtocolHysteria2
    PrismProtocolQuic PrismRuntime
    PrismTestSupport PrismTransport)
AddPrismTest(Admission/BindSvc.cpp Hysteria2AssociationBindingTest)
target_link_libraries(Hysteria2AssociationBindingTest PRIVATE PrismComposition PrismFoundation PrismAccount
    PrismNet PrismIngressContract PrismProtocolQuic PrismProtocolQuicNative)
AddPrismTest(Assoc/EndTest.cpp Hysteria2DgramEndTest)
target_sources(Hysteria2DgramEndTest PRIVATE
    Assoc/AssocKit.hpp Fragment/SendProbe.hpp Session/UdpWire.hpp)
target_link_libraries(Hysteria2DgramEndTest PRIVATE PrismAccount PrismFoundation
    PrismIoContracts
    PrismProtocolHysteria2 PrismProtocolHttp3Core PrismProtocolQuic
    PrismRuntime PrismTransport)
target_sources(Hysteria2AdmissionTest PRIVATE Assoc/AssocKit.hpp)
AddPrismTest(Fragment/KeepAssoc.cpp Hysteria2PersistentAssociationTest)
target_sources(Hysteria2PersistentAssociationTest PRIVATE Session/UdpIo.hpp Assoc/AssocWatch.hpp)
target_link_libraries(Hysteria2PersistentAssociationTest PRIVATE PrismAccount PrismFoundation PrismNet
    PrismIoContracts PrismProtocolHysteria2 PrismProtocolHttp3Core PrismProtocolQuic PrismRuntime PrismTestSupport PrismTransport)
AddPrismTest(Assoc/CapTest.cpp Hysteria2DatagramCapacityTest)
target_sources(Hysteria2DatagramCapacityTest PRIVATE
    Assoc/AssocKit.hpp Session/Sequence.hpp)
target_link_libraries(Hysteria2DatagramCapacityTest PRIVATE PrismAccount PrismFoundation PrismIoContracts
    PrismProtocolHysteria2 PrismProtocolHttp3Core PrismProtocolQuic PrismRuntime PrismTestSupport PrismTransport)
AddPrismTest(Connection/ReqEndTest.cpp Hysteria2RequestEndTest)
target_link_libraries(Hysteria2RequestEndTest PRIVATE
    PrismAccount
    PrismFoundation
    PrismIoContracts
    PrismLifecycle
    PrismNet
    PrismProtocolHysteria2
    PrismProtocolQuic
    PrismRuntime
    PrismTestSupport
    PrismTransport
)
