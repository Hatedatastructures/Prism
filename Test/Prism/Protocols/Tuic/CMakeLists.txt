# tuic 子模块测试
AddPrismTest(Datagram/PairTest.cpp TuicClientServerTest 1800 RUN_SERIAL)
target_sources(TuicClientServerTest PRIVATE Support/PairHelp.hpp)
target_link_libraries(TuicClientServerTest PRIVATE
    PrismFoundation PrismIoContracts PrismTransport PrismProtocolTuic PrismTestSupport)
if(PRISM_ENABLE_BENCHMARK)
    AddPrismPerfTest(../../../Performance/Protocol/Tuic/ClientSrv.cpp TuicClientServerPerf)
    target_sources(TuicClientServerPerf PRIVATE Support/PairHelp.hpp)
    target_link_libraries(TuicClientServerPerf PRIVATE PrismFoundation PrismIoContracts PrismTransport PrismProtocolTuic PrismTestSupport)
    AddPrismBenchmarkTest(../../Benchmark/Protocol/Tuic/DgramAlloc.cpp TuicDatagramAllocationProbe 1800 RUN_SERIAL)
    target_sources(TuicDatagramAllocationProbe PRIVATE
        ${PROJECT_SOURCE_DIR}/Test/TestSupport/Benchmark/PerfAlloc.cpp
        ${PROJECT_SOURCE_DIR}/Test/TestSupport/Benchmark/PerfAlloc.hpp)
    target_link_libraries(TuicDatagramAllocationProbe PRIVATE
        PrismFoundation PrismIoContracts PrismTransport PrismProtocolTuic PrismTestSupport)
    AddPrismBenchmarkTest(../../Benchmark/Protocol/Tuic/ReplyRoute.cpp TuicReplyEndpointRouteProbe 1800 RUN_SERIAL)
    target_sources(TuicReplyEndpointRouteProbe PRIVATE
        ${PROJECT_SOURCE_DIR}/Test/TestSupport/Benchmark/PerfAlloc.cpp
        ${PROJECT_SOURCE_DIR}/Test/TestSupport/Benchmark/PerfAlloc.hpp)
    target_link_libraries(TuicReplyEndpointRouteProbe PRIVATE
        PrismFoundation PrismProtocolTuic PrismTestSupport)
endif()
AddPrismTest(Connection/Errors.cpp TuicConnErrorMatrix)
target_link_libraries(TuicConnErrorMatrix PRIVATE PrismTransport PrismProtocolTuic PrismTestSupport)
AddPrismTest(Codec/DgramDeep.cpp TuicDgramDeep)
target_link_libraries(TuicDgramDeep PRIVATE PrismFoundation PrismTransport PrismProtocolQuic PrismProtocolTuic PrismTestSupport)
AddPrismTest(Datagram/ProvTest.cpp TuicDgramProviderTest)
target_link_libraries(TuicDgramProviderTest PRIVATE PrismFoundation PrismTransport PrismProtocolQuic PrismProtocolTuic PrismTestSupport)
AddPrismTest(Datagram/ErrorTest.cpp TuicDatagramErrorTest)
target_link_libraries(TuicDatagramErrorTest PRIVATE PrismFoundation PrismTransport PrismProtocolTuic PrismTestSupport)
target_compile_options(TuicDatagramErrorTest PRIVATE -O0 -fno-inline)
AddPrismTest(Codec/FuzzTest.cpp TuicCodecFuzzTest)
target_link_libraries(TuicCodecFuzzTest PRIVATE PrismProtocolTuic PrismTestSupport)
AddPrismTest(Codec/DeepTest.cpp TuicCodecDeepTest)
target_link_libraries(TuicCodecDeepTest PRIVATE PrismFoundation PrismProtocolTuic PrismTestSupport)
target_compile_options(TuicCodecDeepTest PRIVATE -O0 -fno-inline)
AddPrismTest(Codec/RoundTest.cpp TuicCodecRoundtripTest)
target_link_libraries(TuicCodecRoundtripTest PRIVATE PrismFoundation PrismProtocolTuic)
AddPrismTest(Connection/Session.cpp TuicConnSession)
target_link_libraries(TuicConnSession PRIVATE
    PrismAccount PrismFoundation PrismRuntime PrismTransport PrismProtocolHttp
    PrismProtocolShadowsocks2022 PrismProtocolSocks5 PrismProtocolTuic PrismTestSupport)

AddPrismTest(Connection/DgEndTest.cpp TuicTerminalReadTest)
target_sources(TuicTerminalReadTest PRIVATE
    Connection/ConEndTest.cpp
    Connection/FragRdTest.cpp
    Connection/AuthRdTest.cpp
    Connection/TermRead.hpp)
target_link_libraries(TuicTerminalReadTest PRIVATE
    PrismAccount
    PrismFoundation
    PrismIoContracts
    PrismTransport
    PrismProtocolTuic)

AddPrismTest(Admission/AdmitTest.cpp TuicAdmissionTest)
target_sources(TuicAdmissionTest PRIVATE Admission/ScriptIo.hpp Admission/AdmitHelp.hpp Admission/AdmitBase.hpp)
target_link_libraries(TuicAdmissionTest PRIVATE
    PrismAccount PrismFoundation PrismIoContracts PrismLifecycle PrismProtocolsCommon
    PrismProtocolHttp PrismProtocolShadowsocks2022 PrismProtocolSocks5 PrismRuntime
    PrismTransport PrismProtocolTuic PrismTestSupport)
AddPrismTest(Admission/CloseTest.cpp TuicAdmissionCloseTest)
target_sources(TuicAdmissionCloseTest PRIVATE Admission/ScriptIo.hpp Admission/AdmitHelp.hpp Admission/AdmitBase.hpp)
target_link_libraries(TuicAdmissionCloseTest PRIVATE
    PrismAccount PrismFoundation PrismIoContracts PrismLifecycle PrismProtocolsCommon
    PrismProtocolHttp PrismProtocolShadowsocks2022 PrismProtocolSocks5 PrismRuntime
    PrismTransport PrismProtocolTuic PrismTestSupport)

AddPrismTest(Admission/AssocTest.cpp TuicPersistentAssociationTest)
target_sources(TuicPersistentAssociationTest PRIVATE
    Admission/AssocHelp.hpp Admission/ReplyDTest.cpp Admission/ScriptIo.hpp
    Admission/AdmitHelp.hpp Admission/AdmitBase.hpp)
target_link_libraries(TuicPersistentAssociationTest PRIVATE
    PrismAccount PrismFoundation PrismIoContracts PrismLifecycle PrismProtocolsCommon
    PrismNet PrismProtocolHttp PrismProtocolShadowsocks2022 PrismProtocolSocks5 PrismRuntime
    PrismTransport PrismProtocolQuic PrismProtocolTuic PrismTestSupport)

AddPrismTest(Admission/FactTest.cpp TuicFactoryTest)
target_sources(TuicFactoryTest PRIVATE
    ${PROJECT_SOURCE_DIR}/Test/TestSupport/Prism/TuicFix.hpp)
target_link_libraries(
    TuicFactoryTest PRIVATE PrismFoundation PrismAccount PrismTransport PrismNet
                            PrismRuntime PrismProtocolQuic PrismProtocolQuicNative
                            PrismProtocolMux PrismProtocolTuic PrismTestSupport)
