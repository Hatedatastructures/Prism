# Prism tests share only Prism-owned fixtures and test transports.
add_library(PrismTestMemoryStream STATIC EXCLUDE_FROM_ALL
        Fixtures/Stream/MemStream.cpp)
target_sources(PrismTestMemoryStream PRIVATE Fixtures/Stream/MemStream.hpp)
target_include_directories(PrismTestMemoryStream PUBLIC ${CMAKE_SOURCE_DIR}/Test)
target_link_libraries(PrismTestMemoryStream PUBLIC PrismTransport)

add_library(PrismTestSupport INTERFACE)
target_compile_definitions(PrismTestSupport INTERFACE
        PRISM_TEST_REPO_ROOT="${CMAKE_SOURCE_DIR}")
target_sources(PrismTestSupport INTERFACE
        Fixtures/Stream/ByteText.hpp
        Fixtures/Stream/Hash.hpp
        Fixtures/Wire/Transport.hpp
        Fixtures/Runtime/PortLease.hpp
        Fixtures/Runtime/RunHelp.hpp
        Fixtures/Runtime/RegAccess.hpp
        Fixtures/Runtime/RecogWire.hpp
        Fixtures/Wire/Ss2022Wire.hpp
        Fixtures/Wire/VmessWire.hpp
        Fixtures/Wire/StreamFact.hpp
        Fixtures/Stream/MuxRoot.hpp
        Fixtures/Runtime/RootPrep.hpp
        Prism/Ingress/AccountAdmission.hpp
        Prism/Ingress/MockTrans.hpp
        Prism/Ingress/ProvAcct.hpp
        Prism/Provider/ProvBind.hpp
        Prism/Ingress/GenPublish.hpp
        Prism/Ingress/ProtocolIngress.hpp
        Prism/Provider/TuicFix.hpp
        Prism/Provider/TuicImpl.hpp
        Prism/Provider/QuicMemDgram.hpp
        Prism/Provider/QuicFact.hpp
        Prism/Provider/QuicStreamAct.hpp
        Prism/Ingress/DiagEnv.hpp
        Support/TlsServer.hpp
        Benchmark/Bench.hpp
        Benchmark/PerfAlloc.hpp
        Support/StressHelp.hpp)
target_include_directories(PrismTestSupport INTERFACE
        ${CMAKE_SOURCE_DIR}
        ${CMAKE_SOURCE_DIR}/Include
        ${CMAKE_SOURCE_DIR}/Test)
target_link_libraries(PrismTestSupport INTERFACE
        PrismTestMemoryStream
        PrismFoundation
        PrismDiagnostic
        PrismDiagnoseBackend
        PrismProtocolsCommon
        OpenSSL::SSL
        OpenSSL::Crypto
        Blake3C
        BoostSystemHeaderOnly)
