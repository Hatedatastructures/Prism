# Prism tests share only Prism-owned fixtures and test transports.
add_library(PrismTestMemoryStream STATIC EXCLUDE_FROM_ALL
        Fixtures/MemStream.cpp)
target_sources(PrismTestMemoryStream PRIVATE Fixtures/MemStream.hpp)
target_include_directories(PrismTestMemoryStream PUBLIC ${CMAKE_SOURCE_DIR}/Test)
target_link_libraries(PrismTestMemoryStream PUBLIC PrismTransport)

add_library(PrismTestSupport INTERFACE)
target_compile_definitions(PrismTestSupport INTERFACE
        PRISM_TEST_REPO_ROOT="${CMAKE_SOURCE_DIR}")
target_sources(PrismTestSupport INTERFACE
        Fixtures/ByteText.hpp
        Fixtures/Hash.hpp
        Fixtures/Transport.hpp
        Fixtures/PortLease.hpp
        Fixtures/RunHelp.hpp
        Fixtures/RegAccess.hpp
        Fixtures/RecogWire.hpp
        Fixtures/Ss2022Wire.hpp
        Fixtures/VmessWire.hpp
        Fixtures/StreamFact.hpp
        Fixtures/MuxRoot.hpp
        Fixtures/RootPrep.hpp
        Prism/Account/Admission.hpp
        Prism/MockTrans.hpp
        Prism/ProvAcct.hpp
        Prism/ProvBind.hpp
        Prism/GenPublish.hpp
        Prism/Protocol/Ingress.hpp
        Prism/TuicFix.hpp
        Prism/TuicImpl.hpp
        Prism/Quic/MemDgram.hpp
        Prism/QuicFact.hpp
        Prism/Quic/StreamAct.hpp
        Prism/Diagnose/DiagEnv.hpp
        Tls/TlsServer.hpp
        Benchmark/Bench.hpp
        Benchmark/PerfAlloc.hpp
        Stress/StressHelp.hpp)
target_include_directories(PrismTestSupport INTERFACE
        ${CMAKE_SOURCE_DIR}
        ${CMAKE_SOURCE_DIR}/Include
        ${CMAKE_SOURCE_DIR}/Test)
target_link_libraries(PrismTestSupport INTERFACE
        PrismTestMemoryStream
        PrismFoundation
        PrismDiagnoseBackend
        PrismProtocolsCommon
        OpenSSL::SSL
        OpenSSL::Crypto
        Blake3C
        BoostSystemHeaderOnly)
