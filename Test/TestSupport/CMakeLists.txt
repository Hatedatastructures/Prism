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
        Fixtures/Wire/Transport.hpp
        Fixtures/Runtime/RunHelp.hpp
        Fixtures/Runtime/RecogWire.hpp
        Fixtures/Wire/Ss2022Wire.hpp
        Fixtures/Wire/VmessWire.hpp
        Fixtures/Stream/MuxRoot.hpp
        Fixtures/Runtime/RootPrep.hpp
        Prism/Ingress/ProvAcct.hpp
        Prism/Provider/ProvBind.hpp
        Prism/Ingress/ProtocolIngress.hpp
        Prism/Provider/QuicMemDgram.hpp
        Prism/Provider/QuicFact.hpp
        Prism/Ingress/DiagEnv.hpp
        Benchmark/Bench.hpp
        Benchmark/PerfAlloc.hpp
        Clients/Gun/Session.hpp
        Clients/Http3/NativeClient.hpp
        Clients/Http3/Detail/ClientCallApi.hpp
        Clients/Http3/Detail/NativeClient.hpp
        Clients/TrustTunnel/Detail/ClientIo.hpp
        Clients/TrustTunnel/H2Client/Client.hpp
        Clients/TrustTunnel/H2Detail/ClientDriver.hpp
        Clients/TrustTunnel/Http2/Client.hpp
        Clients/Xhttp/ClientConnect.hpp
        Clients/Xhttp/ClientTls.hpp
        Clients/Xhttp/SplitClient.hpp
        Clients/Xhttp/StreamClient.hpp)
target_include_directories(PrismTestSupport INTERFACE
        ${CMAKE_SOURCE_DIR}
        ${CMAKE_SOURCE_DIR}/Include
        ${CMAKE_SOURCE_DIR}/Test)
target_link_libraries(PrismTestSupport INTERFACE
        PrismTestMemoryStream
        PrismFoundation
        PrismCrypto
        PrismDiagnostic
        PrismDiagnoseBackend
        PrismProtocolsCommon
        OpenSSL::SSL
        OpenSSL::Crypto
        Blake3C
        BoostSystemHeaderOnly)
