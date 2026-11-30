# Boundary 子模块测试
AddPrismTest(Datagram/BoundaryTest.cpp DatagramBoundaryTest)
target_link_libraries(DatagramBoundaryTest PRIVATE PrismBoundary PrismNet)
target_sources(DatagramBoundaryTest PRIVATE Datagram/SmallUsoTest.cpp)

AddPrismTest(Datagram/ServiceTest.cpp DatagramServiceTest)
target_link_libraries(DatagramServiceTest PRIVATE
    PrismFoundation PrismTransport PrismNet PrismRuntime PrismComposition
    PrismProtocolSocks5 PrismProtocolVless PrismProtocolQuic PrismProtocolQuicNative
    PrismProtocolAnytls PrismProtocolTrojan PrismProtocolVmess
    PrismBoundary PrismTestSupport)
target_sources(DatagramServiceTest PRIVATE Datagram/ServiceTestSupport.hpp)

AddPrismTest(Dispatch/DispatcherTest.cpp BoundaryDispatcherTest)
target_link_libraries(BoundaryDispatcherTest PRIVATE
    PrismBoundary PrismFoundation PrismDatagramContract PrismIngressContract
    PrismIngressModel PrismTestSupport)

AddPrismTest(Quic/CidRegistryTest.cpp QuicConnectionRegistryTest)
target_sources(QuicConnectionRegistryTest PRIVATE ../../TestSupport/Prism/QuicFactory.hpp)
target_link_libraries(QuicConnectionRegistryTest PRIVATE
    PrismFoundation PrismTransport PrismProtocolQuic PrismProtocolQuicNative
    PrismDatagramContract PrismIngressContract PrismBoundary PrismTestSupport)

AddPrismTest(Quic/GatewayLifecycleTest.cpp QuicGatewayLifecycleTest)
target_link_libraries(QuicGatewayLifecycleTest PRIVATE PrismBoundary)

# 同一 owner 的正式职责头与行为场景，复用既有 target。
target_sources(QuicConnectionRegistryTest PRIVATE
    Quic/GenerationBindingTest.cpp
    Quic/KnownRouteTest.cpp
    Quic/PeerMigrationTest.cpp
    Quic/RegistryOwnerTest.cpp
)

AddPrismTest(Quic/NativeReceiveHolPerfTest.cpp QuicReceiveHolPerfTest)
target_sources(QuicReceiveHolPerfTest PRIVATE
    Quic/NativeReceiveHolTestSupport.hpp
    ../../TestSupport/Prism/QuicFactory.hpp)
target_link_libraries(QuicReceiveHolPerfTest PRIVATE
    PrismFoundation PrismTransport PrismBoundary
    PrismProtocolQuic PrismProtocolQuicNative
    PrismDatagramContract PrismIngressContract
    OpenSSL::SSL OpenSSL::Crypto Threads::Threads)
if (CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
    if (CMAKE_BUILD_TYPE STREQUAL "Debug")
        target_compile_options(QuicReceiveHolPerfTest PRIVATE -U_FORTIFY_SOURCE)
    else()
        target_compile_options(QuicReceiveHolPerfTest PRIVATE -O3)
    endif()
endif()
