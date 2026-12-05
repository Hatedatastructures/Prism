# Boundary 子模块测试
AddPrismTest(Datagram/DgramTest.cpp DatagramBoundaryTest)
target_link_libraries(DatagramBoundaryTest PRIVATE PrismBoundary PrismNet)
target_sources(DatagramBoundaryTest PRIVATE Datagram/UsoTest.cpp Datagram/RxDepth.cpp)
target_include_directories(DatagramBoundaryTest PRIVATE "${PROJECT_SOURCE_DIR}/Src")

AddPrismTest(Datagram/SvcTest.cpp DatagramServiceTest)
target_link_libraries(DatagramServiceTest PRIVATE
    PrismFoundation PrismTransport PrismNet PrismRuntime PrismComposition
    PrismProtocolSocks5 PrismProtocolVless PrismProtocolQuic PrismProtocolQuicNative
    PrismProtocolAnytls PrismProtocolTrojan PrismProtocolVmess
    PrismBoundary PrismTestSupport)
target_sources(DatagramServiceTest PRIVATE Datagram/SvcHelp.hpp)

AddPrismTest(Dispatch/DispTest.cpp BoundaryDispatcherTest)
target_link_libraries(BoundaryDispatcherTest PRIVATE
    PrismBoundary PrismFoundation PrismDatagramContract PrismIngressContract
    PrismIngressModel PrismTestSupport)

AddPrismTest(Quic/CidRegTest.cpp QuicConnectionRegistryTest)
target_sources(QuicConnectionRegistryTest PRIVATE ../../TestSupport/Prism/QuicFact.hpp Quic/CidOwners.hpp)
target_link_libraries(QuicConnectionRegistryTest PRIVATE
    PrismFoundation PrismTransport PrismProtocolQuic PrismProtocolQuicNative
    PrismDatagramContract PrismIngressContract PrismBoundary PrismTestSupport)

AddPrismTest(Quic/GateLife.cpp QuicGatewayLifecycleTest)
target_link_libraries(QuicGatewayLifecycleTest PRIVATE PrismBoundary)

# 同一 owner 的正式职责头与行为场景，复用既有 target。
target_sources(QuicConnectionRegistryTest PRIVATE
    Quic/GenBind.cpp
    Quic/RouteTest.cpp
    Quic/PeerMove.cpp
    Quic/OwnerTest.cpp
)

AddPrismTest(Quic/HolTest.cpp QuicReceiveHolTest)
target_sources(QuicReceiveHolTest PRIVATE
    Quic/FinAckTest.cpp
    Quic/HolHelp.hpp
    Quic/HolCommon.hpp
    Quic/AReadGate.hpp
    Quic/HolFactory.hpp
    Quic/HolRuntime.hpp
    ../../TestSupport/Prism/QuicFact.hpp)
target_link_libraries(QuicReceiveHolTest PRIVATE
    PrismFoundation PrismTransport PrismBoundary
    PrismProtocolQuic PrismProtocolQuicNative
    PrismDatagramContract PrismIngressContract
    OpenSSL::SSL OpenSSL::Crypto Threads::Threads)
if (CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
    if (CMAKE_BUILD_TYPE STREQUAL "Debug")
        target_compile_options(QuicReceiveHolTest PRIVATE -U_FORTIFY_SOURCE)
    else()
        target_compile_options(QuicReceiveHolTest PRIVATE -O3)
    endif()
endif()

target_sources(QuicReceiveHolTest PRIVATE Quic/HolState.hpp)
