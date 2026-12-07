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
target_sources(DatagramServiceTest PRIVATE Datagram/SvcHelp.hpp Datagram/CidProp.cpp)


AddPrismTest(Quic/Gateway/CidRegTest.cpp QuicConnectionRegistryTest)
target_sources(QuicConnectionRegistryTest PRIVATE ../../../TestSupport/Prism/Provider/QuicFact.hpp Quic/Gateway/CidOwners.hpp)
target_link_libraries(QuicConnectionRegistryTest PRIVATE
    PrismFoundation PrismTransport PrismProtocolQuic PrismProtocolQuicNative
    PrismDatagramContract PrismIngressContract PrismBoundary PrismTestSupport)

AddPrismTest(Quic/Gateway/GateLife.cpp QuicGatewayLifecycleTest)
target_link_libraries(QuicGatewayLifecycleTest PRIVATE PrismBoundary)

# 同一 owner 的正式职责头与行为场景，复用既有 target。
target_sources(QuicConnectionRegistryTest PRIVATE
    Quic/Hold/GenBind.cpp
    Quic/Routing/RouteTest.cpp
    Quic/Routing/PeerMove.cpp
    Quic/Routing/OwnerTest.cpp
)

AddPrismTest(Quic/Routing/HolTest.cpp QuicReceiveHolTest)
target_sources(QuicReceiveHolTest PRIVATE
    Quic/Gateway/FinAckTest.cpp
    Quic/Hold/HolHelp.hpp
    Quic/Hold/HolCommon.hpp
    Quic/Gateway/AReadGate.hpp
    Quic/Hold/HolFactory.hpp
    Quic/Hold/HolRuntime.hpp
    ../../../TestSupport/Prism/Provider/QuicFact.hpp)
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

target_sources(QuicReceiveHolTest PRIVATE Quic/Routing/HolState.hpp)
