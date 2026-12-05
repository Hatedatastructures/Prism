# transport 子模块测试
AddPrismTest(Decorators/WrapTest.cpp ConnDecoratorDeep)
target_link_libraries(ConnDecoratorDeep PRIVATE PrismFoundation PrismTransport PrismProtocolAnytls PrismProtocolGun
    PrismProtocolMux PrismProtocolReality PrismProtocolTuic)
target_compile_options(ConnDecoratorDeep PRIVATE -O0 -fno-inline)
AddPrismTest(Core/LayerTest.cpp TransmissionLayerTest)
AddPrismTest(Core/NotifyTest.cpp TransmissionHandlerTest)
target_link_libraries(TransmissionLayerTest PRIVATE
    PrismFoundation PrismIoContracts PrismProtocolsCommon PrismTransport PrismTestSupport)
target_include_directories(TransmissionLayerTest PRIVATE ${PROJECT_SOURCE_DIR}/Src)
target_sources(TransmissionLayerTest PRIVATE Core/Layer.hpp)
target_link_libraries(TransmissionHandlerTest PRIVATE PrismFoundation PrismTransport PrismTestSupport)
target_sources(TransmissionHandlerTest PRIVATE Core/Layer.hpp)
AddPrismTest(Core/LinkTest.cpp PrismTransmissionTest)
target_link_libraries(PrismTransmissionTest PRIVATE PrismFoundation PrismTransport PrismTestSupport)
AddPrismTest(Core/MockTest.cpp MockTransportContractTest)
target_link_libraries(MockTransportContractTest PRIVATE PrismFoundation PrismTransport PrismTestSupport)
AddPrismTest(Tls/NativeTest.cpp NativeTlsTest)
target_sources(NativeTlsTest PRIVATE Tls/LayerTest.cpp Tls/TlsProbe.hpp Tls/LayerFix.hpp)
target_link_libraries(NativeTlsTest PRIVATE PrismFoundation PrismTransport PrismTestSupport)
AddPrismTest(Tls/MixedTest.cpp MixedTlsEndpointsTest)
target_sources(MixedTlsEndpointsTest PRIVATE
    Tls/TlsFixture.hpp Tls/Transfer.hpp)
target_link_libraries(MixedTlsEndpointsTest PRIVATE PrismFoundation PrismTransport PrismTestSupport)
AddPrismTest(Tls/AllocTest.cpp FacadeAllocatorLifetimeTest)
target_sources(FacadeAllocatorLifetimeTest PRIVATE Tls/AllocCase.hpp)
target_link_libraries(FacadeAllocatorLifetimeTest PRIVATE PrismFoundation PrismTransport PrismTestSupport)
AddPrismTest(Tls/BatchTest.cpp TlsWriteBatchingTest)
target_include_directories(TlsWriteBatchingTest PRIVATE ${PROJECT_SOURCE_DIR}/Src)
target_link_libraries(TlsWriteBatchingTest PRIVATE PrismFoundation PrismTransport PrismTestSupport)
target_sources(TlsWriteBatchingTest PRIVATE Tls/Batch.hpp Tls/BatchCtx.hpp Tls/LayoutTest.cpp)
target_sources(TlsWriteBatchingTest PRIVATE Tls/Takeover.cpp Tls/Preview.cpp
    Tls/TlsAct.hpp Tls/TkFixture.hpp)
target_sources(TlsWriteBatchingTest PRIVATE Tls/ReadTest.cpp Tls/TlsAccess.hpp)
AddPrismTest(Tls/WriteAbort.cpp TlsFullWriteCancellationTest)
target_sources(TlsFullWriteCancellationTest PRIVATE
    Tls/TlsFixture.hpp Tls/TlsData.hpp Tls/AbortState.hpp Tls/AbortLog.hpp Core/CancelSock.hpp)
target_link_libraries(TlsFullWriteCancellationTest PRIVATE PrismFoundation PrismTransport PrismTestSupport)
AddPrismTest(Tls/RetireTest.cpp TlsSessionRetirementTest)
target_include_directories(TlsSessionRetirementTest PRIVATE ${PROJECT_SOURCE_DIR}/Src)
target_sources(TlsSessionRetirementTest PRIVATE Tls/Retire.hpp
    Tls/LiveTls.hpp Tls/LiveDecl.hpp Tls/TlsFixture.hpp
    Tls/Transfer.hpp)
target_link_libraries(TlsSessionRetirementTest PRIVATE PrismFoundation PrismTransport PrismTestSupport)

AddPrismTest(Core/AdaptTest.cpp TestPsmTransport)
target_link_libraries(TestPsmTransport PRIVATE PrismFoundation PrismTransport PrismRuntime PrismTestSupport)
AddPrismTest(Decorators/Preview.cpp PreviewTransportTest)
target_sources(PreviewTransportTest PRIVATE Decorators/PrefixMock.hpp)
AddPrismTest(Decorators/TlsTest.cpp EncryptedDecoratorTest)
AddPrismTest(Decorators/WriterTest.cpp)
target_sources(WriterTest PRIVATE Decorators/WriteProbe.hpp)
AddPrismTest(Core/DialTest.cpp ConnectorTest)
AddPrismTest(Reliable/TcpTest.cpp ReliableTransportTest)
AddPrismTest(Reliable/NotifyTest.cpp ReliableCallbackTest)
target_link_libraries(PreviewTransportTest PRIVATE PrismFoundation PrismIoContracts PrismTransport PrismTestSupport)
target_sources(PreviewTransportTest PRIVATE Core/Decorate.hpp Decorators/Replay.cpp)
target_link_libraries(EncryptedDecoratorTest PRIVATE
    PrismFoundation PrismIoContracts PrismTransport PrismTestSupport)
target_sources(EncryptedDecoratorTest PRIVATE Core/Decorate.hpp Decorators/TlsCases.hpp)
target_link_libraries(WriterTest PRIVATE PrismFoundation PrismTransport PrismTestSupport)
target_link_libraries(ConnectorTest PRIVATE PrismFoundation PrismTransport PrismTestSupport)
target_sources(ConnectorTest PRIVATE
    Core/Decorate.hpp Core/CancelSock.hpp Core/WriteAbort.cpp
    Core/Reentry.cpp Core/SlotCase.hpp)
target_link_libraries(ReliableTransportTest PRIVATE PrismFoundation PrismTransport PrismTestSupport)
target_sources(ReliableTransportTest PRIVATE Core/Decorate.hpp)
target_link_libraries(ReliableCallbackTest PRIVATE PrismFoundation PrismTransport PrismTestSupport)
AddPrismTest(Core/PipeTest.cpp TransportTest)
target_link_libraries(TransportTest PRIVATE PrismFoundation PrismTransport PrismTestSupport)
target_sources(TransportTest PRIVATE Memory/StreamTest.cpp)
target_sources(ReliableTransportTest PRIVATE Reliable/LimitTest.cpp)

AddPrismTest(Core/BenchTest.cpp BenchmarkResultTest)
target_link_libraries(BenchmarkResultTest PRIVATE PrismFoundation PrismTransport PrismTestSupport)
AddPrismTest(Core/FlowTest.cpp TransportCoverageTest)
target_link_libraries(TransportCoverageTest PRIVATE PrismFoundation PrismTransport PrismTestSupport)
target_compile_options(TestPsmTransport PRIVATE -O0 -fno-inline)
target_compile_options(PreviewTransportTest PRIVATE -O0 -fno-inline)
target_compile_options(EncryptedDecoratorTest PRIVATE -O0 -fno-inline)
target_compile_options(ConnectorTest PRIVATE -O0 -fno-inline)
target_compile_options(ReliableTransportTest PRIVATE -O0 -fno-inline)
target_compile_options(ReliableCallbackTest PRIVATE -O0 -fno-inline)

# _FORTIFY_SOURCE 影响 Boost.Asio endpoint 存储布局，socket 测试 TU 必须与生产库一致。
if (CMAKE_SYSTEM_NAME STREQUAL "Linux" AND CMAKE_CXX_COMPILER_ID STREQUAL "GNU")
    foreach(TransportFortifyTarget IN ITEMS TestPsmTransport)
        target_compile_options(${TransportFortifyTarget} PRIVATE
            "$<$<CONFIG:Debug>:-U_FORTIFY_SOURCE>"
            "$<$<CONFIG:Release>:-O1>"
            "$<$<CONFIG:RelWithDebInfo>:-O1>"
            "$<$<CONFIG:MinSizeRel>:-O1>")
    endforeach()
endif()





# 同一 owner 的正式职责头与行为场景，复用既有 target。
target_sources(TransmissionLayerTest PRIVATE
    Decorators/Activity.cpp
    Decorators/CloseTest.cpp Decorators/CloseCase.hpp Decorators/CloseProbe.hpp
    Decorators/WaitTest.cpp
    Core/Control.cpp
)

AddPrismTest(Core/StreamTest.cpp ByteStreamResourceTest)
target_sources(ByteStreamResourceTest PRIVATE
    Core/StreamFix.hpp
    Core/StreamMore.hpp
    Core/PrefixTest.cpp
    Core/PoolTest.cpp
    Core/IdleLease.cpp
    Core/IdleTest.cpp Core/IdleCase.hpp Core/IdleDone.hpp
    Core/Scatter.cpp
)
target_link_libraries(ByteStreamResourceTest PRIVATE PrismByteStream PrismFoundation)

AddPrismTest(Core/FairTest.cpp DirectIoFairnessTest)
target_link_libraries(DirectIoFairnessTest PRIVATE PrismByteStream PrismFoundation)

AddPrismTest(Core/RelayEnd.cpp RelayTransferTerminalTest)
target_link_libraries(RelayTransferTerminalTest PRIVATE
    PrismAccount PrismFoundation PrismTransport PrismProtocolHttp PrismProtocolSocks5 PrismProtocolVless)

AddPrismTest(Core/CancelTest.cpp ConnectionCancellationTest)
target_link_libraries(ConnectionCancellationTest PRIVATE PrismFoundation PrismByteStream)
