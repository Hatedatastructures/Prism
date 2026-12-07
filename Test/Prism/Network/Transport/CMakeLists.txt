# transport 子模块测试
AddPrismTest(Decorators/Writer/WrapTest.cpp ConnDecoratorDeep)
target_link_libraries(ConnDecoratorDeep PRIVATE PrismFoundation PrismTransport PrismProtocolAnytls PrismProtocolGun
    PrismProtocolMux PrismProtocolReality PrismProtocolTuic)
target_compile_options(ConnDecoratorDeep PRIVATE -O0 -fno-inline)
AddPrismTest(Layer/LayerTest.cpp TransmissionLayerTest)
AddPrismTest(Pool/NotifyTest.cpp TransmissionHandlerTest)
target_link_libraries(TransmissionLayerTest PRIVATE
    PrismFoundation PrismIoContracts PrismProtocolsCommon PrismTransport PrismTestSupport)
target_include_directories(TransmissionLayerTest PRIVATE ${PROJECT_SOURCE_DIR}/Src)
target_sources(TransmissionLayerTest PRIVATE Layer/Layer.hpp)
target_link_libraries(TransmissionHandlerTest PRIVATE PrismFoundation PrismTransport PrismTestSupport)
target_sources(TransmissionHandlerTest PRIVATE Layer/Layer.hpp)
AddPrismTest(Layer/LinkTest.cpp PrismTransmissionTest)
target_link_libraries(PrismTransmissionTest PRIVATE PrismFoundation PrismTransport PrismTestSupport)
AddPrismTest(Pool/MockTest.cpp MockTransportContractTest)
target_link_libraries(MockTransportContractTest PRIVATE PrismFoundation PrismTransport PrismTestSupport)
AddPrismTest(Tls/Layer/NativeTest.cpp NativeTlsTest)
target_sources(NativeTlsTest PRIVATE Tls/Batch/LayerTest.cpp Tls/Session/TlsProbe.hpp Tls/Batch/LayerFix.hpp)
target_link_libraries(NativeTlsTest PRIVATE PrismFoundation PrismTransport PrismTestSupport)
AddPrismTest(Tls/Layer/MixedTest.cpp MixedTlsEndpointsTest)
target_sources(MixedTlsEndpointsTest PRIVATE
    Tls/Session/TlsFixture.hpp Tls/Session/Transfer.hpp)
target_link_libraries(MixedTlsEndpointsTest PRIVATE PrismFoundation PrismTransport PrismTestSupport)
AddPrismTest(Tls/Alloc/AllocTest.cpp FacadeAllocatorLifetimeTest)
target_sources(FacadeAllocatorLifetimeTest PRIVATE Tls/Alloc/AllocCase.hpp)
target_link_libraries(FacadeAllocatorLifetimeTest PRIVATE PrismFoundation PrismTransport PrismTestSupport)
AddPrismTest(Tls/Batch/BatchTest.cpp TlsWriteBatchingTest)
target_include_directories(TlsWriteBatchingTest PRIVATE ${PROJECT_SOURCE_DIR}/Src)
target_link_libraries(TlsWriteBatchingTest PRIVATE PrismFoundation PrismTransport PrismTestSupport)
target_sources(TlsWriteBatchingTest PRIVATE Tls/Alloc/Batch.hpp Tls/Alloc/BatchCtx.hpp Tls/Batch/LayoutTest.cpp)
target_sources(TlsWriteBatchingTest PRIVATE Tls/Retire/Takeover.cpp Tls/Layer/Preview.cpp
    Tls/Retire/TlsAct.hpp Tls/Retire/TkFixture.hpp)
target_sources(TlsWriteBatchingTest PRIVATE Tls/Layer/ReadTest.cpp Tls/Retire/TlsAccess.hpp)
AddPrismTest(Tls/Session/WriteAbort.cpp TlsFullWriteCancellationTest)
target_sources(TlsFullWriteCancellationTest PRIVATE
    Tls/Session/TlsFixture.hpp Tls/Session/TlsData.hpp Tls/Alloc/AbortState.hpp Tls/Alloc/AbortLog.hpp Adapter/CancelSock.hpp)
target_link_libraries(TlsFullWriteCancellationTest PRIVATE PrismFoundation PrismTransport PrismTestSupport)
AddPrismTest(Tls/Retire/RetireTest.cpp TlsSessionRetirementTest)
target_include_directories(TlsSessionRetirementTest PRIVATE ${PROJECT_SOURCE_DIR}/Src)
target_sources(TlsSessionRetirementTest PRIVATE Tls/Layer/Retire.hpp
    Tls/Batch/LiveTls.hpp Tls/Batch/LiveDecl.hpp Tls/Session/TlsFixture.hpp
    Tls/Session/Transfer.hpp)
target_link_libraries(TlsSessionRetirementTest PRIVATE PrismFoundation PrismTransport PrismTestSupport)

AddPrismTest(Adapter/AdaptTest.cpp TestPsmTransport)
target_link_libraries(TestPsmTransport PRIVATE PrismFoundation PrismTransport PrismRuntime PrismTestSupport)
AddPrismTest(Decorators/Preview/Preview.cpp PreviewTransportTest)
target_sources(PreviewTransportTest PRIVATE Decorators/Close/PrefixMock.hpp)
AddPrismTest(Decorators/Preview/TlsTest.cpp EncryptedDecoratorTest)
AddPrismTest(Decorators/Writer/WriterTest.cpp)
target_sources(WriterTest PRIVATE Decorators/Writer/WriteProbe.hpp)
AddPrismTest(Flow/DialTest.cpp ConnectorTest)
AddPrismTest(Reliable/TcpTest.cpp ReliableTransportTest)
AddPrismTest(Reliable/NotifyTest.cpp ReliableCallbackTest)
target_link_libraries(PreviewTransportTest PRIVATE PrismFoundation PrismIoContracts PrismTransport PrismTestSupport)
target_sources(PreviewTransportTest PRIVATE Adapter/Decorate.hpp Decorators/Preview/Replay.cpp)
target_link_libraries(EncryptedDecoratorTest PRIVATE
    PrismFoundation PrismIoContracts PrismTransport PrismTestSupport)
target_sources(EncryptedDecoratorTest PRIVATE Adapter/Decorate.hpp Decorators/Preview/TlsCases.hpp)
target_link_libraries(WriterTest PRIVATE PrismFoundation PrismTransport PrismTestSupport)
target_link_libraries(ConnectorTest PRIVATE PrismFoundation PrismTransport PrismTestSupport)
target_sources(ConnectorTest PRIVATE
    Adapter/Decorate.hpp Adapter/CancelSock.hpp Stream/WriteAbort.cpp
    Prefix/Reentry.cpp Prefix/SlotCase.hpp)
target_link_libraries(ReliableTransportTest PRIVATE PrismFoundation PrismTransport PrismTestSupport)
target_sources(ReliableTransportTest PRIVATE Adapter/Decorate.hpp)
target_link_libraries(ReliableCallbackTest PRIVATE PrismFoundation PrismTransport PrismTestSupport)
AddPrismTest(Pool/PipeTest.cpp TransportTest)
target_link_libraries(TransportTest PRIVATE PrismFoundation PrismTransport PrismTestSupport)
target_sources(TransportTest PRIVATE Pool/MemoryStreamTest.cpp)
target_sources(ReliableTransportTest PRIVATE Reliable/LimitTest.cpp)

AddPrismTest(Adapter/BenchTest.cpp BenchmarkResultTest)
target_link_libraries(BenchmarkResultTest PRIVATE PrismFoundation PrismTransport PrismTestSupport)
AddPrismTest(Flow/FlowTest.cpp TransportCoverageTest)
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
    Decorators/Close/Activity.cpp
    Decorators/Close/CloseTest.cpp Decorators/Close/CloseCase.hpp Decorators/Close/CloseProbe.hpp
    Decorators/Writer/WaitTest.cpp
    Adapter/Control.cpp
)

AddPrismTest(Stream/StreamTest.cpp ByteStreamResourceTest)
target_sources(ByteStreamResourceTest PRIVATE
    Stream/StreamFix.hpp
    Stream/StreamMore.hpp
    Prefix/PrefixTest.cpp
    Pool/PoolTest.cpp
    Flow/IdleLease.cpp
    Layer/IdleTest.cpp Flow/IdleCase.hpp Flow/IdleDone.hpp
    Prefix/Scatter.cpp
)
target_link_libraries(ByteStreamResourceTest PRIVATE PrismByteStream PrismFoundation)

AddPrismTest(Flow/FairTest.cpp DirectIoFairnessTest)
target_link_libraries(DirectIoFairnessTest PRIVATE PrismByteStream PrismFoundation)

AddPrismTest(Prefix/RelayEnd.cpp RelayTransferTerminalTest)
target_link_libraries(RelayTransferTerminalTest PRIVATE
    PrismAccount PrismFoundation PrismTransport PrismProtocolHttp PrismProtocolSocks5 PrismProtocolVless)

AddPrismTest(Adapter/CancelTest.cpp ConnectionCancellationTest)
target_link_libraries(ConnectionCancellationTest PRIVATE PrismFoundation PrismByteStream)
