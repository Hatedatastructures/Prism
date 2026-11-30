# xhttp 子模块
AddPrismTest(Core/StreamOneTest.cpp XhttpNgxE2E)
target_include_directories(XhttpNgxE2E PRIVATE ${PROJECT_SOURCE_DIR}/Src)
target_link_libraries(XhttpNgxE2E PRIVATE
    PrismFoundation PrismIoContracts PrismTransport PrismProtocolHttp2 PrismProtocolXhttp
    OpenSSL::SSL OpenSSL::Crypto)
if(PRISM_ENABLE_BENCHMARK)
    AddPrismPerfTest(Performance/StreamOnePerf.cpp XhttpStreamOnePerf)
    target_include_directories(XhttpStreamOnePerf PRIVATE ${PROJECT_SOURCE_DIR}/Src)
    target_sources(XhttpStreamOnePerf PRIVATE Performance/StreamOneWireTrace.hpp)
    target_link_libraries(XhttpStreamOnePerf PRIVATE
        PrismFoundation
        PrismIoContracts
        PrismProtocolHttp2
        PrismProtocolXhttp
        PrismTestSupport
        PrismTransport
        OpenSSL::SSL
        OpenSSL::Crypto)

    AddPrismPerfTest(Performance/SplitPacketPerf.cpp XhttpSplitPacketPerf)
    target_include_directories(XhttpSplitPacketPerf PRIVATE ${PROJECT_SOURCE_DIR}/Src)
    target_link_libraries(XhttpSplitPacketPerf PRIVATE
        PrismFoundation
        PrismIoContracts
        PrismProtocolHttp2
        PrismProtocolXhttp
        PrismTestSupport
        PrismTransport
        OpenSSL::SSL
        OpenSSL::Crypto)

    AddPrismPerfTest(Performance/SocketPacketPerf.cpp XhttpSplitPacketSocketPerf)
    target_include_directories(XhttpSplitPacketSocketPerf PRIVATE ${PROJECT_SOURCE_DIR}/Src)
    target_link_libraries(XhttpSplitPacketSocketPerf PRIVATE
        PrismFoundation
        PrismIoContracts
        PrismProtocolHttp2
        PrismProtocolXhttp
        PrismTestSupport
        PrismTransport
        OpenSSL::SSL
        OpenSSL::Crypto)
endif()
AddPrismTest(Admission/FactoryTest.cpp XhttpNgxFactoryE2E)
target_include_directories(XhttpNgxFactoryE2E PRIVATE ${PROJECT_SOURCE_DIR}/Src)
target_link_libraries(XhttpNgxFactoryE2E PRIVATE
    PrismFoundation PrismIoContracts PrismTransport PrismProtocolHttp2 PrismProtocolXhttp
    OpenSSL::SSL OpenSSL::Crypto)
target_sources(XhttpNgxFactoryE2E PRIVATE Core/FactoryScenario.hpp)

AddPrismTest(Core/ErrorMatrix.cpp XhttpErrorMatrix)
target_include_directories(XhttpErrorMatrix PRIVATE ${PROJECT_SOURCE_DIR}/Src)
target_link_libraries(XhttpErrorMatrix PRIVATE
    PrismFoundation PrismIoContracts PrismTransport PrismProtocolHttp2 PrismProtocolXhttp)
target_sources(XhttpErrorMatrix PRIVATE
    Connection/ReadTerminalTest.cpp
    Connection/DirectReceiveTest.cpp
    Connection/H2ReceiveOwnershipTest.cpp
    Connection/SplitDirectReceiveTest.cpp
    Connection/WireOwnedHandoffTest.cpp
    Connection/StreamWriteQueueBorrowTest.cpp
    Connection/StreamWriteQueueCancellationTest.cpp
    Core/ServerTerminalErrorTest.cpp)
AddPrismTest(Connection/ErrorCloseMatrix.cpp XhttpErrorCloseMatrix)
target_sources(XhttpErrorCloseMatrix PRIVATE Connection/AcceptedReadHandoffTest.cpp Connection/WirePumpFlowTest.cpp)
target_include_directories(XhttpErrorCloseMatrix PRIVATE ${PROJECT_SOURCE_DIR}/Src)
target_link_libraries(XhttpErrorCloseMatrix PRIVATE
    PrismFoundation PrismIoContracts PrismTransport PrismProtocolHttp2 PrismProtocolXhttp)

# 同一实际owner的源文件，复用现有target。
target_sources(XhttpNgxE2E PRIVATE
    Core/Retirement.hpp
)
