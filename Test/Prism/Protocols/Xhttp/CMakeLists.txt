# xhttp 子模块
AddPrismTest(Core/StreamOne.cpp XhttpNgxE2E)
target_include_directories(XhttpNgxE2E PRIVATE ${PROJECT_SOURCE_DIR}/Src)
target_link_libraries(XhttpNgxE2E PRIVATE
    PrismFoundation PrismIoContracts PrismTransport PrismProtocolHttp2 PrismProtocolXhttp
    OpenSSL::SSL OpenSSL::Crypto)
if(PRISM_ENABLE_BENCHMARK)
    AddPrismPerfTest(../../../Performance/Protocol/Xhttp/SplitPkt.cpp XhttpSplitPacketPerf)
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

    AddPrismPerfTest(../../../Performance/Protocol/Xhttp/SocketPkt.cpp XhttpSplitPacketSocketPerf)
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
AddPrismTest(Admission/Factory.cpp XhttpNgxFactoryE2E)
target_include_directories(XhttpNgxFactoryE2E PRIVATE ${PROJECT_SOURCE_DIR}/Src)
target_link_libraries(XhttpNgxFactoryE2E PRIVATE
    PrismFoundation PrismIoContracts PrismTransport PrismProtocolHttp2 PrismProtocolXhttp
    OpenSSL::SSL OpenSSL::Crypto)
target_sources(XhttpNgxFactoryE2E PRIVATE
    Core/Echo.hpp
    Core/Factory.hpp
    Core/StreamOne.hpp)

AddPrismTest(Core/Errors.cpp XhttpErrorMatrix)
target_include_directories(XhttpErrorMatrix PRIVATE ${PROJECT_SOURCE_DIR}/Src)
target_link_libraries(XhttpErrorMatrix PRIVATE
    PrismFoundation PrismIoContracts PrismTransport PrismProtocolHttp2 PrismProtocolXhttp)
target_sources(XhttpErrorMatrix PRIVATE
    Connection/ReadEnd.cpp
    Connection/DirectRecv.cpp
    Connection/RecvOwner.cpp
    Connection/SplitRecv.cpp
    Connection/WireOwner.cpp
    Connection/QueueLoan.cpp
    Connection/QueueCan.cpp
    Core/CoreKit.hpp
    Core/MatrixHelp.hpp
    Core/ServerErr.cpp)
AddPrismTest(Connection/CloseErr.cpp XhttpErrorCloseMatrix)
target_sources(XhttpErrorCloseMatrix PRIVATE Connection/ReadOwn.cpp
    Connection/PumpFlow.cpp Connection/HalfClose.cpp)
target_include_directories(XhttpErrorCloseMatrix PRIVATE ${PROJECT_SOURCE_DIR}/Src)
target_link_libraries(XhttpErrorCloseMatrix PRIVATE
    PrismFoundation PrismIoContracts PrismTransport PrismProtocolHttp2 PrismProtocolXhttp)

# 同一实际owner的源文件，复用现有target。
target_sources(XhttpNgxE2E PRIVATE
    Core/Echo.hpp
    Core/Retirement.hpp
    Core/StreamOne.hpp
)

target_sources(XhttpErrorCloseMatrix PRIVATE Connection/PumpKit.hpp)
