# xhttp 子模块
AddPrismTest(StreamMatrix/StreamOne.cpp XhttpNgxE2E)
target_include_directories(XhttpNgxE2E PRIVATE ${PROJECT_SOURCE_DIR}/Src)
target_link_libraries(XhttpNgxE2E PRIVATE
    PrismFoundation PrismIoContracts PrismTransport PrismProtocolHttp2 PrismProtocolXhttp
    OpenSSL::SSL OpenSSL::Crypto)
if(PRISM_ENABLE_BENCHMARK)
    AddPrismPerfTest(../../../../Performance/Protocol/Transport/Stream/XhttpSplitPkt.cpp XhttpSplitPacketPerf)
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

    AddPrismPerfTest(../../../../Performance/Protocol/Transport/Stream/XhttpSocketPkt.cpp XhttpSplitPacketSocketPerf)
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
AddPrismTest(StreamFactory/Factory.cpp XhttpNgxFactoryE2E)
target_include_directories(XhttpNgxFactoryE2E PRIVATE ${PROJECT_SOURCE_DIR}/Src)
target_link_libraries(XhttpNgxFactoryE2E PRIVATE
    PrismFoundation PrismIoContracts PrismTransport PrismProtocolHttp2 PrismProtocolXhttp
    OpenSSL::SSL OpenSSL::Crypto)
target_sources(XhttpNgxFactoryE2E PRIVATE
    StreamFactory/Echo.hpp
    StreamFactory/Factory.hpp
    StreamMatrix/StreamOne.hpp)

AddPrismTest(StreamFactory/Errors.cpp XhttpErrorMatrix)
target_include_directories(XhttpErrorMatrix PRIVATE ${PROJECT_SOURCE_DIR}/Src)
target_link_libraries(XhttpErrorMatrix PRIVATE
    PrismFoundation PrismIoContracts PrismTransport PrismProtocolHttp2 PrismProtocolXhttp)
target_sources(XhttpErrorMatrix PRIVATE
    ConnRead/ReadEnd.cpp
    ConnFlow/DirectRecv.cpp
    ConnRead/RecvOwner.cpp
    ConnRead/SplitRecv.cpp
    ConnRead/WireOwner.cpp
    ConnRead/QueueLoan.cpp
    ConnFlow/QueueCan.cpp
    StreamFactory/CoreKit.hpp
    StreamMatrix/MatrixHelp.hpp
    StreamMatrix/ServerErr.cpp)
AddPrismTest(ConnFlow/CloseErr.cpp XhttpErrorCloseMatrix)
target_sources(XhttpErrorCloseMatrix PRIVATE ConnRead/ReadOwn.cpp
    ConnFlow/PumpFlow.cpp ConnFlow/HalfClose.cpp)
target_include_directories(XhttpErrorCloseMatrix PRIVATE ${PROJECT_SOURCE_DIR}/Src)
target_link_libraries(XhttpErrorCloseMatrix PRIVATE
    PrismFoundation PrismIoContracts PrismTransport PrismProtocolHttp2 PrismProtocolXhttp)

# 同一实际owner的源文件，复用现有target。
target_sources(XhttpNgxE2E PRIVATE
    StreamFactory/Echo.hpp
    StreamMatrix/Retirement.hpp
    StreamMatrix/StreamOne.hpp
)

target_sources(XhttpErrorCloseMatrix PRIVATE ConnFlow/PumpKit.hpp)
