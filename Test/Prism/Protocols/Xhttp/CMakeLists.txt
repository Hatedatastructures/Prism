# xhttp 子模块性能测试
if(PRISM_ENABLE_BENCHMARK)
    AddPrismPerfTest(../../../Performance/Protocol/Transport/Stream/XhttpSplitPkt.cpp XhttpSplitPacketPerf)
    target_sources(XhttpSplitPacketPerf PRIVATE
        ../../../Performance/Protocol/Transport/Stream/XhttpPktBench.hpp
        ${PROJECT_SOURCE_DIR}/Test/TestSupport/Clients/Xhttp/ClientConnect.cpp
        ${PROJECT_SOURCE_DIR}/Test/TestSupport/Clients/Xhttp/SplitClient.cpp
        ${PROJECT_SOURCE_DIR}/Test/TestSupport/Clients/Xhttp/StreamClient.cpp)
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

    AddPrismPerfTest(../../../Performance/Protocol/Transport/Stream/XhttpSocketPkt.cpp XhttpSplitPacketSocketPerf)
    target_sources(XhttpSplitPacketSocketPerf PRIVATE
        ../../../Performance/Protocol/Transport/Stream/XhttpPktBench.hpp
        ${PROJECT_SOURCE_DIR}/Test/TestSupport/Clients/Xhttp/ClientConnect.cpp
        ${PROJECT_SOURCE_DIR}/Test/TestSupport/Clients/Xhttp/SplitClient.cpp
        ${PROJECT_SOURCE_DIR}/Test/TestSupport/Clients/Xhttp/StreamClient.cpp)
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
