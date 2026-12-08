# ws 子模块性能测试
if(PRISM_ENABLE_BENCHMARK)
    AddPrismPerfTest(../../../Performance/Protocol/Transport/Tls/WsBulkPerf.cpp WsStreamBulkPerf)
    target_include_directories(WsStreamBulkPerf PRIVATE ${PROJECT_SOURCE_DIR}/Src)
    target_sources(WsStreamBulkPerf PRIVATE
        ../../../Performance/Protocol/Transport/Tls/WsBulkAlloc.cpp
        ../../../Performance/Protocol/Transport/Tls/WsBulkAlloc.hpp
        ../../../Performance/Protocol/Transport/Tls/WsBulkCtrl.hpp
        ../../../Performance/Protocol/Transport/Stream/WsBulkResult.hpp)
    target_link_libraries(WsStreamBulkPerf PRIVATE
        PrismFoundation
        PrismIoContracts
        PrismProtocolWs
        PrismTestSupport
        PrismTransport
        OpenSSL::SSL
        OpenSSL::Crypto)
    if(WIN32)
        target_link_libraries(WsStreamBulkPerf PRIVATE Dbghelp)
    endif()
endif()
