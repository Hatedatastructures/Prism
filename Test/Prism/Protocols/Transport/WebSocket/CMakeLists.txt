# ws 子模块
AddPrismTest(Session/Session.cpp WsConnSession)
target_include_directories(WsConnSession PRIVATE ${PROJECT_SOURCE_DIR}/Src)
target_sources(WsConnSession PRIVATE
    Codec/ConnFrame.cpp
    Handshake/HsTerm.cpp
    Handshake/Handshake.cpp
    Handshake/Close.cpp
    Session/SessHelp.hpp
    Codec/FactHelp.hpp)
target_link_libraries(WsConnSession PRIVATE PrismFoundation PrismIoContracts PrismTransport PrismProtocolWs)
AddPrismTest(Codec/DeepTest.cpp WsCodecDeepTest)
target_include_directories(WsCodecDeepTest PRIVATE ${PROJECT_SOURCE_DIR}/Src)
target_link_libraries(WsCodecDeepTest PRIVATE PrismFoundation PrismProtocolWs)
target_compile_options(WsCodecDeepTest PRIVATE -O0 -fno-inline)

# 同一实际owner的源文件，复用现有target。
target_sources(WsConnSession PRIVATE
    Handshake/Activity.cpp
    Session/Resource.cpp
)

AddPrismTest(Codec/Accept.cpp WsAcceptFrameTest)
target_include_directories(WsAcceptFrameTest PRIVATE ${PROJECT_SOURCE_DIR}/Src)
target_link_libraries(WsAcceptFrameTest PRIVATE PrismFoundation PrismProtocolWs)

if(PRISM_ENABLE_BENCHMARK)
    AddPrismPerfTest(../../../../Performance/Protocol/Transport/Tls/WsBulkPerf.cpp WsStreamBulkPerf)
    target_include_directories(WsStreamBulkPerf PRIVATE ${PROJECT_SOURCE_DIR}/Src)
    target_sources(WsStreamBulkPerf PRIVATE
        ../../../../Performance/Protocol/Transport/Tls/WsBulkAlloc.cpp
        ../../../../Performance/Protocol/Transport/Tls/WsBulkAlloc.hpp
        ../../../../Performance/Protocol/Transport/Tls/WsBulkCtrl.hpp
        ../../../../Performance/Protocol/Transport/Stream/WsBulkResult.hpp)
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
