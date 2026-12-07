AddPrismTest(Sessions/QuicRec.cpp RecognitionQuicCarrier)
target_link_libraries(RecognitionQuicCarrier PRIVATE PrismFoundation PrismTransport PrismProtocolQuic
    PrismProtocolHysteria2 PrismProtocolTuic PrismProtocolMux PrismTestSupport)
AddPrismTest(Sessions/VmessFault.cpp VmessCarrierErrorTest)
AddPrismTest(Errors/HsErrTest.cpp CarrierHandshakeErrorTest)
AddPrismTest(Errors/HttpFault.cpp HttpCarrierErrorTest)
foreach(_target IN ITEMS VmessCarrierErrorTest CarrierHandshakeErrorTest HttpCarrierErrorTest)
    target_include_directories(${_target} PRIVATE ${PROJECT_SOURCE_DIR}/Src)
    target_sources(${_target} PRIVATE Errors/ErrFix.hpp)
    target_link_libraries(${_target} PRIVATE PrismTransport PrismProtocolAnytls PrismProtocolGun
        PrismProtocolReality PrismProtocolRestls PrismProtocolShadowtls PrismProtocolTrusttunnel
        PrismProtocolVmess PrismProtocolWs)
    target_compile_options(${_target} PRIVATE -O0 -fno-inline)
endforeach()
target_sources(HttpCarrierErrorTest PRIVATE ../../Protocols/Transport/WebSocket/Codec/FactHelp.hpp)
target_link_libraries(HttpCarrierErrorTest PRIVATE PrismFoundation)

# 多协议内存嵌套与 TrustTunnel 双端握手、关闭契约。
AddPrismTest(Errors/NestTest.cpp CarrierMemoryNestingTest)
target_sources(CarrierMemoryNestingTest PRIVATE
    Sessions/TtMemTest.cpp Errors/MemHelp.hpp Sessions/WsFactory.cpp Sessions/WsFactory.hpp Errors/BenchRes.hpp
    ../../Protocols/Transport/WebSocket/Codec/FactHelp.hpp)
target_include_directories(CarrierMemoryNestingTest PRIVATE ${PROJECT_SOURCE_DIR}/Src)
target_link_libraries(CarrierMemoryNestingTest PRIVATE PrismFoundation PrismTransport PrismProtocolAnytls
    PrismProtocolGun PrismProtocolReality PrismProtocolRestls PrismProtocolShadowtls
    PrismProtocolSocks5 PrismProtocolTrojan PrismProtocolTrusttunnel PrismProtocolVless PrismProtocolWs)
