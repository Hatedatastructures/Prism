AddPrismTest(QuicRecognition.cpp RecognitionQuicCarrier)
target_link_libraries(RecognitionQuicCarrier PRIVATE PrismFoundation PrismTransport PrismProtocolQuic
    PrismProtocolHysteria2 PrismProtocolTuic PrismProtocolMux PrismTestSupport)
AddPrismTest(VmessCarrierErrorTest.cpp VmessCarrierErrorTest)
AddPrismTest(HandshakeErrorTest.cpp CarrierHandshakeErrorTest)
AddPrismTest(HttpCarrierErrorTest.cpp HttpCarrierErrorTest)
foreach(_target IN ITEMS VmessCarrierErrorTest CarrierHandshakeErrorTest HttpCarrierErrorTest)
    target_include_directories(${_target} PRIVATE ${PROJECT_SOURCE_DIR}/Src)
    target_sources(${_target} PRIVATE ErrorFixture.hpp)
    target_link_libraries(${_target} PRIVATE PrismTransport PrismProtocolAnytls PrismProtocolGun
        PrismProtocolReality PrismProtocolRestls PrismProtocolShadowtls PrismProtocolTrusttunnel
        PrismProtocolVmess PrismProtocolWs)
    target_compile_options(${_target} PRIVATE -O0 -fno-inline)
endforeach()
target_sources(HttpCarrierErrorTest PRIVATE ../../Protocols/Ws/Admission/FactorySupport.hpp)
target_link_libraries(HttpCarrierErrorTest PRIVATE PrismFoundation)
