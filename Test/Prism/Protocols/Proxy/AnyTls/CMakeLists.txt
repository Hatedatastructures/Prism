# anytls 子模块
AddPrismTest(Codec/DeepTest.cpp AnytlsCodecDeepTest)
target_link_libraries(AnytlsCodecDeepTest PRIVATE PrismFoundation PrismProtocolAnytls)
target_compile_options(AnytlsCodecDeepTest PRIVATE -O0 -fno-inline)

AddPrismTest(Codec/EndTest.cpp AnytlsFrameEndTest)
target_link_libraries(AnytlsFrameEndTest PRIVATE
    PrismFoundation
    PrismIoContracts
    PrismTransport
    PrismProtocolAnytls)

AddPrismTest(Session/ReadEnd.cpp AnytlsConnTerminalReadTest)
target_link_libraries(AnytlsConnTerminalReadTest PRIVATE
    PrismFoundation
    PrismIoContracts
    PrismTransport
    PrismProtocolAnytls)

AddPrismTest(Session/OwnerTest.cpp AnytlsSessionOwnerTest)
target_sources(AnytlsSessionOwnerTest PRIVATE Write/WriteIo.hpp)
target_link_libraries(AnytlsSessionOwnerTest PRIVATE
    PrismAccount
    PrismFoundation
    PrismIngressModel
    PrismIngressContract
    PrismLifecycle
    PrismProtocolAnytls
    PrismProtocolMux
    PrismProtocolHttp
    PrismProtocolShadowsocks2022
    PrismProtocolSocks5
    PrismRuntime
    PrismStreamContract
    PrismNet
    PrismTransport)

# 同一 owner 的正式职责头与行为场景，复用既有 target。
target_sources(AnytlsSessionOwnerTest PRIVATE
    Session/HsFailTest.cpp
    Session/CancelTest.cpp
    Session/PressTest.cpp
    Write/WriteView.cpp
    Write/WritePress.cpp
    Write/WriteFail.cpp
)
target_include_directories(AnytlsSessionOwnerTest PRIVATE ${PROJECT_SOURCE_DIR}/Src)

AddPrismTest(Codec/AuthTest.cpp AnytlsAuthFrameTest)
target_link_libraries(AnytlsAuthFrameTest PRIVATE PrismFoundation PrismProtocolAnytls)
