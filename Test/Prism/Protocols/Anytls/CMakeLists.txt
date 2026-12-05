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

AddPrismTest(Connection/ReadEnd.cpp AnytlsConnTerminalReadTest)
target_link_libraries(AnytlsConnTerminalReadTest PRIVATE
    PrismFoundation
    PrismIoContracts
    PrismTransport
    PrismProtocolAnytls)

AddPrismTest(Connection/OwnerTest.cpp AnytlsSessionOwnerTest)
target_sources(AnytlsSessionOwnerTest PRIVATE Connection/WriteIo.hpp)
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
    Connection/HsFailTest.cpp
    Connection/CancelTest.cpp
    Connection/PressTest.cpp
    Connection/WriteView.cpp
    Connection/WritePress.cpp
    Connection/WriteFail.cpp
)
target_include_directories(AnytlsSessionOwnerTest PRIVATE ${PROJECT_SOURCE_DIR}/Src)

AddPrismTest(Codec/AuthTest.cpp AnytlsAuthFrameTest)
target_link_libraries(AnytlsAuthFrameTest PRIVATE PrismFoundation PrismProtocolAnytls)
