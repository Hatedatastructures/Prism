# Mux root 经真实 Runtime Session 的集成场景
AddPrismTest(E2ETest.cpp MuxE2ETest)
target_link_libraries(MuxE2ETest PRIVATE PrismRuntime PrismProtocolTrojan PrismProtocolMux
    PrismIngressContract PrismTestSupport)

AddPrismTest(CfgTest.cpp ConfiguredMuxProviderTest)
target_sources(ConfiguredMuxProviderTest PRIVATE
    ProvFall.cpp ProvCfg.hpp UdpBind.cpp)
target_link_libraries(ConfiguredMuxProviderTest PRIVATE PrismApplication PrismComposition
    PrismDatagramContract PrismFoundation PrismProtocolShadowsocks2022 PrismProtocolSocks5
    PrismProtocolWs PrismRuntime PrismTransport PrismTestSupport)
AddPrismTest(CarrFall.cpp MuxCarrierFallbackTest)
target_link_libraries(MuxCarrierFallbackTest PRIVATE PrismApplication PrismComposition
    PrismDatagramContract PrismFoundation PrismProtocolSocks5 PrismProtocolWs
    PrismRuntime PrismTransport PrismTestSupport)
AddPrismTest(AdmitTest.cpp MuxSessionAdmissionTest)
AddPrismTest(SocksRoot.cpp MuxSocks5RootTest)
AddPrismTest(Ss2022RootTest.cpp MuxSs2022RootTest)
AddPrismTest(VlessTest.cpp MuxVlessSessionTest)
set(PrismConfiguredMuxSessionOwners
    PrismAccount PrismConfiguration PrismFoundation PrismProtocolMux
    PrismProtocolShadowsocks2022 PrismProtocolSocks5 PrismProtocolVless
    PrismRuntime PrismTransport)
target_link_libraries(MuxSessionAdmissionTest PRIVATE PrismApplication PrismComposition
    ${PrismConfiguredMuxSessionOwners} PrismTestSupport)
target_link_libraries(MuxSocks5RootTest PRIVATE PrismApplication PrismComposition
    ${PrismConfiguredMuxSessionOwners} PrismTestSupport)
target_link_libraries(MuxSs2022RootTest PRIVATE PrismApplication PrismComposition
    ${PrismConfiguredMuxSessionOwners} PrismTestSupport)
target_link_libraries(MuxVlessSessionTest PRIVATE PrismApplication PrismComposition
    ${PrismConfiguredMuxSessionOwners} PrismTestSupport)
target_sources(MuxSessionAdmissionTest PRIVATE ScnTypes.hpp ScnClient.hpp ScnFlow.hpp ScnSetup.hpp ScnAssert.hpp)
target_sources(MuxSocks5RootTest PRIVATE ScnTypes.hpp ScnClient.hpp ScnFlow.hpp ScnSetup.hpp ScnAssert.hpp RootsTypes.hpp RootsPrep.hpp RootsFlow.hpp)
target_sources(MuxSs2022RootTest PRIVATE ScnTypes.hpp ScnClient.hpp ScnFlow.hpp ScnSetup.hpp ScnAssert.hpp RootsTypes.hpp RootsPrep.hpp RootsFlow.hpp)
target_sources(MuxVlessSessionTest PRIVATE ScnTypes.hpp)
foreach(PrismConfiguredMuxTarget IN ITEMS
        ConfiguredMuxProviderTest
        MuxCarrierFallbackTest
        MuxSessionAdmissionTest
        MuxSocks5RootTest
        MuxSs2022RootTest
        MuxVlessSessionTest)
    target_include_directories(${PrismConfiguredMuxTarget} PRIVATE
        "${PROJECT_SOURCE_DIR}/Src")
endforeach()

AddPrismTest(RootOwner.cpp MuxRootOwnerTest)
target_sources(MuxRootOwnerTest PRIVATE
    FinishFail.cpp
    "${PROJECT_SOURCE_DIR}/Test/Prism/Protocols/Mux/Mux/RootAccess.hpp"
    "${PROJECT_SOURCE_DIR}/Test/Prism/Protocols/Mux/Mux/AcceptKit.hpp")
target_include_directories(MuxRootOwnerTest PRIVATE
    "${PROJECT_SOURCE_DIR}/Test/Prism/Protocols/Mux/Mux")
target_link_libraries(MuxRootOwnerTest PRIVATE
    PrismProtocolTrojan PrismProtocolMux PrismAccount PrismIngressContract
    PrismFoundation PrismLifecycle PrismTransport PrismProtocolHttp
    PrismProtocolShadowsocks2022 PrismProtocolSocks5 PrismRuntime)

AddPrismTest(H2RootTest.cpp MuxH2RootOwnerTest)
target_sources(MuxH2RootOwnerTest PRIVATE H2RootFix.hpp)
target_link_libraries(MuxH2RootOwnerTest PRIVATE
    PrismAccount PrismFoundation PrismRuntime PrismTransport
    PrismProtocolHttp PrismProtocolShadowsocks2022 PrismProtocolSocks5
    PrismProtocolTrojan PrismProtocolHttp2 PrismProtocolMux)
