# Mux root 经真实 Runtime Session 的集成场景
AddPrismTest(Fixture/E2ETest.cpp MuxE2ETest)
target_link_libraries(MuxE2ETest PRIVATE PrismRuntime PrismProtocolTrojan PrismProtocolMux
    PrismIngressContract PrismTestSupport)

AddPrismTest(Fixture/CfgTest.cpp ConfiguredMuxProviderTest)
target_sources(ConfiguredMuxProviderTest PRIVATE
    Scenario/ProvFall.cpp Scenario/ProvCfg.hpp Topo/UdpBind.cpp Scenario/PeerDial.hpp)
target_link_libraries(ConfiguredMuxProviderTest PRIVATE PrismApplication PrismComposition
    PrismDatagramContract PrismFoundation PrismProtocolShadowsocks2022 PrismProtocolSocks5
    PrismProtocolWs PrismRuntime PrismTransport PrismTestSupport)
AddPrismTest(Fixture/CarrFall.cpp MuxCarrierFallbackTest)
target_link_libraries(MuxCarrierFallbackTest PRIVATE PrismApplication PrismComposition
    PrismDatagramContract PrismFoundation PrismProtocolSocks5 PrismProtocolWs
    PrismRuntime PrismTransport PrismTestSupport)
AddPrismTest(Fixture/AdmitTest.cpp MuxSessionAdmissionTest)
AddPrismTest(Topo/SocksRoot.cpp MuxSocks5RootTest)
AddPrismTest(Topo/Ss2022RootTest.cpp MuxSs2022RootTest)
AddPrismTest(Topo/VlessTest.cpp MuxVlessSessionTest)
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
target_sources(MuxSessionAdmissionTest PRIVATE Scenario/PeerDial.hpp Topo/ScnTypes.hpp Session/ScnClient.hpp Session/ScnFlow.hpp Topo/ScnSetup.hpp Session/ScnAssert.hpp)
target_sources(MuxSocks5RootTest PRIVATE Scenario/PeerDial.hpp Topo/ScnTypes.hpp Session/ScnClient.hpp Session/ScnFlow.hpp Topo/ScnSetup.hpp Session/ScnAssert.hpp Session/RootsTypes.hpp Session/RootsPrep.hpp Session/RootsFlow.hpp)
target_sources(MuxSs2022RootTest PRIVATE Scenario/PeerDial.hpp Topo/ScnTypes.hpp Session/ScnClient.hpp Session/ScnFlow.hpp Topo/ScnSetup.hpp Session/ScnAssert.hpp Session/RootsTypes.hpp Session/RootsPrep.hpp Session/RootsFlow.hpp)
target_sources(MuxVlessSessionTest PRIVATE Scenario/PeerDial.hpp Topo/ScnTypes.hpp)
foreach(PrismConfiguredMuxTarget IN ITEMS
        ConfiguredMuxProviderTest
        MuxCarrierFallbackTest
        MuxSessionAdmissionTest
        MuxSocks5RootTest
        MuxSs2022RootTest
        MuxVlessSessionTest)
    target_sources(${PrismConfiguredMuxTarget} PRIVATE Scenario/MuxPhase.hpp)
    target_include_directories(${PrismConfiguredMuxTarget} PRIVATE
        "${PROJECT_SOURCE_DIR}/Src")
endforeach()

AddPrismTest(Scenario/RootOwner.cpp MuxRootOwnerTest)
target_sources(MuxRootOwnerTest PRIVATE
    Fixture/FinishFail.cpp
    "${PROJECT_SOURCE_DIR}/Test/Prism/Protocols/Transport/Mux/Read/RootAccess.hpp"
    "${PROJECT_SOURCE_DIR}/Test/Prism/Protocols/Transport/Mux/Boot/AcceptKit.hpp")
target_include_directories(MuxRootOwnerTest PRIVATE
    "${PROJECT_SOURCE_DIR}/Test/Prism/Protocols/Transport/Mux/Mux")
target_link_libraries(MuxRootOwnerTest PRIVATE
    PrismProtocolTrojan PrismProtocolMux PrismAccount PrismIngressContract
    PrismFoundation PrismLifecycle PrismTransport PrismProtocolHttp
    PrismProtocolShadowsocks2022 PrismProtocolSocks5 PrismRuntime)

AddPrismTest(Scenario/H2RootTest.cpp MuxH2RootOwnerTest)
target_sources(MuxH2RootOwnerTest PRIVATE Fixture/H2RootFix.hpp)
target_link_libraries(MuxH2RootOwnerTest PRIVATE
    PrismAccount PrismFoundation PrismRuntime PrismTransport
    PrismProtocolHttp PrismProtocolShadowsocks2022 PrismProtocolSocks5
    PrismProtocolTrojan PrismProtocolHttp2 PrismProtocolMux)
