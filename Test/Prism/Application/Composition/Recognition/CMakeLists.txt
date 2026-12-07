# Composition/Recognition tests
AddPrismTest(Candidates/CanonFact.cpp CanonicalFactoryTest)
target_link_libraries(CanonicalFactoryTest PRIVATE
    PrismIngressContract PrismComposition PrismRuntime PrismNetworkModel PrismTransport PrismFoundation
    PrismProtocolVless PrismProtocolVmess PrismTestSupport)

AddPrismTest(Candidates/CandFact.cpp CandidateFactoryTest)
target_link_libraries(CandidateFactoryTest PRIVATE
    PrismFoundation PrismAccount PrismTransport PrismRuntime PrismComposition
    PrismProtocolVless PrismProtocolTrojan PrismProtocolVmess PrismTestSupport)
AddPrismTest(Candidates/CandHead.cpp CandidateHeaderTest)
target_link_libraries(CandidateHeaderTest PRIVATE PrismFoundation PrismTransport PrismRuntime PrismComposition PrismTestSupport)
target_include_directories(CandidateHeaderTest PRIVATE "${PROJECT_SOURCE_DIR}/Src")
AddPrismTest(Candidates/CandReg.cpp CandidateRegistryTest)
target_sources(CandidateRegistryTest PRIVATE Routing/UdpPolicy.cpp)
target_link_libraries(CandidateRegistryTest PRIVATE
    PrismFoundation PrismAccount PrismTransport PrismRuntime PrismComposition PrismNetworkModel
    PrismProtocolVless PrismProtocolTrojan PrismProtocolVmess PrismTestSupport)
target_include_directories(CandidateRegistryTest PRIVATE "${PROJECT_SOURCE_DIR}/Src")
AddPrismTest(Transport/Configured.cpp ConfiguredRecognition)
target_link_libraries(ConfiguredRecognition PRIVATE PrismFoundation PrismTransport PrismRuntime PrismComposition PrismProtocolHttp PrismProtocolSocks5 PrismProtocolVless PrismProtocolTrojan PrismProtocolVmess PrismProtocolShadowsocks2022 PrismTestSupport)
AddPrismTest(Routing/MixedTrial.cpp MixedTrialRecognition)
target_link_libraries(MixedTrialRecognition PRIVATE PrismFoundation PrismTransport PrismRuntime PrismComposition PrismProtocolHttp PrismProtocolSocks5 PrismProtocolVless PrismProtocolTrojan PrismProtocolVmess PrismProtocolShadowsocks2022 PrismTestSupport)
AddPrismTest(Transport/Sel.cpp CarrierSelectionTest)
target_sources(CarrierSelectionTest PRIVATE Transport/Aid.hpp Transport/HelloKit.hpp
    ../../../Protocols/Transport/WebSocket/Codec/FactHelp.hpp)
target_link_libraries(CarrierSelectionTest PRIVATE PrismFoundation PrismTransport PrismRuntime PrismComposition PrismProtocolHttp2 PrismProtocolXhttp PrismProtocolGun PrismProtocolReality PrismProtocolShadowtls PrismProtocolWs PrismProtocolAnytls PrismTestSupport)
AddPrismTest(Transport/Ops.cpp CarrierProtocolTest)
target_sources(CarrierProtocolTest PRIVATE Transport/Aid.hpp Transport/HelloKit.hpp
    ../../../Protocols/Transport/WebSocket/Codec/FactHelp.hpp
    Routing/WssTest.cpp)
target_link_libraries(CarrierProtocolTest PRIVATE
    PrismFoundation PrismTransport PrismRuntime PrismComposition PrismProtocolHttp2
    PrismProtocolXhttp PrismProtocolGun PrismProtocolReality PrismProtocolShadowtls
    PrismProtocolRestls PrismProtocolWs PrismProtocolAnytls PrismIngressModel
    PrismProtocolsCommon PrismTestSupport)
target_include_directories(CarrierProtocolTest PRIVATE "${PROJECT_SOURCE_DIR}/Src")
AddPrismTest(Routing/Reality.cpp RealityRecognition)
target_link_libraries(RealityRecognition PRIVATE PrismFoundation PrismTransport PrismRuntime PrismComposition PrismProtocolReality PrismTestSupport)
AddPrismTest(Routing/Layered.cpp LayeredCandidateTest)
target_link_libraries(LayeredCandidateTest PRIVATE PrismFoundation PrismTransport PrismRuntime PrismComposition PrismProtocolHttp PrismTestSupport)

AddPrismTest(Candidates/Anytls.cpp AnytlsCarrierTest)
target_link_libraries(AnytlsCarrierTest PRIVATE
    PrismComposition PrismRuntime PrismTransport PrismProtocolAnytls PrismFoundation)
