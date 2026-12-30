# All internal module dependencies are declared after every module target exists.

LinkPrismTargets(PrismFoundation PUBLIC
    BoostSystemHeaderOnly)
LinkPrismTargets(PrismCrypto PUBLIC
    PrismFoundation
    OpenSSL::Crypto)
LinkPrismTargets(PrismStorageExec PUBLIC
    PrismFoundation
    PrismSqlite)
LinkPrismTargets(PrismDiagnostic PUBLIC PrismFoundation)
LinkPrismTargets(PrismDiagnostic PRIVATE PrismCrypto)
LinkPrismTargets(PrismDiagnoseBackend PUBLIC PrismFoundation PrismDiagnostic)

LinkPrismTargets(PrismAccount PUBLIC PrismFoundation)
LinkPrismTargets(PrismAccount PRIVATE PrismCrypto)
LinkPrismTargets(PrismLifecycle PUBLIC PrismFoundation)
LinkPrismTargets(PrismResource PUBLIC PrismFoundation PrismLifecycle)
LinkPrismTargets(PrismStatistics PUBLIC PrismFoundation)
LinkPrismTargets(PrismOperations PUBLIC PrismFoundation PrismStatistics PrismCrypto)
LinkPrismTargets(PrismOperations PRIVATE OpenSSL::Crypto glaze::glaze)
LinkPrismTargets(PrismBuiltinCatalog PUBLIC PrismFoundation PrismIngressModel)
LinkPrismTargets(PrismConfiguration PUBLIC
    PrismFoundation PrismAccount PrismIngressModel PrismBuiltinCatalog glaze::glaze)
LinkPrismTargets(PrismConfiguration PRIVATE PrismCrypto)

LinkPrismTargets(PrismIoContracts INTERFACE PrismFoundation)
LinkPrismTargets(PrismIngressModel INTERFACE PrismFoundation PrismLifecycle)
LinkPrismTargets(PrismNetworkModel PUBLIC PrismFoundation)
LinkPrismTargets(PrismDatagramContract PUBLIC PrismFoundation PrismNetworkModel)
LinkPrismTargets(PrismStreamContract INTERFACE
    PrismNetworkModel PrismFoundation PrismAccount PrismTransport PrismIngressModel PrismIoContracts)
LinkPrismTargets(PrismIngressContract PUBLIC
    PrismFoundation PrismDiagnostic PrismAccount PrismTransport PrismIngressModel PrismDatagramContract
    PrismStreamContract PrismIoContracts PrismNetworkModel)

LinkPrismTargets(PrismByteStream PUBLIC PrismFoundation PrismIoContracts)
LinkPrismTargets(PrismTransport PUBLIC PrismFoundation PrismLifecycle PrismIoContracts PrismByteStream)
if(WIN32)
    target_link_libraries(PrismByteStream PUBLIC ws2_32 mswsock)
    target_link_libraries(PrismTransport PUBLIC ws2_32 mswsock crypt32)
endif()
target_link_libraries(PrismTransport PUBLIC OpenSSL::SSL)

LinkPrismTargets(PrismNet PUBLIC
    PrismTransport PrismFoundation PrismDatagramContract PrismNetworkModel PrismStreamContract
    OpenSSL::SSL)
LinkPrismTargets(PrismNet PRIVATE PrismCrypto PrismByteStream)

LinkPrismTargets(PrismBoundary PUBLIC
    PrismDatagramContract PrismIngressContract PrismFoundation)
LinkPrismTargets(PrismBoundary PRIVATE PrismCrypto OpenSSL::Crypto)
LinkPrismTargets(PrismRuntime PUBLIC
    PrismIngressModel PrismIngressContract PrismStatistics PrismNet PrismTransport PrismFoundation PrismDiagnostic PrismLifecycle
    PrismAccount PrismResource PrismNetworkModel PrismIoContracts PrismStreamContract PrismByteStream)

LinkPrismTargets(PrismProtocolsCommon PUBLIC
    PrismTransport PrismFoundation PrismDiagnostic PrismIngressModel PrismIngressContract PrismLifecycle PrismNetworkModel PrismIoContracts
    PrismAccount PrismDatagramContract)
LinkPrismTargets(PrismProtocolHttp2 PUBLIC PrismFoundation)
LinkPrismTargets(PrismProtocolHttp2 PRIVATE PrismProtocolHttpCompression)
LinkPrismTargets(PrismProtocolHttp3Core PUBLIC PrismFoundation)
LinkPrismTargets(PrismProtocolHttp3Core PRIVATE PrismProtocolHttpCompression)
LinkPrismTargets(PrismProtocolQuic PUBLIC
    PrismProtocolsCommon PrismTransport PrismIoContracts PrismFoundation PrismIngressContract PrismLifecycle
    OpenSSL::SSL OpenSSL::Crypto
    ngtcp2_static ngtcp2_crypto_boringssl_static)
target_include_directories(PrismProtocolQuic PUBLIC
    "${ngtcp2_SOURCE_DIR}/lib/includes"
    "${ngtcp2_SOURCE_DIR}/crypto/includes")
LinkPrismTargets(PrismProtocolQuicNative PUBLIC
    PrismProtocolQuic PrismIngressContract PrismProtocolsCommon PrismLifecycle PrismFoundation)
LinkPrismTargets(PrismProtocolQuicNative PRIVATE
    OpenSSL::SSL OpenSSL::Crypto ngtcp2_static ngtcp2_crypto_boringssl_static)
target_include_directories(PrismProtocolQuicNative PRIVATE
    "${ngtcp2_SOURCE_DIR}/lib/includes"
    "${ngtcp2_SOURCE_DIR}/crypto/includes")

LinkPrismTargets(PrismProtocolHttp PRIVATE PrismProtocolsCommon PrismCrypto)
LinkPrismTargets(PrismProtocolHttp PUBLIC
    PrismIngressModel PrismIngressContract PrismAccount PrismFoundation PrismLifecycle PrismTransport)
LinkPrismTargets(PrismProtocolHttp3 PUBLIC
    PrismProtocolHttp3Core PrismProtocolQuic PrismFoundation PrismTransport)
LinkPrismTargets(PrismProtocolHttp3 PRIVATE
    PrismProtocolQuicNative PrismCrypto
    OpenSSL::SSL OpenSSL::Crypto ngtcp2_static ngtcp2_crypto_boringssl_static nghttp3_static
    PrismIngressContract PrismLifecycle)
target_include_directories(PrismProtocolHttp3 PRIVATE
    "${ngtcp2_SOURCE_DIR}/lib/includes"
    "${ngtcp2_SOURCE_DIR}/crypto/includes"
    "${nghttp3_SOURCE_DIR}/lib/includes")

LinkPrismTargets(PrismProtocolProviderLifecycle INTERFACE
    PrismProtocolsCommon PrismProtocolMux PrismFoundation PrismLifecycle PrismAccount)
LinkPrismTargets(PrismProtocolMux PUBLIC
    PrismIngressContract PrismLifecycle PrismAccount PrismNet PrismProtocolHttp2 PrismFoundation PrismDiagnostic
    PrismNetworkModel PrismStreamContract PrismTransport)
LinkPrismTargets(PrismProtocolAnytls PUBLIC
    PrismIngressModel PrismIngressContract PrismStreamContract PrismAccount PrismFoundation PrismTransport)
LinkPrismTargets(PrismProtocolAnytls PRIVATE PrismLifecycle PrismProtocolMux OpenSSL::Crypto)
LinkPrismTargets(PrismProtocolShadowsocks2022 PUBLIC
    PrismProtocolsCommon PrismIngressModel PrismIngressContract PrismDatagramContract PrismAccount PrismLifecycle PrismProtocolMux
    PrismFoundation PrismCrypto PrismTransport)
LinkPrismTargets(PrismProtocolShadowsocks2022 PRIVATE PrismNetworkModel Blake3C OpenSSL::Crypto)
LinkPrismTargets(PrismProtocolSocks5 PUBLIC
    PrismProtocolsCommon PrismIngressModel PrismIngressContract PrismDatagramContract PrismAccount PrismLifecycle PrismProtocolMux
    PrismIoContracts PrismFoundation PrismDiagnostic PrismTransport)
LinkPrismTargets(PrismProtocolSocks5 PRIVATE PrismNetworkModel)
LinkPrismTargets(PrismProtocolTrojan PUBLIC
    PrismProtocolsCommon PrismIngressModel PrismIngressContract PrismDatagramContract PrismLifecycle PrismAccount PrismProtocolMux
    PrismProtocolProviderLifecycle PrismIoContracts PrismFoundation PrismTransport)
LinkPrismTargets(PrismProtocolTrojan PRIVATE PrismNetworkModel OpenSSL::Crypto)
LinkPrismTargets(PrismProtocolVless PUBLIC
    PrismProtocolsCommon PrismIngressModel PrismIngressContract PrismDatagramContract PrismLifecycle PrismAccount PrismNetworkModel PrismProtocolMux
    PrismProtocolProviderLifecycle PrismIoContracts PrismFoundation PrismTransport)
LinkPrismTargets(PrismProtocolVmess PUBLIC
    PrismProtocolsCommon PrismIngressModel PrismIngressContract PrismDatagramContract PrismLifecycle PrismAccount PrismNetworkModel PrismProtocolMux
    PrismProtocolProviderLifecycle PrismIoContracts PrismFoundation PrismCrypto PrismTransport)
LinkPrismTargets(PrismProtocolVmess PRIVATE OpenSSL::Crypto)

LinkPrismTargets(PrismProtocolHysteria2 PUBLIC
    PrismProtocolsCommon PrismProtocolHttp3Core PrismProtocolHttp3 PrismProtocolQuic
    PrismTransport PrismFoundation PrismAccount PrismIngressContract
    PrismIngressModel PrismLifecycle PrismNetworkModel)
LinkPrismTargets(PrismProtocolHysteria2 PRIVATE PrismProtocolQuicNative PrismDiagnostic)
LinkPrismTargets(PrismProtocolTuic PUBLIC
    PrismProtocolsCommon PrismProtocolQuic PrismAccount PrismFoundation
    PrismTransport PrismIngressModel PrismIngressContract PrismLifecycle)
LinkPrismTargets(PrismProtocolTuic PRIVATE
    PrismProtocolQuicNative PrismIoContracts PrismNetworkModel PrismDiagnostic OpenSSL::SSL)

LinkPrismTargets(PrismProtocolEch PUBLIC PrismFoundation OpenSSL::SSL)
LinkPrismTargets(PrismProtocolGun PUBLIC PrismFoundation PrismTransport PrismProtocolHttp2)
LinkPrismTargets(PrismProtocolGun PRIVATE PrismIoContracts PrismIngressContract PrismLifecycle)
LinkPrismTargets(PrismProtocolNative PUBLIC PrismFoundation PrismTransport OpenSSL::SSL)
LinkPrismTargets(PrismProtocolNative PRIVATE PrismIngressContract)
LinkPrismTargets(PrismProtocolReality PRIVATE PrismProtocolsCommon PrismFoundation PrismCrypto)
LinkPrismTargets(PrismProtocolReality PUBLIC PrismTransport)
LinkPrismTargets(PrismProtocolReality PRIVATE PrismIngressContract OpenSSL::Crypto)
LinkPrismTargets(PrismProtocolRestls PRIVATE PrismProtocolsCommon Blake3C)
LinkPrismTargets(PrismProtocolRestls PUBLIC PrismFoundation PrismTransport)
LinkPrismTargets(PrismProtocolShadowtls PRIVATE PrismProtocolsCommon PrismCrypto OpenSSL::Crypto)
LinkPrismTargets(PrismProtocolShadowtls PUBLIC PrismFoundation PrismTransport)
LinkPrismTargets(PrismProtocolTrusttunnel PUBLIC
    PrismIngressModel PrismIngressContract PrismAccount PrismFoundation PrismTransport PrismIoContracts OpenSSL::SSL)
LinkPrismTargets(PrismProtocolTrusttunnel PRIVATE PrismProtocolHttp2 PrismCrypto)
LinkPrismTargets(PrismProtocolWs PUBLIC PrismFoundation PrismTransport PrismIoContracts)
LinkPrismTargets(PrismProtocolWs PRIVATE PrismIngressContract OpenSSL::Crypto)
LinkPrismTargets(PrismProtocolXhttp PUBLIC PrismTransport PrismFoundation)
LinkPrismTargets(PrismProtocolXhttp PRIVATE
    PrismProtocolHttp2 PrismIoContracts PrismIngressContract PrismDiagnostic OpenSSL::SSL)

LinkPrismTargets(PrismComposition PUBLIC
    PrismAccount PrismFoundation PrismBuiltinCatalog PrismNetworkModel PrismIngressModel PrismIngressContract
    PrismDatagramContract PrismStreamContract PrismTransport PrismRuntime
    BoostSystemHeaderOnly
    PrismProtocolHttp PrismProtocolSocks5 PrismProtocolVmess PrismProtocolVless
    PrismProtocolTrojan PrismProtocolShadowsocks2022 PrismProtocolAnytls PrismProtocolRestls
    PrismProtocolTrusttunnel PrismProtocolShadowtls PrismProtocolWs
    PrismProtocolHysteria2 PrismProtocolTuic
    PrismProtocolMux PrismProtocolXhttp PrismProtocolGun PrismProtocolReality PrismProtocolHttp3)
LinkPrismTargets(PrismComposition PRIVATE PrismProtocolsCommon PrismProtocolNative)
LinkPrismTargets(PrismApplication PUBLIC
    PrismFoundation PrismStorageExec PrismDiagnostic PrismLifecycle PrismRuntime PrismNet PrismNetworkModel PrismIngressContract
    PrismDatagramContract PrismIngressModel PrismAccount PrismResource PrismStatistics PrismBuiltinCatalog PrismConfiguration
    PrismOperations PrismComposition
    BoostSystemHeaderOnly glaze::glaze)
LinkPrismTargets(PrismApplication PRIVATE PrismBoundary PrismCrypto)
LinkPrismTargets(PrismApplication PRIVATE PrismProtocolEch)
LinkPrismTargets(PrismApplication PRIVATE PrismDiagnoseBackend)
LinkPrismTargets(PrismApplication PRIVATE PrismProtocolHttp3)
LinkPrismTargets(PrismApplication PRIVATE OpenSSL::SSL OpenSSL::Crypto)
LinkPrismTargets(Prism PRIVATE PrismApplication)
