set(PrismBuiltinCatalogPublicHeaders
    "${PROJECT_SOURCE_DIR}/Include/Prism/Application/Composition/Builtin/CapabilitySet.hpp"
    "${PROJECT_SOURCE_DIR}/Include/Prism/Application/Composition/Builtin/Descriptor.hpp"
    "${PROJECT_SOURCE_DIR}/Include/Prism/Application/Composition/Builtin/Protocols.hpp"
    "${PROJECT_SOURCE_DIR}/Include/Prism/Application/Composition/Builtin/Registry.hpp"
    "${PROJECT_SOURCE_DIR}/Include/Prism/Application/Composition/Builtin/Snapshot.hpp"
    "${PROJECT_SOURCE_DIR}/Include/Prism/Application/Composition/ProtocolCatalog.hpp"
)

PrismAddStaticTarget(PrismBuiltinCatalog
    SOURCES
        Builtin/Registry.cpp
        Builtin/Snapshot.cpp
        Builtin/Protocols.cpp
        ProtocolCatalog.cpp
    HEADERS ${PrismBuiltinCatalogPublicHeaders})

set(PrismCompositionPublicHeaders
    "${PROJECT_SOURCE_DIR}/Include/Prism/Application/Composition/Provider/BoundCatalog.hpp"
    "${PROJECT_SOURCE_DIR}/Include/Prism/Application/Composition/MuxProvider.hpp"
    "${PROJECT_SOURCE_DIR}/Include/Prism/Application/Composition/CredentialPrepare.hpp"
    "${PROJECT_SOURCE_DIR}/Include/Prism/Application/Composition/Provider/Catalog.hpp"
    "${PROJECT_SOURCE_DIR}/Include/Prism/Application/Composition/Provider/CatalogInputs.hpp"
    "${PROJECT_SOURCE_DIR}/Include/Prism/Application/Composition/Provider/TlsOwner.hpp"
    "${PROJECT_SOURCE_DIR}/Include/Prism/Application/Composition/Provider/TlsCatalog.hpp"
    "${PROJECT_SOURCE_DIR}/Include/Prism/Application/Composition/Recognition/CandidateFactory.hpp"
    "${PROJECT_SOURCE_DIR}/Include/Prism/Application/Composition/Recognition/CandidateModel.hpp"
    "${PROJECT_SOURCE_DIR}/Include/Prism/Application/Composition/Recognition/Registry.hpp"
    "${PROJECT_SOURCE_DIR}/Include/Prism/Application/Composition/Recognition/Transport/LayerMaker.hpp"
    "${PROJECT_SOURCE_DIR}/Include/Prism/Application/Composition/Recognition/ProfileBuilder.hpp"
    "${PROJECT_SOURCE_DIR}/Include/Prism/Application/Composition/Recognition/Transport/Restls.hpp"
    "${PROJECT_SOURCE_DIR}/Include/Prism/Application/Composition/Recognition/Transport/ShadowTls.hpp"
    "${PROJECT_SOURCE_DIR}/Include/Prism/Application/Composition/Recognition/Transport/TlsFactory.hpp"
    "${PROJECT_SOURCE_DIR}/Include/Prism/Application/Composition/Recognition/Transport/TlsModel.hpp"
    "${PROJECT_SOURCE_DIR}/Include/Prism/Application/Composition/Recognition/Transport/TlsAdmission.hpp"
    "${PROJECT_SOURCE_DIR}/Include/Prism/Application/Composition/Recognition/TunnelCandidate.hpp"
)

set(PrismCompositionPrivateHeaders
    "${PROJECT_SOURCE_DIR}/Src/Prism/Application/Composition/InstancePrepare.hpp"
    "${PROJECT_SOURCE_DIR}/Src/Prism/Application/Composition/Recognition/Detail/Failure.hpp"
    "${PROJECT_SOURCE_DIR}/Src/Prism/Application/Composition/Recognition/Detail/CandidatePrepare.hpp"
    "${PROJECT_SOURCE_DIR}/Src/Prism/Application/Composition/Recognition/Detail/TlsProbe.hpp"
    "${PROJECT_SOURCE_DIR}/Src/Prism/Application/Composition/Recognition/Detail/TransportRunner.hpp")

PrismAddStaticTarget(PrismComposition
    SOURCES
        Provider/BoundCatalog.cpp
        Provider/MuxProvider.cpp
        Provider/Catalog.cpp
        CredentialPrepare.cpp
        InstancePrepare.cpp
        Provider/TlsOwner.cpp
        Provider/TlsCatalog.cpp
        Recognition/Tls/Factory.cpp
        Recognition/CandidateFactory.cpp
        Recognition/CandidateAuth.cpp
        Recognition/Registry.cpp
        Recognition/Tls/Common.cpp
        Recognition/Tls/Websocket.cpp
        Recognition/Tls/Xhttp.cpp
        Recognition/Transport/Gun.cpp
        Recognition/Transport/Reality.cpp
        Recognition/Transport/NativeTls.cpp
        Recognition/Transport/Restls.cpp
        Recognition/Transport/ShadowTls.cpp
        Recognition/TunnelCandidate.cpp
        Recognition/Transport/LayerMaker.cpp
        Recognition/ProfileBuilder.cpp
        Recognition/Tls/Model.cpp
        Recognition/Tls/Recognize.cpp
    HEADERS ${PrismCompositionPublicHeaders}
    PRIVATE_HEADERS ${PrismCompositionPrivateHeaders})
