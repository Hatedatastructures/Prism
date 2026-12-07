PrismAddInterfaceTarget(PrismIoContracts HEADERS
    "${PROJECT_SOURCE_DIR}/Include/Prism/Contracts/Io/TransportAction.hpp"
    "${PROJECT_SOURCE_DIR}/Include/Prism/Contracts/Io/CloseAck.hpp"
    "${PROJECT_SOURCE_DIR}/Include/Prism/Contracts/Io/Result.hpp"
)

PrismAddInterfaceTarget(PrismIngressModel HEADERS
    "${PROJECT_SOURCE_DIR}/Include/Prism/Contracts/Ingress/Protocol.hpp"
    "${PROJECT_SOURCE_DIR}/Include/Prism/Contracts/Ingress/ProtocolConfig.hpp"
    "${PROJECT_SOURCE_DIR}/Include/Prism/Contracts/Plane/RequestMetadata.hpp"
    "${PROJECT_SOURCE_DIR}/Include/Prism/Contracts/Ingress/ProviderFailure.hpp"
    "${PROJECT_SOURCE_DIR}/Include/Prism/Contracts/Ingress/TransportConfig.hpp"
)

PrismAddStaticTarget(PrismDatagramContract
    SOURCES
        Transport/RawPacket.cpp
    HEADERS
        "${PROJECT_SOURCE_DIR}/Include/Prism/Contracts/Packet/Raw.hpp"
        "${PROJECT_SOURCE_DIR}/Include/Prism/Contracts/Packet/Service.hpp"
        "${PROJECT_SOURCE_DIR}/Include/Prism/Contracts/Packet/Association.hpp"
        "${PROJECT_SOURCE_DIR}/Include/Prism/Contracts/Packet/Egress.hpp"
)

PrismAddInterfaceTarget(PrismStreamContract HEADERS
    "${PROJECT_SOURCE_DIR}/Include/Prism/Contracts/Services/Stream.hpp"
)

PrismAddStaticTarget(PrismIngressContract
    SOURCES
        Ingress/Retirement.cpp
        Ingress/AdmissionState.cpp
        Ingress/InboundAdmission.cpp
        Transport/MuxRootTicket.cpp
        Transport/QuicConnection.cpp
        Transport/StreamCatalog.cpp
    HEADERS
        "${PROJECT_SOURCE_DIR}/Include/Prism/Contracts/Ingress/Retirement.hpp"
        "${PROJECT_SOURCE_DIR}/Include/Prism/Contracts/Transport/Catalog.hpp"
        "${PROJECT_SOURCE_DIR}/Include/Prism/Contracts/Packet/Select.hpp"
        "${PROJECT_SOURCE_DIR}/Include/Prism/Contracts/Packet/Session.hpp"
        "${PROJECT_SOURCE_DIR}/Include/Prism/Contracts/Plane/DataPlane.hpp"
        "${PROJECT_SOURCE_DIR}/Include/Prism/Contracts/Ingress/InboundAdmission.hpp"
        "${PROJECT_SOURCE_DIR}/Include/Prism/Contracts/Transport/MuxRootTicket.hpp"
        "${PROJECT_SOURCE_DIR}/Include/Prism/Contracts/Transport/MuxSession.hpp"
        "${PROJECT_SOURCE_DIR}/Include/Prism/Contracts/Transport/QuicConnection.hpp"
        "${PROJECT_SOURCE_DIR}/Include/Prism/Contracts/Plane/StreamCatalog.hpp"
        "${PROJECT_SOURCE_DIR}/Include/Prism/Contracts/Plane/StreamFactory.hpp"
        "${PROJECT_SOURCE_DIR}/Include/Prism/Contracts/Services/Auth.hpp"
        "${PROJECT_SOURCE_DIR}/Include/Prism/Contracts/Services/Quic.hpp"
    PRIVATE_HEADERS
        Ingress/AdmissionState.hpp
)
