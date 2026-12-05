PrismAddInterfaceTarget(PrismIoContracts HEADERS
    "${PROJECT_SOURCE_DIR}/Include/Prism/Contract/Io/CarrAct.hpp"
    "${PROJECT_SOURCE_DIR}/Include/Prism/Contract/Io/CarrClsAck.hpp"
    "${PROJECT_SOURCE_DIR}/Include/Prism/Contract/Io/IoResult.hpp"
    "${PROJECT_SOURCE_DIR}/Include/Prism/Contract/Io/PktXferRes.hpp"
    "${PROJECT_SOURCE_DIR}/Include/Prism/Contract/Services/FirstXfer.hpp"
)

PrismAddInterfaceTarget(PrismIngressModel HEADERS
    "${PROJECT_SOURCE_DIR}/Include/Prism/Contract/Ingress/Protocol.hpp"
    "${PROJECT_SOURCE_DIR}/Include/Prism/Contract/Ingress/ProtConfig.hpp"
    "${PROJECT_SOURCE_DIR}/Include/Prism/Contract/Ingress/ReqMeta.hpp"
    "${PROJECT_SOURCE_DIR}/Include/Prism/Contract/Ingress/ProvFail.hpp"
    "${PROJECT_SOURCE_DIR}/Include/Prism/Contract/Ingress/CarrConfig.hpp"
)

PrismAddStaticTarget(PrismDatagramContract
    SOURCES
        Ingress/Datagram/Raw.cpp
    HEADERS
        "${PROJECT_SOURCE_DIR}/Include/Prism/Contract/Ingress/Datagram/Raw.hpp"
        "${PROJECT_SOURCE_DIR}/Include/Prism/Contract/Services/Datagram.hpp"
        "${PROJECT_SOURCE_DIR}/Include/Prism/Contract/Services/Datagram/DgramAssoc.hpp"
        "${PROJECT_SOURCE_DIR}/Include/Prism/Contract/Services/Datagram/Egress.hpp"
)

PrismAddInterfaceTarget(PrismStreamContract HEADERS
    "${PROJECT_SOURCE_DIR}/Include/Prism/Contract/Services/Stream.hpp"
)

PrismAddStaticTarget(PrismIngressContract
    SOURCES
        Ingress/Admission/Transport/Retirement.cpp
        Ingress/AdmitState.cpp
        Ingress/InboundAdm.cpp
        Ingress/MuxRootReq.cpp
        Ingress/QuicConn.cpp
        Ingress/StreamCat.cpp
    HEADERS
        "${PROJECT_SOURCE_DIR}/Include/Prism/Contract/Ingress/Admission/Transport/Retirement.hpp"
        "${PROJECT_SOURCE_DIR}/Include/Prism/Contract/Ingress/CarrCatOwn.hpp"
        "${PROJECT_SOURCE_DIR}/Include/Prism/Contract/Ingress/Datagram/DgramSel.hpp"
        "${PROJECT_SOURCE_DIR}/Include/Prism/Contract/Ingress/Datagram/DgramSess.hpp"
        "${PROJECT_SOURCE_DIR}/Include/Prism/Contract/Ingress/DataPlane.hpp"
        "${PROJECT_SOURCE_DIR}/Include/Prism/Contract/Ingress/InboundAdm.hpp"
        "${PROJECT_SOURCE_DIR}/Include/Prism/Contract/Ingress/MuxRootReq.hpp"
        "${PROJECT_SOURCE_DIR}/Include/Prism/Contract/Ingress/MuxSession.hpp"
        "${PROJECT_SOURCE_DIR}/Include/Prism/Contract/Ingress/QuicConn.hpp"
        "${PROJECT_SOURCE_DIR}/Include/Prism/Contract/Ingress/StreamCat.hpp"
        "${PROJECT_SOURCE_DIR}/Include/Prism/Contract/Ingress/StrmFact.hpp"
        "${PROJECT_SOURCE_DIR}/Include/Prism/Contract/Services/AuthSvcs.hpp"
        "${PROJECT_SOURCE_DIR}/Include/Prism/Contract/Services/Quic.hpp"
    PRIVATE_HEADERS
        Ingress/Detail/AdmitState.hpp
)
