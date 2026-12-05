set(PrismProtocolRealityHeaders
    "${PROJECT_SOURCE_DIR}/Include/Prism/Protocols/Reality/CarrPrep.hpp"
    "${PROJECT_SOURCE_DIR}/Include/Prism/Protocols/Reality/CarrTypes.hpp"
    "${PROJECT_SOURCE_DIR}/Include/Prism/Protocols/Reality/Prepared.hpp"
)
set(PrismProtocolRealityPrivateHeaders
    "${PROJECT_SOURCE_DIR}/Src/Prism/Protocols/Reality/Detail/CarrHs.hpp"
    "${PROJECT_SOURCE_DIR}/Src/Prism/Protocols/Reality/Detail/CarrRecord.hpp"
    "${PROJECT_SOURCE_DIR}/Src/Prism/Protocols/Reality/Detail/TlsStream.hpp"
    "${PROJECT_SOURCE_DIR}/Src/Prism/Protocols/Reality/Detail/TlsOps.hpp"
    "${PROJECT_SOURCE_DIR}/Src/Prism/Protocols/Reality/Detail/Handshake.hpp"
    "${PROJECT_SOURCE_DIR}/Src/Prism/Protocols/Reality/Detail/KeyMat.hpp"
    "${PROJECT_SOURCE_DIR}/Src/Prism/Protocols/Reality/Detail/SessionId.hpp"
    "${PROJECT_SOURCE_DIR}/Src/Prism/Protocols/Reality/Detail/Tls13.hpp"
    "${PROJECT_SOURCE_DIR}/Src/Prism/Protocols/Reality/Detail/TlsRecord.hpp"
    "${PROJECT_SOURCE_DIR}/Src/Prism/Protocols/Reality/Detail/TlsSeal.hpp"
)
PrismAddStaticTarget(PrismProtocolReality
    SOURCES
        Admission.cpp
        Prepare.cpp
    HEADERS ${PrismProtocolRealityHeaders}
    PRIVATE_HEADERS ${PrismProtocolRealityPrivateHeaders}
)
