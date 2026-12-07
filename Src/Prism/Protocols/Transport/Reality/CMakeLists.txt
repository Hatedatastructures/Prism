set(PrismProtocolRealityHeaders
    "${PROJECT_SOURCE_DIR}/Include/Prism/Protocols/Transport/Reality.hpp"
)
set(PrismProtocolRealityPrivateHeaders
    "${PROJECT_SOURCE_DIR}/Src/Prism/Protocols/Transport/Reality/Crypto/Handshake.hpp"
    "${PROJECT_SOURCE_DIR}/Src/Prism/Protocols/Transport/Reality/Crypto/Record.hpp"
    "${PROJECT_SOURCE_DIR}/Src/Prism/Protocols/Transport/Reality/Session/TlsStream.hpp"
    "${PROJECT_SOURCE_DIR}/Src/Prism/Protocols/Transport/Reality/Session/TlsReadWrite.hpp"
    "${PROJECT_SOURCE_DIR}/Src/Prism/Protocols/Transport/Reality/Session/Handshake.hpp"
    "${PROJECT_SOURCE_DIR}/Src/Prism/Protocols/Transport/Reality/Crypto/KeyMaterial.hpp"
    "${PROJECT_SOURCE_DIR}/Src/Prism/Protocols/Transport/Reality/Crypto/SessionId.hpp"
    "${PROJECT_SOURCE_DIR}/Src/Prism/Protocols/Transport/Reality/Crypto/Tls13.hpp"
    "${PROJECT_SOURCE_DIR}/Src/Prism/Protocols/Transport/Reality/Session/TlsRecord.hpp"
    "${PROJECT_SOURCE_DIR}/Src/Prism/Protocols/Transport/Reality/Session/TlsSeal.hpp"
)
PrismAddStaticTarget(PrismProtocolReality
    SOURCES
        Admission.cpp
        Prepare.cpp
    HEADERS ${PrismProtocolRealityHeaders}
    PRIVATE_HEADERS ${PrismProtocolRealityPrivateHeaders}
)
