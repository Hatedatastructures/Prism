set(PrismProtocolRealityHeaders
    "${PROJECT_SOURCE_DIR}/Include/Prism/Protocols/Reality.hpp"
)
set(PrismProtocolRealityPrivateHeaders
    "${PROJECT_SOURCE_DIR}/Src/Prism/Protocols/Reality/Crypto/Handshake.hpp"
    "${PROJECT_SOURCE_DIR}/Src/Prism/Protocols/Reality/Crypto/Record.hpp"
    "${PROJECT_SOURCE_DIR}/Src/Prism/Protocols/Reality/Session/TlsStream.hpp"
    "${PROJECT_SOURCE_DIR}/Src/Prism/Protocols/Reality/Session/TlsReadWrite.hpp"
    "${PROJECT_SOURCE_DIR}/Src/Prism/Protocols/Reality/Session/Handshake.hpp"
    "${PROJECT_SOURCE_DIR}/Src/Prism/Protocols/Reality/Crypto/KeyMaterial.hpp"
    "${PROJECT_SOURCE_DIR}/Src/Prism/Protocols/Reality/Crypto/SessionId.hpp"
    "${PROJECT_SOURCE_DIR}/Src/Prism/Protocols/Reality/Crypto/Tls13.hpp"
    "${PROJECT_SOURCE_DIR}/Src/Prism/Protocols/Reality/Session/TlsRecord.hpp"
    "${PROJECT_SOURCE_DIR}/Src/Prism/Protocols/Reality/Session/TlsSeal.hpp"
)
PrismAddStaticTarget(PrismProtocolReality
    SOURCES
        Admission.cpp
        Fallback.cpp
        Prepare.cpp
    HEADERS ${PrismProtocolRealityHeaders}
    PRIVATE_HEADERS ${PrismProtocolRealityPrivateHeaders}
)
