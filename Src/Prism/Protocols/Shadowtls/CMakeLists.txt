set(PrismProtocolShadowtlsHeaders
    "${PROJECT_SOURCE_DIR}/Include/Prism/Protocols/Shadowtls/Shadowtls.hpp"
    "${PROJECT_SOURCE_DIR}/Include/Prism/Protocols/Shadowtls/Types.hpp"
)
set(PrismProtocolShadowtlsPrivateHeaders
    "${PROJECT_SOURCE_DIR}/Src/Prism/Protocols/Shadowtls/Detail/CarrWire.hpp"
    "${PROJECT_SOURCE_DIR}/Src/Prism/Protocols/Shadowtls/Detail/Hello.hpp"
    "${PROJECT_SOURCE_DIR}/Src/Prism/Protocols/Shadowtls/Detail/Conn.hpp"
    "${PROJECT_SOURCE_DIR}/Src/Prism/Protocols/Shadowtls/Detail/ConnOps.hpp"
    "${PROJECT_SOURCE_DIR}/Src/Prism/Protocols/Shadowtls/Detail/FrameAuth.hpp"
    "${PROJECT_SOURCE_DIR}/Src/Prism/Protocols/Shadowtls/Detail/RecProtect.hpp"
    "${PROJECT_SOURCE_DIR}/Src/Prism/Protocols/Shadowtls/Detail/RecordRx.hpp"
    "${PROJECT_SOURCE_DIR}/Src/Prism/Protocols/Shadowtls/Detail/RelayIo.hpp"
    "${PROJECT_SOURCE_DIR}/Src/Prism/Protocols/Shadowtls/Detail/Retirement.hpp"
    "${PROJECT_SOURCE_DIR}/Src/Prism/Protocols/Shadowtls/Detail/SrvSession.hpp"
)
PrismAddStaticTarget(PrismProtocolShadowtls
    SOURCES
        Shadowtls.cpp
        Types.cpp
        Detail/RecordRx.cpp
    HEADERS ${PrismProtocolShadowtlsHeaders}
    PRIVATE_HEADERS ${PrismProtocolShadowtlsPrivateHeaders}
)
