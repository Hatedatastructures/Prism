set(PrismProtocolShadowtlsHeaders
    "${PROJECT_SOURCE_DIR}/Include/Prism/Protocols/Transport/ShadowTls.hpp"
)
set(PrismProtocolShadowtlsPrivateHeaders
    "${PROJECT_SOURCE_DIR}/Src/Prism/Protocols/Transport/ShadowTls/Wire/Wire.hpp"
    "${PROJECT_SOURCE_DIR}/Src/Prism/Protocols/Transport/ShadowTls/Wire/Hello.hpp"
    "${PROJECT_SOURCE_DIR}/Src/Prism/Protocols/Transport/ShadowTls/Session.hpp"
    "${PROJECT_SOURCE_DIR}/Src/Prism/Protocols/Transport/ShadowTls/SessionMethods.hpp"
    "${PROJECT_SOURCE_DIR}/Src/Prism/Protocols/Transport/ShadowTls/Wire/FrameAuth.hpp"
    "${PROJECT_SOURCE_DIR}/Src/Prism/Protocols/Transport/ShadowTls/Wire/RecordProtect.hpp"
    "${PROJECT_SOURCE_DIR}/Src/Prism/Protocols/Transport/ShadowTls/Wire/RecordRead.hpp"
    "${PROJECT_SOURCE_DIR}/Src/Prism/Protocols/Transport/ShadowTls/RelayIo.hpp"
    "${PROJECT_SOURCE_DIR}/Src/Prism/Protocols/Transport/ShadowTls/Retirement.hpp"
    "${PROJECT_SOURCE_DIR}/Src/Prism/Protocols/Transport/ShadowTls/ServerSession.hpp"
)
PrismAddStaticTarget(PrismProtocolShadowtls
    SOURCES
        Shadowtls.cpp
        Wire/RecordRead.cpp
    HEADERS ${PrismProtocolShadowtlsHeaders}
    PRIVATE_HEADERS ${PrismProtocolShadowtlsPrivateHeaders}
)
