set(PrismProtocolShadowtlsHeaders
    "${PROJECT_SOURCE_DIR}/Include/Prism/Protocols/ShadowTls.hpp"
)
set(PrismProtocolShadowtlsPrivateHeaders
    "${PROJECT_SOURCE_DIR}/Src/Prism/Protocols/ShadowTls/Wire/Wire.hpp"
    "${PROJECT_SOURCE_DIR}/Src/Prism/Protocols/ShadowTls/Wire/Hello.hpp"
    "${PROJECT_SOURCE_DIR}/Src/Prism/Protocols/ShadowTls/Session.hpp"
    "${PROJECT_SOURCE_DIR}/Src/Prism/Protocols/ShadowTls/SessionMethods.hpp"
    "${PROJECT_SOURCE_DIR}/Src/Prism/Protocols/ShadowTls/Wire/FrameAuth.hpp"
    "${PROJECT_SOURCE_DIR}/Src/Prism/Protocols/ShadowTls/Wire/RecordProtect.hpp"
    "${PROJECT_SOURCE_DIR}/Src/Prism/Protocols/ShadowTls/Wire/RecordRead.hpp"
    "${PROJECT_SOURCE_DIR}/Src/Prism/Protocols/ShadowTls/RelayIo.hpp"
    "${PROJECT_SOURCE_DIR}/Src/Prism/Protocols/ShadowTls/Retirement.hpp"
    "${PROJECT_SOURCE_DIR}/Src/Prism/Protocols/ShadowTls/ServerSession.hpp"
)
PrismAddStaticTarget(PrismProtocolShadowtls
    SOURCES
        Shadowtls.cpp
        Wire/RecordRead.cpp
    HEADERS ${PrismProtocolShadowtlsHeaders}
    PRIVATE_HEADERS ${PrismProtocolShadowtlsPrivateHeaders}
)
