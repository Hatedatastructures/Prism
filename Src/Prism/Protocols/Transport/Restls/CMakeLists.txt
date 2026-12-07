set(PrismProtocolRestlsHeaders
    "${PROJECT_SOURCE_DIR}/Include/Prism/Protocols/Transport/Restls.hpp"
)
set(PrismProtocolRestlsPrivateHeaders
    "${PROJECT_SOURCE_DIR}/Src/Prism/Protocols/Transport/Restls/Records.hpp"
    "${PROJECT_SOURCE_DIR}/Src/Prism/Protocols/Transport/Restls/Detail/Session.hpp"
    "${PROJECT_SOURCE_DIR}/Src/Prism/Protocols/Transport/Restls/FrameIo.hpp"
    "${PROJECT_SOURCE_DIR}/Src/Prism/Protocols/Transport/Restls/Detail/Retirement.hpp"
    "${PROJECT_SOURCE_DIR}/Src/Prism/Protocols/Transport/Restls/Detail/ServerSession.hpp"
    "${PROJECT_SOURCE_DIR}/Src/Prism/Protocols/Transport/Restls/WireIo.hpp"
)
PrismAddStaticTarget(PrismProtocolRestls
    SOURCES
        Restls.cpp
    HEADERS ${PrismProtocolRestlsHeaders}
    PRIVATE_HEADERS ${PrismProtocolRestlsPrivateHeaders}
)
