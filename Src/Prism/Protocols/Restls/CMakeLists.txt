set(PrismProtocolRestlsHeaders
    "${PROJECT_SOURCE_DIR}/Include/Prism/Protocols/Restls.hpp"
)
set(PrismProtocolRestlsPrivateHeaders
    "${PROJECT_SOURCE_DIR}/Src/Prism/Protocols/Restls/Records.hpp"
    "${PROJECT_SOURCE_DIR}/Src/Prism/Protocols/Restls/Detail/Session.hpp"
    "${PROJECT_SOURCE_DIR}/Src/Prism/Protocols/Restls/FrameIo.hpp"
    "${PROJECT_SOURCE_DIR}/Src/Prism/Protocols/Restls/Detail/Retirement.hpp"
    "${PROJECT_SOURCE_DIR}/Src/Prism/Protocols/Restls/Detail/ServerSession.hpp"
    "${PROJECT_SOURCE_DIR}/Src/Prism/Protocols/Restls/WireIo.hpp"
)
PrismAddStaticTarget(PrismProtocolRestls
    SOURCES
        Restls.cpp
    HEADERS ${PrismProtocolRestlsHeaders}
    PRIVATE_HEADERS ${PrismProtocolRestlsPrivateHeaders}
)
