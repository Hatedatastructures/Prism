set(PrismProtocolWsHeaders
    "${PROJECT_SOURCE_DIR}/Include/Prism/Protocols/Transport/WebSocket.hpp"
)
set(PrismProtocolWsPrivateHeaders
    "${PROJECT_SOURCE_DIR}/Src/Prism/Protocols/Transport/WebSocket/Framing.hpp"
    "${PROJECT_SOURCE_DIR}/Src/Prism/Protocols/Transport/WebSocket/Frame/Close.hpp"
    "${PROJECT_SOURCE_DIR}/Src/Prism/Protocols/Transport/WebSocket/Frame/Parsing.hpp"
    "${PROJECT_SOURCE_DIR}/Src/Prism/Protocols/Transport/WebSocket/Frame/Valid.hpp"
    "${PROJECT_SOURCE_DIR}/Src/Prism/Protocols/Transport/WebSocket/Session/Handshake.hpp"
    "${PROJECT_SOURCE_DIR}/Src/Prism/Protocols/Transport/WebSocket/Session/Session.hpp"
    "${PROJECT_SOURCE_DIR}/Src/Prism/Protocols/Transport/WebSocket/Frame/Stream.hpp"
    "${PROJECT_SOURCE_DIR}/Src/Prism/Protocols/Transport/WebSocket/Session/Transport.hpp"
    "${PROJECT_SOURCE_DIR}/Src/Prism/Protocols/Transport/WebSocket/FrameGate.hpp"
    "${PROJECT_SOURCE_DIR}/Src/Prism/Protocols/Transport/WebSocket/Owner.hpp"
)
PrismAddStaticTarget(PrismProtocolWs
    SOURCES
        Stream.cpp
        Wire.cpp
    HEADERS ${PrismProtocolWsHeaders}
    PRIVATE_HEADERS ${PrismProtocolWsPrivateHeaders}
)
