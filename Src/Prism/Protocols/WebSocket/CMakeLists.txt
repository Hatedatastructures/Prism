set(PrismProtocolWsHeaders
    "${PROJECT_SOURCE_DIR}/Include/Prism/Protocols/WebSocket.hpp"
)
set(PrismProtocolWsPrivateHeaders
    "${PROJECT_SOURCE_DIR}/Src/Prism/Protocols/WebSocket/Framing.hpp"
    "${PROJECT_SOURCE_DIR}/Src/Prism/Protocols/WebSocket/Frame/Close.hpp"
    "${PROJECT_SOURCE_DIR}/Src/Prism/Protocols/WebSocket/Frame/Parsing.hpp"
    "${PROJECT_SOURCE_DIR}/Src/Prism/Protocols/WebSocket/Frame/Valid.hpp"
    "${PROJECT_SOURCE_DIR}/Src/Prism/Protocols/WebSocket/Session/Handshake.hpp"
    "${PROJECT_SOURCE_DIR}/Src/Prism/Protocols/WebSocket/Session/Session.hpp"
    "${PROJECT_SOURCE_DIR}/Src/Prism/Protocols/WebSocket/Frame/Stream.hpp"
    "${PROJECT_SOURCE_DIR}/Src/Prism/Protocols/WebSocket/Session/Transport.hpp"
    "${PROJECT_SOURCE_DIR}/Src/Prism/Protocols/WebSocket/FrameGate.hpp"
    "${PROJECT_SOURCE_DIR}/Src/Prism/Protocols/WebSocket/Owner.hpp"
)
PrismAddStaticTarget(PrismProtocolWs
    SOURCES
        Stream.cpp
        Wire.cpp
    HEADERS ${PrismProtocolWsHeaders}
    PRIVATE_HEADERS ${PrismProtocolWsPrivateHeaders}
)
