set(PrismProtocolWsHeaders
    "${PROJECT_SOURCE_DIR}/Include/Prism/Protocols/Ws/WsStream.hpp"
)
set(PrismProtocolWsPrivateHeaders
    "${PROJECT_SOURCE_DIR}/Src/Prism/Protocols/Ws/Detail/Codec.hpp"
    "${PROJECT_SOURCE_DIR}/Src/Prism/Protocols/Ws/Detail/Connection/ConnClose.hpp"
    "${PROJECT_SOURCE_DIR}/Src/Prism/Protocols/Ws/Detail/Connection/ConnFrame.hpp"
    "${PROJECT_SOURCE_DIR}/Src/Prism/Protocols/Ws/Detail/Connection/FrameValid.hpp"
    "${PROJECT_SOURCE_DIR}/Src/Prism/Protocols/Ws/Detail/Connection/Handshake.hpp"
    "${PROJECT_SOURCE_DIR}/Src/Prism/Protocols/Ws/Detail/Connection/Session.hpp"
    "${PROJECT_SOURCE_DIR}/Src/Prism/Protocols/Ws/Detail/Connection/ConnStream.hpp"
    "${PROJECT_SOURCE_DIR}/Src/Prism/Protocols/Ws/Detail/Connection/Transport.hpp"
    "${PROJECT_SOURCE_DIR}/Src/Prism/Protocols/Ws/Detail/FrameGate.hpp"
    "${PROJECT_SOURCE_DIR}/Src/Prism/Protocols/Ws/Detail/WsOwner.hpp"
)
PrismAddStaticTarget(PrismProtocolWs
    SOURCES
        WsStream.cpp
        WsCodec.cpp
    HEADERS ${PrismProtocolWsHeaders}
    PRIVATE_HEADERS ${PrismProtocolWsPrivateHeaders}
)
