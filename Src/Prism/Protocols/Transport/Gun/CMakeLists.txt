set(PrismProtocolGunHeaders
    "${PROJECT_SOURCE_DIR}/Include/Prism/Protocols/Transport/Gun/Wire.hpp"
    "${PROJECT_SOURCE_DIR}/Include/Prism/Protocols/Transport/Gun/Conn.hpp"
    "${PROJECT_SOURCE_DIR}/Include/Prism/Protocols/Transport/Gun/GrpcApi.hpp"
    "${PROJECT_SOURCE_DIR}/Include/Prism/Protocols/Transport/Gun/MessageParser.hpp"
    "${PROJECT_SOURCE_DIR}/Include/Prism/Protocols/Transport/Gun/Gun.hpp"
)
set(PrismProtocolGunPrivateHeaders
    "${PROJECT_SOURCE_DIR}/Src/Prism/Protocols/Transport/Gun/Detail/Action.hpp"
    "${PROJECT_SOURCE_DIR}/Src/Prism/Protocols/Transport/Gun/Detail/Driver.hpp"
    "${PROJECT_SOURCE_DIR}/Src/Prism/Protocols/Transport/Gun/Detail/Factory.hpp"
    "${PROJECT_SOURCE_DIR}/Src/Prism/Protocols/Transport/Gun/Detail/Pipe.hpp"
    "${PROJECT_SOURCE_DIR}/Src/Prism/Protocols/Transport/Gun/Detail/Session.hpp"
)
PrismAddStaticTarget(PrismProtocolGun
    SOURCES
        Wire.cpp
        GrpcApi.cpp
        GrpcFrame.cpp
        MessageParser.cpp
        GrpcSession.cpp
    HEADERS ${PrismProtocolGunHeaders}
    PRIVATE_HEADERS ${PrismProtocolGunPrivateHeaders}
)
