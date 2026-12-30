set(PrismProtocolGunHeaders
    "${PROJECT_SOURCE_DIR}/Include/Prism/Protocols/Gun/Wire.hpp"
    "${PROJECT_SOURCE_DIR}/Include/Prism/Protocols/Gun/Conn.hpp"
    "${PROJECT_SOURCE_DIR}/Include/Prism/Protocols/Gun/GrpcApi.hpp"
    "${PROJECT_SOURCE_DIR}/Include/Prism/Protocols/Gun/MessageParser.hpp"
    "${PROJECT_SOURCE_DIR}/Include/Prism/Protocols/Gun/Gun.hpp"
)
set(PrismProtocolGunPrivateHeaders
    "${PROJECT_SOURCE_DIR}/Src/Prism/Protocols/Gun/Detail/Action.hpp"
    "${PROJECT_SOURCE_DIR}/Src/Prism/Protocols/Gun/Detail/Driver.hpp"
    "${PROJECT_SOURCE_DIR}/Src/Prism/Protocols/Gun/Detail/Factory.hpp"
    "${PROJECT_SOURCE_DIR}/Src/Prism/Protocols/Gun/Detail/Pipe.hpp"
)
PrismAddStaticTarget(PrismProtocolGun
    SOURCES
        Wire.cpp
        GrpcApi.cpp
        GrpcPipe.cpp
        GrpcLoop.cpp
        GrpcFrame.cpp
        MessageParser.cpp
    HEADERS ${PrismProtocolGunHeaders}
    PRIVATE_HEADERS ${PrismProtocolGunPrivateHeaders}
)
