set(PrismProtocolGunHeaders
    "${PROJECT_SOURCE_DIR}/Include/Prism/Protocols/Gun/Codec.hpp"
    "${PROJECT_SOURCE_DIR}/Include/Prism/Protocols/Gun/CodecTypes.hpp"
    "${PROJECT_SOURCE_DIR}/Include/Prism/Protocols/Gun/Conn.hpp"
    "${PROJECT_SOURCE_DIR}/Include/Prism/Protocols/Gun/GrpcStream.hpp"
    "${PROJECT_SOURCE_DIR}/Include/Prism/Protocols/Gun/GrpcApi.hpp"
    "${PROJECT_SOURCE_DIR}/Include/Prism/Protocols/Gun/GrpcFrame.hpp"
    "${PROJECT_SOURCE_DIR}/Include/Prism/Protocols/Gun/MsgDecoder.hpp"
    "${PROJECT_SOURCE_DIR}/Include/Prism/Protocols/Gun/Gun.hpp"
)
set(PrismProtocolGunPrivateHeaders
    "${PROJECT_SOURCE_DIR}/Src/Prism/Protocols/Gun/Detail/GrpcAct.hpp"
    "${PROJECT_SOURCE_DIR}/Src/Prism/Protocols/Gun/Detail/GrpcDriver.hpp"
    "${PROJECT_SOURCE_DIR}/Src/Prism/Protocols/Gun/Detail/GrpcFact.hpp"
    "${PROJECT_SOURCE_DIR}/Src/Prism/Protocols/Gun/Detail/GrpcPipe.hpp"
    "${PROJECT_SOURCE_DIR}/Src/Prism/Protocols/Gun/Detail/GrpcSess.hpp"
)
PrismAddStaticTarget(PrismProtocolGun
    SOURCES
        Codec.cpp
        GrpcApi.cpp
        GrpcStream.cpp
        GrpcFrame.cpp
        MsgDecoder.cpp
        GrpcSess.cpp
    HEADERS ${PrismProtocolGunHeaders}
    PRIVATE_HEADERS ${PrismProtocolGunPrivateHeaders}
)
