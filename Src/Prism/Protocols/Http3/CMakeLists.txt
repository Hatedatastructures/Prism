set(PrismProtocolHttp3CoreHeaders
    "${PROJECT_SOURCE_DIR}/Include/Prism/Protocols/Http3/Auth.hpp"
    "${PROJECT_SOURCE_DIR}/Include/Prism/Protocols/Http3/Decoder.hpp"
    "${PROJECT_SOURCE_DIR}/Include/Prism/Protocols/Http3/Encoder.hpp"
    "${PROJECT_SOURCE_DIR}/Include/Prism/Protocols/Http3/HeaderCap.hpp"
    "${PROJECT_SOURCE_DIR}/Include/Prism/Protocols/Http3/Qpack.hpp"
)
set(PrismProtocolHttp3CorePrivateHeaders
    "${PROJECT_SOURCE_DIR}/Src/Prism/Protocols/Http3/Detail/QpackTable.hpp"
    "${PROJECT_SOURCE_DIR}/Src/Prism/Protocols/Http3/Detail/Varint.hpp"
)
PrismAddStaticTarget(PrismProtocolHttp3Core
    SOURCES
        Auth.cpp
        Http3Codec.cpp
    HEADERS ${PrismProtocolHttp3CoreHeaders}
    PRIVATE_HEADERS ${PrismProtocolHttp3CorePrivateHeaders}
)

set(PrismProtocolHttp3Headers
    "${PROJECT_SOURCE_DIR}/Include/Prism/Protocols/Http3/NativeCli.hpp"
    "${PROJECT_SOURCE_DIR}/Include/Prism/Protocols/Http3/NativeSrv.hpp"
    "${PROJECT_SOURCE_DIR}/Include/Prism/Protocols/Http3/Server.hpp"
    "${PROJECT_SOURCE_DIR}/Include/Prism/Protocols/Http3/Session.hpp"
)
set(PrismProtocolHttp3PrivateHeaders
    "${PROJECT_SOURCE_DIR}/Src/Prism/Protocols/Http3/Detail/BoundQueue.hpp"
    "${PROJECT_SOURCE_DIR}/Src/Prism/Protocols/Http3/Detail/NativeCli.hpp"
    "${PROJECT_SOURCE_DIR}/Src/Prism/Protocols/Http3/Detail/CliCallApi.hpp"
    "${PROJECT_SOURCE_DIR}/Src/Prism/Protocols/Http3/Detail/NativeSrv.hpp"
    "${PROJECT_SOURCE_DIR}/Src/Prism/Protocols/Http3/Detail/Session.hpp"
    "${PROJECT_SOURCE_DIR}/Src/Prism/Protocols/Http3/Detail/TaskTrack.hpp"
)
PrismAddStaticTarget(PrismProtocolHttp3
    SOURCES
        CliCalls.cpp
        NativeCli.cpp
        CliLife.cpp
        NativeSrv.cpp
        SrvLife.cpp
        SrvOutDrv.cpp
        Server.cpp
        SessCalls.cpp
        SessInput.cpp
        SessLife.cpp
        SessOutput.cpp
        Session.cpp
    HEADERS ${PrismProtocolHttp3Headers}
    PRIVATE_HEADERS ${PrismProtocolHttp3PrivateHeaders}
)
