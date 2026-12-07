set(PrismProtocolHttp3CoreHeaders
    "${PROJECT_SOURCE_DIR}/Include/Prism/Protocols/Http/V3/Auth.hpp"
    "${PROJECT_SOURCE_DIR}/Include/Prism/Protocols/Http/V3/Qpack.hpp"
)
set(PrismProtocolHttp3CorePrivateHeaders
    )
PrismAddStaticTarget(PrismProtocolHttp3Core
    SOURCES
        Auth.cpp
        Qpack.cpp
    HEADERS ${PrismProtocolHttp3CoreHeaders}
    PRIVATE_HEADERS ${PrismProtocolHttp3CorePrivateHeaders}
)

set(PrismProtocolHttp3Headers
    "${PROJECT_SOURCE_DIR}/Include/Prism/Protocols/Http/V3/NativeClient.hpp"
    "${PROJECT_SOURCE_DIR}/Include/Prism/Protocols/Http/V3/NativeServer.hpp"
    "${PROJECT_SOURCE_DIR}/Include/Prism/Protocols/Http/V3/Server.hpp"
    "${PROJECT_SOURCE_DIR}/Include/Prism/Protocols/Http/V3/Session.hpp"
)
set(PrismProtocolHttp3PrivateHeaders
    "${PROJECT_SOURCE_DIR}/Src/Prism/Protocols/Http/V3/Detail/BoundQueue.hpp"
    "${PROJECT_SOURCE_DIR}/Src/Prism/Protocols/Http/V3/Detail/NativeClient.hpp"
    "${PROJECT_SOURCE_DIR}/Src/Prism/Protocols/Http/V3/Detail/ClientCallApi.hpp"
    "${PROJECT_SOURCE_DIR}/Src/Prism/Protocols/Http/V3/Detail/ServerDriver.hpp"
    "${PROJECT_SOURCE_DIR}/Src/Prism/Protocols/Http/V3/Detail/Session.hpp"
    "${PROJECT_SOURCE_DIR}/Src/Prism/Protocols/Http/V3/Detail/TaskTrack.hpp"
)
PrismAddStaticTarget(PrismProtocolHttp3
    SOURCES
        Client/Calls.cpp
        Client/NativeClient.cpp
        Client/Life.cpp
        Server/NativeServer.cpp
        Server/Life.cpp
        Server/OutputDriver.cpp
        Server.cpp
        Client/SessionCalls.cpp
        Server/SessionInput.cpp
        Client/SessionLife.cpp
        Server/SessionOutput.cpp
        Session.cpp
    HEADERS ${PrismProtocolHttp3Headers}
    PRIVATE_HEADERS ${PrismProtocolHttp3PrivateHeaders}
)
