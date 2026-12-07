set(PrismProtocolHttpCompressionHeaders
    "${PROJECT_SOURCE_DIR}/Include/Prism/Protocols/Http/V2/Huffman.hpp"
)
PrismAddStaticTarget(PrismProtocolHttpCompression
    SOURCES
        Huffman.cpp
    HEADERS ${PrismProtocolHttpCompressionHeaders}
)

set(PrismProtocolHttp2Headers
    "${PROJECT_SOURCE_DIR}/Include/Prism/Protocols/Http/V2/Session.hpp"
    "${PROJECT_SOURCE_DIR}/Include/Prism/Protocols/Http/V2/Types.hpp"
)
PrismAddStaticTarget(PrismProtocolHttp2
    SOURCES
        Session/ConnectionState.cpp
        Frame.cpp
        FrameDispatch.cpp
        Hpack.cpp
        Session/Session.cpp
        Session/StreamControl.cpp
        Detail/WirePump.cpp
    HEADERS ${PrismProtocolHttp2Headers}
    PRIVATE_HEADERS
        "${PROJECT_SOURCE_DIR}/Src/Prism/Protocols/Http/V2/Wire/Hpack.hpp"
        "${PROJECT_SOURCE_DIR}/Src/Prism/Protocols/Http/V2/Wire/Frame.hpp"
        "${PROJECT_SOURCE_DIR}/Src/Prism/Protocols/Http/V2/Detail/ConnectionState.hpp"
        "${PROJECT_SOURCE_DIR}/Src/Prism/Protocols/Http/V2/Wire/FrameDispatch.hpp"
        "${PROJECT_SOURCE_DIR}/Src/Prism/Protocols/Http/V2/Detail/State.hpp"
        "${PROJECT_SOURCE_DIR}/Src/Prism/Protocols/Http/V2/Detail/StreamControl.hpp"
        "${PROJECT_SOURCE_DIR}/Src/Prism/Protocols/Http/V2/Detail/WirePump.hpp"
)
