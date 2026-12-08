set(PrismProtocolNativeHeaders
    "${PROJECT_SOURCE_DIR}/Include/Prism/Protocols/Tls/Handshake.hpp"
)
PrismAddStaticTarget(PrismProtocolNative
    SOURCES
        Handshake.cpp
    HEADERS ${PrismProtocolNativeHeaders}
)

set(PrismProtocolEchHeaders
    "${PROJECT_SOURCE_DIR}/Include/Prism/Protocols/Tls/EchKey.hpp"
    "${PROJECT_SOURCE_DIR}/Include/Prism/Protocols/Tls/EchPrepare.hpp"
)
set(PrismProtocolEchPrivateHeaders
    "${PROJECT_SOURCE_DIR}/Src/Prism/Protocols/Tls/EchHello.hpp"
)
PrismAddStaticTarget(PrismProtocolEch
    SOURCES
        Ech.cpp
    HEADERS ${PrismProtocolEchHeaders}
    PRIVATE_HEADERS ${PrismProtocolEchPrivateHeaders}
)
target_link_libraries(PrismProtocolEch PRIVATE OpenSSL::SSL OpenSSL::Crypto)
