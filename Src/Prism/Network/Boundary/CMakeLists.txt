set(PrismBoundaryPublicHeaders
    "${PROJECT_SOURCE_DIR}/Include/Prism/Network/Boundary/PacketDispatch.hpp"
    "${PROJECT_SOURCE_DIR}/Include/Prism/Network/Packet/Classifier.hpp"
    "${PROJECT_SOURCE_DIR}/Include/Prism/Network/Packet/Listener.hpp"
    "${PROJECT_SOURCE_DIR}/Include/Prism/Network/Boundary/QuicBudget.hpp"
    "${PROJECT_SOURCE_DIR}/Include/Prism/Network/Boundary/QuicCid.hpp"
    "${PROJECT_SOURCE_DIR}/Include/Prism/Network/Boundary/QuicInitial.hpp"
    "${PROJECT_SOURCE_DIR}/Include/Prism/Network/Boundary/QuicRegistry.hpp"
    "${PROJECT_SOURCE_DIR}/Include/Prism/Network/Boundary/QuicTypes.hpp"
    "${PROJECT_SOURCE_DIR}/Include/Prism/Network/Boundary/QuicGateway.hpp"
)
set(PrismBoundaryPrivateHeaders
    "${CMAKE_CURRENT_SOURCE_DIR}/../Packet/ReceiveWindow.hpp"
    "${CMAKE_CURRENT_SOURCE_DIR}/../Packet/Listener/State.hpp"
    "${CMAKE_CURRENT_SOURCE_DIR}/CloseOwner.hpp"
    "${CMAKE_CURRENT_SOURCE_DIR}/Quic/ConnectionState.hpp"
)

PrismAddStaticTarget(PrismBoundary
    SOURCES
        ../Packet/Listener.cpp
        ../Packet/Listener/State.cpp
        ../Packet/Listener/Receive.cpp
        ../Packet/Classifier.cpp
        ../Packet/Dispatch.cpp
        QuicGateway.cpp
        QuicBudget.cpp
        CloseOwner.cpp
        Quic/Admission.cpp
        Quic/Initial.cpp
        Quic/Registry.cpp
    HEADERS ${PrismBoundaryPublicHeaders}
    PRIVATE_HEADERS ${PrismBoundaryPrivateHeaders})
