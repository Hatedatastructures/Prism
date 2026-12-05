set(PrismBoundaryPublicHeaders
    "${PROJECT_SOURCE_DIR}/Include/Prism/Boundary/Contract/DgramDisp.hpp"
    "${PROJECT_SOURCE_DIR}/Include/Prism/Boundary/Datagram/Classifier.hpp"
    "${PROJECT_SOURCE_DIR}/Include/Prism/Boundary/Datagram/Listener.hpp"
    "${PROJECT_SOURCE_DIR}/Include/Prism/Boundary/Quic/QuicBudget.hpp"
    "${PROJECT_SOURCE_DIR}/Include/Prism/Boundary/Quic/QuicCid.hpp"
    "${PROJECT_SOURCE_DIR}/Include/Prism/Boundary/Quic/Connection/QuicReg.hpp"
    "${PROJECT_SOURCE_DIR}/Include/Prism/Boundary/Quic/Connection/Types.hpp"
    "${PROJECT_SOURCE_DIR}/Include/Prism/Boundary/Quic/QuicGate.hpp"
)
set(PrismBoundaryPrivateHeaders
    "${CMAKE_CURRENT_SOURCE_DIR}/Datagram/RecvWin.hpp"
    "${CMAKE_CURRENT_SOURCE_DIR}/Quic/Connection/Detail/CloseOwner.hpp"
    "${CMAKE_CURRENT_SOURCE_DIR}/Quic/Connection/Detail/State.hpp"
)

PrismAddStaticTarget(PrismBoundary
    SOURCES
        Datagram/Listener.cpp
        Datagram/Classifier.cpp
        Contract/DgramDisp.cpp
        Quic/QuicGate.cpp
        Quic/QuicBudget.cpp
        Quic/Connection/CloseOwner.cpp
        Quic/Connection/Admission.cpp
        Quic/Connection/QuicReg.cpp
    HEADERS ${PrismBoundaryPublicHeaders}
    PRIVATE_HEADERS ${PrismBoundaryPrivateHeaders})
