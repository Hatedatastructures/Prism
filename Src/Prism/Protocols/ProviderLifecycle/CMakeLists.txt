set(PrismProtocolProviderLifecycleHeaders
    "${PROJECT_SOURCE_DIR}/Include/Prism/Protocols/ProviderLifecycle/ProvLife.hpp"
    "${PROJECT_SOURCE_DIR}/Include/Prism/Protocols/ProviderLifecycle/ProvDrain.hpp"
    "${PROJECT_SOURCE_DIR}/Include/Prism/Protocols/ProviderLifecycle/Admission.hpp"
)

PrismAddInterfaceTarget(PrismProtocolProviderLifecycle
    HEADERS ${PrismProtocolProviderLifecycleHeaders}
)
