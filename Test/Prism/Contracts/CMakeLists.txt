# Contracts 契约、分发与表面测试。
# Ingress 契约退役测试。
AddPrismTest(Retire.cpp AdmissionRetireTest)
target_link_libraries(AdmissionRetireTest PRIVATE
    PrismIngressContract PrismIoContracts PrismFoundation PrismTransport)

# 公共契约表面测试。
AddPrismTest(Surface.cpp SurfaceContractTest)
target_link_libraries(SurfaceContractTest PRIVATE
    PrismComposition
    PrismIngressContract
    PrismProtocolHysteria2
    PrismProtocolTuic
    PrismTransport)

AddPrismTest(DispatchTest.cpp BoundaryDispatcherTest)
target_link_libraries(BoundaryDispatcherTest PRIVATE
    PrismBoundary PrismFoundation PrismDatagramContract PrismIngressContract
    PrismIngressModel PrismTestSupport)
