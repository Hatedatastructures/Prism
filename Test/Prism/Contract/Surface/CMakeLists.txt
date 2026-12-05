# 公共契约表面测试。
AddPrismTest(Surface.cpp SurfaceContractTest)
target_link_libraries(SurfaceContractTest PRIVATE
    PrismComposition
    PrismIngressContract
    PrismProtocolHysteria2
    PrismProtocolTuic
    PrismTransport)
