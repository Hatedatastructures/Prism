# Ingress 契约退役测试。
AddPrismTest(Retire.cpp AdmissionRetireTest)
target_link_libraries(AdmissionRetireTest PRIVATE
    PrismIngressContract PrismIoContracts PrismFoundation PrismTransport)
