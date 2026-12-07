# Application/Composition 装配、内建注册表与目录测试。
# Composition 启动装配测试。
AddPrismTest(Builtin/ProfBoot.cpp ProfileBootstrapTest)
target_link_libraries(ProfileBootstrapTest PRIVATE
    PrismComposition PrismRuntime PrismFoundation PrismTestSupport)

# Composition 内建描述符与能力测试。
AddPrismTest(Builtin/Registry.cpp BuiltinRegistryTest)
AddPrismTest(Builtin/Builtin.cpp BuiltinTest)
target_link_libraries(BuiltinRegistryTest PRIVATE PrismComposition)
target_link_libraries(BuiltinTest PRIVATE PrismComposition)

# Composition 静态协议/carrier 目录测试。
AddPrismTest(Builtin/Catalog.cpp ProtocolCatalogTest)
target_link_libraries(ProtocolCatalogTest PRIVATE PrismComposition)

