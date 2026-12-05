# Composition 内建描述符与能力测试。
AddPrismTest(Registry.cpp BuiltinRegistryTest)
AddPrismTest(Builtin.cpp BuiltinTest)
target_link_libraries(BuiltinRegistryTest PRIVATE PrismComposition)
target_link_libraries(BuiltinTest PRIVATE PrismComposition)
