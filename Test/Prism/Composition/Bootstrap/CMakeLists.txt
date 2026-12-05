# Composition 启动装配测试。
AddPrismTest(ProfBoot.cpp ProfileBootstrapTest)
target_link_libraries(ProfileBootstrapTest PRIVATE
    PrismComposition PrismRuntime PrismFoundation PrismTestSupport)
