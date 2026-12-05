# configuration 子模块测试
AddPrismTest(Assemble.cpp ConfigurationAssemblyTest)
AddPrismTest(Preflight.cpp ConfigurationPreflightTest)
AddPrismTest(SchemaTest.cpp ConfigurationSchemaTest)
AddPrismTest(SecretTest.cpp ConfigurationSecretTest)
AddPrismTest(CapsTest.cpp ConfigCapabilityTest)
AddPrismTest(GenTest.cpp ConfigGenerationTest)
target_link_libraries(ConfigurationAssemblyTest PRIVATE
    PrismApplication PrismConfiguration PrismComposition PrismNetworkModel PrismProtocolVless
    PrismRuntime PrismTestSupport)
target_sources(ConfigurationAssemblyTest PRIVATE CfgHelp.hpp)
target_link_libraries(ConfigurationPreflightTest PRIVATE
    PrismConfiguration PrismComposition PrismRuntime PrismTestSupport)
target_sources(ConfigurationPreflightTest PRIVATE CfgHelp.hpp)
target_link_libraries(ConfigurationSchemaTest PRIVATE
    PrismConfiguration PrismComposition PrismRuntime PrismTestSupport)
target_sources(ConfigurationSchemaTest PRIVATE CfgHelp.hpp)
target_link_libraries(ConfigurationSecretTest PRIVATE
    PrismConfiguration PrismComposition PrismRuntime PrismTestSupport)
target_sources(ConfigurationSecretTest PRIVATE CfgHelp.hpp)
target_link_libraries(ConfigCapabilityTest PRIVATE
    PrismConfiguration PrismComposition PrismRuntime PrismTestSupport)
target_sources(ConfigCapabilityTest PRIVATE CfgHelp.hpp)
target_link_libraries(ConfigGenerationTest PRIVATE
    PrismConfiguration PrismComposition PrismRuntime PrismTestSupport)
target_sources(ConfigGenerationTest PRIVATE CfgHelp.hpp)
AddPrismTest(OrderTest.cpp ConfigurationOrderTest)
target_link_libraries(ConfigurationOrderTest PRIVATE PrismConfiguration PrismComposition PrismTestSupport)
AddPrismTest(ValHeader.cpp ValidationHeadersTest)
target_link_libraries(ValidationHeadersTest PRIVATE PrismConfiguration PrismComposition PrismTestSupport)
AddPrismTest(SecretFlow.cpp SecretResolutionStageTest)
target_link_libraries(SecretResolutionStageTest PRIVATE PrismConfiguration PrismComposition PrismTestSupport)
AddPrismTest(StageOrder.cpp ConfigStageOrderTest)
target_link_libraries(ConfigStageOrderTest PRIVATE
    PrismApplication PrismConfiguration PrismComposition)
foreach(PrismConfigurationWhiteboxTarget IN ITEMS
        ConfigurationOrderTest
        ValidationHeadersTest)
    target_include_directories(${PrismConfigurationWhiteboxTarget} PRIVATE
        "${PROJECT_SOURCE_DIR}/Src")
endforeach()
