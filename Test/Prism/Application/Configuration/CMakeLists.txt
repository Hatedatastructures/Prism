# configuration 子模块测试
AddPrismTest(Assembly/Assemble.cpp ConfigurationAssemblyTest)
AddPrismTest(Assembly/Preflight.cpp ConfigurationPreflightTest)
AddPrismTest(Validation/SchemaTest.cpp ConfigurationSchemaTest)
AddPrismTest(Validation/SecretTest.cpp ConfigurationSecretTest)
AddPrismTest(Assembly/CapsTest.cpp ConfigCapabilityTest)
AddPrismTest(Assembly/GenTest.cpp ConfigGenerationTest)
target_link_libraries(ConfigurationAssemblyTest PRIVATE
    PrismApplication PrismConfiguration PrismComposition PrismNetworkModel PrismProtocolVless
    PrismRuntime PrismTestSupport)
target_sources(ConfigurationAssemblyTest PRIVATE Assembly/CfgHelp.hpp)
target_link_libraries(ConfigurationPreflightTest PRIVATE
    PrismConfiguration PrismComposition PrismRuntime PrismTestSupport)
target_sources(ConfigurationPreflightTest PRIVATE Assembly/CfgHelp.hpp)
target_link_libraries(ConfigurationSchemaTest PRIVATE
    PrismConfiguration PrismComposition PrismRuntime PrismTestSupport)
target_sources(ConfigurationSchemaTest PRIVATE Assembly/CfgHelp.hpp)
target_link_libraries(ConfigurationSecretTest PRIVATE
    PrismConfiguration PrismComposition PrismRuntime PrismTestSupport)
target_sources(ConfigurationSecretTest PRIVATE Assembly/CfgHelp.hpp)
target_link_libraries(ConfigCapabilityTest PRIVATE
    PrismConfiguration PrismComposition PrismRuntime PrismTestSupport)
target_sources(ConfigCapabilityTest PRIVATE Assembly/CfgHelp.hpp)
target_link_libraries(ConfigGenerationTest PRIVATE
    PrismConfiguration PrismComposition PrismRuntime PrismTestSupport)
target_sources(ConfigGenerationTest PRIVATE Assembly/CfgHelp.hpp)
AddPrismTest(Assembly/OrderTest.cpp ConfigurationOrderTest)
target_link_libraries(ConfigurationOrderTest PRIVATE PrismConfiguration PrismComposition PrismTestSupport)
AddPrismTest(Validation/ValHeader.cpp ValidationHeadersTest)
target_link_libraries(ValidationHeadersTest PRIVATE PrismConfiguration PrismComposition PrismTestSupport)
AddPrismTest(Validation/SecretFlow.cpp SecretResolutionStageTest)
target_link_libraries(SecretResolutionStageTest PRIVATE PrismConfiguration PrismComposition PrismTestSupport)
AddPrismTest(Validation/StageOrder.cpp ConfigStageOrderTest)
target_link_libraries(ConfigStageOrderTest PRIVATE
    PrismApplication PrismConfiguration PrismComposition)
foreach(PrismConfigurationWhiteboxTarget IN ITEMS
        ConfigurationOrderTest
        ValidationHeadersTest)
    target_include_directories(${PrismConfigurationWhiteboxTarget} PRIVATE
        "${PROJECT_SOURCE_DIR}/Src")
endforeach()
