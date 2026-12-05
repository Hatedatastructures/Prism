/**
 * @file ValHeader.cpp
 * @brief 配置校验职责头的组合包含和公共入口回归测试。
 */

#include <gtest/gtest.h>

#include <Prism/Application/Configuration/CfgValid.hpp>
#include <Prism/Application/Configuration/Validation/Detail/Capability.hpp>
#include <Prism/Application/Configuration/Validation/Detail/Carrier.hpp>
#include <Prism/Application/Configuration/Validation/Detail/RefValOwn.hpp>
#include <Prism/Application/Configuration/Validation/Detail/Protocol.hpp>
#include <Prism/Application/Configuration/Validation/Detail/Reference.hpp>
#include <Prism/Application/Configuration/Validation/Detail/Schema.hpp>
#include <Prism/Application/Configuration/Validation/Detail/Secret.hpp>

#include <optional>

namespace
{

    using Prism::Application::Configuration::CfgValid;
    using Prism::Application::Configuration::PrismCfg;
    using Prism::Composition::Builtin::Capability;

    /** @brief 组合包含校验头并检查 schema 和能力名称解析。 */
    TEST(ConfigurationValidationHeaders, KeepIndependentOwnersSelfContained)
    {
        const PrismCfg Configuration;
        EXPECT_TRUE(Prism::Application::Configuration::Validation::ValidateSchema(Configuration));
        EXPECT_EQ(CfgValid::CapabilityFromName("Mux"),
                  std::optional<Capability>{Capability::Multiplex});
        EXPECT_EQ(Prism::Application::Configuration::Validation::CapabilityFromName("Metrics"),
                  std::optional<Capability>{Capability::Observability});
    }

    /** @brief 对照两条校验入口的结果，失败时比较首个错误字段。 */
    TEST(ConfigurationValidationHeaders, OwnerAndFacadePreserveFirstCrossStageError)
    {
        const PrismCfg Configuration;
        Prism::Application::Configuration::ValidationOptions Options;
        const auto OwnerResult =
            Prism::Application::Configuration::Validation::RefValOwn(Configuration, Options)
                .Validate();
        const auto FacadeResult =
            Prism::Application::Configuration::Validation::ValidateConfiguration({Configuration, Options});

        ASSERT_EQ(OwnerResult.has_value(), FacadeResult.has_value());
        if (!OwnerResult && !FacadeResult)
        {
            EXPECT_EQ(OwnerResult.error().Code, FacadeResult.error().Code);
            EXPECT_EQ(OwnerResult.error().Path, FacadeResult.error().Path);
            EXPECT_EQ(OwnerResult.error().Message, FacadeResult.error().Message);
        }
    }

} // namespace
