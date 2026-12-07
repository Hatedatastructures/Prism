/** @file CfgOutcome.cpp @brief 配置命令结果的 HTTP 状态映射与 JSON 序列化测试。 */
#include <Prism/Application/Admin/Routes/Json/Http.hpp>
#include <Prism/Application/Configuration/Check/CommandOutcome.hpp>

#include <gtest/gtest.h>

#include <string>

/** @brief 检查代次冲突的 HTTP 状态和完整无符号代次序列化。 */
TEST(ConfigurationOutcomeHttp, ExpiredBaseReturnsConflictAndExactCurrentGeneration)
{
    const auto Result = Prism::Operations::CommandResult::Conflict(Prism::RequestId{9},
        Prism::GenerationId{18446744073709551615ULL});
    EXPECT_EQ(Prism::Operations::HttpDetail::StatusFor(Result.Status), 409);
    const auto Body = Prism::Operations::HttpDetail::SerializeCommand(Result);
    ASSERT_TRUE(Body);
    EXPECT_NE(Body->find("\"status\":\"conflict\""), std::string::npos);
    EXPECT_NE(Body->find("\"generation\":\"18446744073709551615\""), std::string::npos);
    EXPECT_NE(Body->find("\"configuration_issues\":[]"), std::string::npos);
}

/** @brief 检查重启状态和实际变更字段写入响应。 */
TEST(ConfigurationOutcomeHttp, RestartStatusAndActualChangedFieldSurviveEncoding)
{
    auto Result =
        Prism::Operations::CommandResult::RestartRequired(Prism::RequestId{10}, Prism::GenerationId{42});
    Result.RestartRequiredFields.push_back("Runtime.WorkerCount");
    EXPECT_EQ(Prism::Operations::HttpDetail::StatusFor(Result.Status), 409);
    const auto Body = Prism::Operations::HttpDetail::SerializeCommand(Result);
    ASSERT_TRUE(Body);
    EXPECT_NE(Body->find("\"status\":\"restart_required\""), std::string::npos);
    EXPECT_NE(Body->find("\"restart_required_fields\":[\"Runtime.WorkerCount\"]"), std::string::npos);
}

/** @brief 检查配置错误保留字段与错误码且不回显输入值。 */
TEST(ConfigurationOutcomeHttp, ValidationKeepsFieldCodeAndNeverEchoesInputValue)
{
    const Prism::Application::Configuration::ConfigError Error{
        Prism::Application::Configuration::ConfigurationErrorCode::UnresolvedSecret, "Accounts[0].SecretRef",
        "confidential-input-value"};
    const auto Result = Prism::Application::ConfigurationCommandOutcome::Invalid(Prism::RequestId{11}, Error);
    EXPECT_EQ(Prism::Operations::HttpDetail::StatusFor(Result.Status), 400);
    const auto Body = Prism::Operations::HttpDetail::SerializeCommand(Result);
    ASSERT_TRUE(Body);
    EXPECT_NE(Body->find("\"code\":\"unresolved_secret\""), std::string::npos);
    EXPECT_NE(Body->find("\"path\":\"Accounts[0].SecretRef\""), std::string::npos);
    EXPECT_EQ(Body->find("confidential-input-value"), std::string::npos);
}
