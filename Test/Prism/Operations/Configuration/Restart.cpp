/** @file Restart.cpp @brief 真实差异列表既判重启又保留每个变更字段。 */
#include <Prism/Application/Reload/RestartPol.hpp>
#include <gtest/gtest.h>
#include <algorithm>
#include <string>
#include <vector>

/** @brief 检查仅报告发生变化的冷字段。 */
TEST(ConfigurationRestartFields, ReportsEveryChangedColdFieldWithoutUnchangedFields)
{
    Prism::Application::Configuration::PrismCfg Current;
    auto Candidate = Current;
    ++Candidate.Runtime.WorkerCount;
    Candidate.Operations.Endpoint = "127.0.0.1:19090";
    const auto Fields =
        Prism::Application::Reload::RestartPolicy::RestartRequiredFields({Current, Candidate});
    EXPECT_EQ(Fields, (std::vector<std::string>{"Runtime.WorkerCount", "Operations.Endpoint"}));
}

/** @brief 检查统计开关双向变化需要重启。 */
TEST(ConfigurationRestartFields, StatisticsEnabledTransitionsRequireProcessRestart)
{
    Prism::Application::Configuration::PrismCfg Current;
    Current.Statistics.Enabled = false;
    auto Candidate = Current;
    Candidate.Statistics.Enabled = true;
    Candidate.Statistics.Interval = 17;
    EXPECT_EQ(Prism::Application::Reload::RestartPolicy::RestartRequiredFields({Current, Candidate}),
              (std::vector<std::string>{"Statistics.Enabled"}));

    Current.Statistics.Enabled = true;
    Candidate = Current;
    Candidate.Statistics.Enabled = false;
    EXPECT_EQ(Prism::Application::Reload::RestartPolicy::RestartRequiredFields({Current, Candidate}),
              (std::vector<std::string>{"Statistics.Enabled"}));
}

/** @brief 检查日志配置和采样间隔变化不进入重启列表。 */
TEST(ConfigurationRestartFields, LoggingEpochAndTimerIntervalRemainHotChanges)
{
    Prism::Application::Configuration::PrismCfg Current;
    auto Candidate = Current;
    Candidate.Logging.RenderMode = "StructuredJson";
    Candidate.Logging.Level = "Debug";
    Candidate.Statistics.Interval = 29;
    const auto Fields =
        Prism::Application::Reload::RestartPolicy::RestartRequiredFields({Current, Candidate});
    EXPECT_TRUE(Fields.empty());
}

/** @brief 检查字节池各容量字段进入重启列表。 */
TEST(ConfigurationRestartFields, BytePoolCapacityChangesRequireProcessRestart)
{
    Prism::Application::Configuration::PrismCfg Current;
    auto Candidate = Current;
    Candidate.Runtime.BytePool.InitialBytes *= 2U;
    Candidate.Runtime.BytePool.GrowthBytes *= 2U;
    Candidate.Runtime.BytePool.LimitBytes *= 2U;
    const auto Fields =
        Prism::Application::Reload::RestartPolicy::RestartRequiredFields({Current, Candidate});
    EXPECT_EQ(Fields,
              (std::vector<std::string>{"Runtime.BytePool.InitialBytes", "Runtime.BytePool.GrowthBytes",
                                        "Runtime.BytePool.LimitBytes"}));
}

/** @brief 检查存储目录和容量变化及未变化时的结果。 */
TEST(ConfigurationRestartFields, StorageOwnerChangesRequireProcessRestart)
{
    Prism::Application::Configuration::PrismCfg Current;
    auto Candidate = Current;
    Candidate.Storage.Directory = "another-directory";
    ++Candidate.Storage.HistoryMaxBytes;
    EXPECT_EQ(Prism::Application::Reload::RestartPolicy::RestartRequiredFields({Current, Candidate}),
              (std::vector<std::string>{"Storage.Directory", "Storage.HistoryMaxBytes"}));

    Candidate = Current;
    EXPECT_TRUE(
        Prism::Application::Reload::RestartPolicy::RestartRequiredFields({Current, Candidate}).empty());
}
