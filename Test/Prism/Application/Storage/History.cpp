/** @file History.cpp @brief SQLite 历史追加、查询缺口、预算与保留边界。 */
#include "StorageFix.hpp"

#include <Prism/Application/Storage/HistStore.hpp>
#include <Prism/Statistics/Analysis/HistModels.hpp>

#include <gtest/gtest.h>

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <expected>
#include <string>
#include <utility>

namespace Prism::StorageTests
{
    namespace Statistics = Prism::Statistics;

    /**
     * @brief 读取系统时钟的纪元时间。
     * @return 转为无符号整数的毫秒数。
     */
    auto CurrentTimeMilliseconds()
        -> std::uint64_t
    {
        return static_cast<std::uint64_t>(std::chrono::duration_cast<std::chrono::milliseconds>(
                                              std::chrono::system_clock::now().time_since_epoch())
                                              .count());
    }

    /**
     * @brief 将时间向下对齐到窗口边界。
     * @param Timestamp 毫秒时间戳。
     * @param Resolution 非零的窗口宽度，单位为毫秒。
     * @return 不大于输入的对齐时间戳。
     */
    auto AlignDown(const std::uint64_t Timestamp, const std::uint64_t Resolution)
        -> std::uint64_t
    {
        return Timestamp - Timestamp % Resolution;
    }

    /**
     * @brief 将时间向上对齐到窗口边界。
     * @param Timestamp 毫秒时间戳。
     * @param Resolution 非零的窗口宽度，单位为毫秒。
     * @return 已对齐时返回原值，否则返回下一边界；无符号溢出按类型规则回绕。
     */
    auto AlignUp(const std::uint64_t Timestamp, const std::uint64_t Resolution)
        -> std::uint64_t
    {
        const auto Aligned = AlignDown(Timestamp, Resolution);
        if (Aligned == Timestamp)
        {
            return Timestamp;
        }
        return Aligned + Resolution;
    }

    /**
     * @brief 构造账户范围的测试历史记录。
     * @param Key 账户键。
     * @param Timestamp 窗口时间戳，单位为毫秒。
     * @param Resolution 窗口宽度，单位为毫秒。
     * @return 使用固定测试实例和代次的记录。
     */
    auto MakeHistoryRecord(std::string Key, const std::uint64_t Timestamp, const std::uint64_t Resolution)
        -> Statistics::HistoryRecord
    {
        Statistics::HistoryRecord Result;
        Result.Scope = Statistics::HistoryScope::Account;
        Result.Key = std::move(Key);
        Result.InstanceKey = "storage-test-instance";
        Result.Incarnation = "storage-test-incarnation";
        Result.Generation = 1U;
        Result.Timestamp = Timestamp;
        Result.ResolutionMilliseconds = Resolution;
        return Result;
    }

    /**
     * @brief 构造账户历史查询。
     * @param Key 账户键。
     * @param From 查询起点，单位为毫秒。
     * @param To 查询终点，单位为毫秒。
     * @return 最多请求一个数据点的查询。
     */
    auto MakeHistoryQuery(std::string Key, const std::uint64_t From, const std::uint64_t To)
        -> Statistics::HistoryQuery
    {
        Statistics::HistoryQuery Result;
        Result.Scope = Statistics::HistoryScope::Account;
        Result.Key = std::move(Key);
        Result.From = From;
        Result.To = To;
        Result.MaxPoints = 1U;
        return Result;
    }

    /** @brief 为历史存储测试提供按记录窗口查询的夹具。 */
    class HistoryStoreStorage : public StorageFix
    {
    public:
        /**
         * @brief 查询指定记录对应的窗口。
         * @param Record 提供账户键、时间戳和窗口宽度的记录。
         * @return 查询结果或存储错误。
         */
        auto QueryRecord(const Statistics::HistoryRecord& Record)
            -> std::expected<Statistics::HistoryResult, Fault::Failure>
        {
            Application::Storage::HistStore Store(Owner);
            auto Request = MakeHistoryQuery(Record.Key, Record.Timestamp,
                                            Record.Timestamp + Record.ResolutionMilliseconds);
            return Run(Store.Query(std::move(Request)));
        }
    };

    TEST_F(HistoryStoreStorage, AppendUpsertsAWindowAndQueryReturnsReplacementValues)
    {
        Open();
        Application::Storage::HistStore Store(Owner);
        const auto Timestamp = AlignDown(CurrentTimeMilliseconds() - 60'000U, 10'000U);
        auto Record = MakeHistoryRecord("account-history", Timestamp, 10'000U);
        Record.UpBytes = 5U;
        Record.DownBytes = 7U;
        Record.Latency.Record(12U);
        ASSERT_TRUE(Run(Store.Append({Record})));

        Record.UpBytes = 17U;
        Record.DownBytes = 19U;
        Record.Latency = {};
        Record.Latency.Record(30U);
        ASSERT_TRUE(Run(Store.Append({Record})));

        auto Result = Run(
            Store.Query(MakeHistoryQuery(Record.Key, Timestamp, Timestamp + Record.ResolutionMilliseconds)));
        ASSERT_TRUE(Result);
        ASSERT_TRUE(Result->Available);
        ASSERT_EQ(Result->Items.size(), 1U);
        EXPECT_EQ(Result->Items.front().UpBytes, 17U);
        EXPECT_EQ(Result->Items.front().DownBytes, 19U);
        EXPECT_EQ(Result->Items.front().Latency.Count(), 1U);
        EXPECT_EQ(Result->Coverage, "complete");
        EXPECT_TRUE(Result->Gaps.empty());
    }

    TEST_F(HistoryStoreStorage, PersistedWindowSurvivesStorageRestart)
    {
        Open("history-before-restart");
        const auto Timestamp = AlignDown(CurrentTimeMilliseconds(), 10'000U);
        auto Record = MakeHistoryRecord("restart-history", Timestamp, 10'000U);
        Record.UpBytes = 23U;
        Record.DownBytes = 41U;
        Record.Events = 2U;
        Record.Errors = 1U;
        Record.Latency.Record(27U);
        const auto Request =
            MakeHistoryQuery(Record.Key, Timestamp, Timestamp + Record.ResolutionMilliseconds);
        {
            Application::Storage::HistStore Store(Owner);
            ASSERT_TRUE(Run(Store.Append({Record})));
        }

        Close();
        Open("history-after-restart");
        Application::Storage::HistStore Store(Owner);
        const auto Persisted = Run(Store.Query(Request));
        ASSERT_TRUE(Persisted);
        ASSERT_TRUE(Persisted->Available);
        ASSERT_EQ(Persisted->Items.size(), 1U);
        const auto& Restored = Persisted->Items.front();
        EXPECT_EQ(Restored.Timestamp, Timestamp);
        EXPECT_EQ(Restored.UpBytes, 23U);
        EXPECT_EQ(Restored.DownBytes, 41U);
        EXPECT_EQ(Restored.Events, 2U);
        EXPECT_EQ(Restored.Errors, 1U);
        EXPECT_EQ(Restored.Latency.Count(), 1U);
        EXPECT_EQ(Persisted->Coverage, "complete");
        EXPECT_TRUE(Persisted->Gaps.empty());
    }

    TEST_F(HistoryStoreStorage, QueryReportsMissingWindowsAndEnforcesPointBudget)
    {
        Open();
        Application::Storage::HistStore Store(Owner);
        const auto Now = CurrentTimeMilliseconds();
        const auto Base = (Now / 20'000U - 2U) * 20'000U + 10'000U;
        auto First = MakeHistoryRecord("point-budget", Base, 10'000U);
        First.UpBytes = 3U;
        auto Second = MakeHistoryRecord("point-budget", Base + 10'000U, 10'000U);
        Second.UpBytes = 5U;
        ASSERT_TRUE(Run(Store.Append({First, Second})));

        auto BudgetRequest = MakeHistoryQuery("point-budget", Base, Base + 15'000U);
        auto BudgetResult = Run(Store.Query(std::move(BudgetRequest)));
        ASSERT_TRUE(BudgetResult);
        EXPECT_EQ(BudgetResult->ResolutionMilliseconds, 20'000U);
        ASSERT_EQ(BudgetResult->Items.size(), 1U);
        const auto BudgetGap = std::find_if(BudgetResult->Gaps.begin(), BudgetResult->Gaps.end(),
                                            [](const auto& Gap) { return Gap.Reason == "point_budget"; });
        ASSERT_NE(BudgetGap, BudgetResult->Gaps.end());
        EXPECT_EQ(BudgetResult->Coverage, "partial");

        const auto GapBase = AlignDown(Now - 120'000U, 10'000U);
        auto BeforeGap = MakeHistoryRecord("missing-window", GapBase, 10'000U);
        auto AfterGap = MakeHistoryRecord("missing-window", GapBase + 20'000U, 10'000U);
        ASSERT_TRUE(Run(Store.Append({BeforeGap, AfterGap})));

        auto GapRequest = MakeHistoryQuery("missing-window", GapBase, GapBase + 30'000U);
        GapRequest.MaxPoints = 3U;
        const auto GapResult = Run(Store.Query(std::move(GapRequest)));
        ASSERT_TRUE(GapResult);
        ASSERT_EQ(GapResult->Items.size(), 2U);
        ASSERT_EQ(GapResult->Gaps.size(), 1U);
        EXPECT_EQ(GapResult->Gaps.front().From, GapBase + 10'000U);
        EXPECT_EQ(GapResult->Gaps.front().To, GapBase + 20'000U);
        EXPECT_EQ(GapResult->Gaps.front().Reason, "not_sampled");
        EXPECT_EQ(GapResult->Coverage, "partial");
    }

    TEST_F(HistoryStoreStorage, SmallHistoryBudgetRejectsAppendAndReportsCapacity)
    {
        const auto Opened =
            Run(Application::Storage::StoreRun::Open({Directory, "small-history-budget", 1U}));
        ASSERT_TRUE(Opened);
        Owner = *Opened;
        Application::Storage::HistStore Store(Owner);
        const auto Timestamp = AlignDown(CurrentTimeMilliseconds() - 60'000U, 10'000U);
        auto Record = MakeHistoryRecord("budget-limited", Timestamp, 10'000U);

        const auto Appended = Run(Store.Append({Record}));
        ASSERT_FALSE(Appended);
        EXPECT_EQ(Appended.error().Code, Fault::Code::ResourceUnavailable);

        const auto Query = Run(
            Store.Query(MakeHistoryQuery(Record.Key, Timestamp, Timestamp + Record.ResolutionMilliseconds)));
        ASSERT_TRUE(Query);
        EXPECT_TRUE(Query->Available);
        EXPECT_EQ(Query->Coverage, "partial");
        EXPECT_EQ(Query->Failure, "history_capacity");
        EXPECT_TRUE(Query->Items.empty());
    }

    TEST_F(HistoryStoreStorage, PruneDeletesExpiredRowsAtEachStoredResolution)
    {
        Open();
        Application::Storage::HistStore Store(Owner);
        const auto Now = CurrentTimeMilliseconds();
        const auto TenSecond =
            MakeHistoryRecord("prune-ten-second", AlignDown(Now - 60'000U, 10'000U), 10'000U);
        const auto Minute = MakeHistoryRecord(
            "prune-minute", AlignDown(Now - 2U * 24U * 60U * 60U * 1'000U, 60'000U), 60'000U);
        const auto QuarterHour = MakeHistoryRecord(
            "prune-quarter-hour", AlignDown(Now - 8U * 24U * 60U * 60U * 1'000U, 900'000U), 900'000U);
        ASSERT_TRUE(Run(Store.Append({TenSecond, Minute, QuarterHour})));
        const auto BeforeTenSecond = QueryRecord(TenSecond);
        const auto BeforeMinute = QueryRecord(Minute);
        const auto BeforeQuarterHour = QueryRecord(QuarterHour);
        ASSERT_TRUE(BeforeTenSecond);
        ASSERT_TRUE(BeforeMinute);
        ASSERT_TRUE(BeforeQuarterHour);
        ASSERT_EQ(BeforeTenSecond->Items.size(), 1U);
        ASSERT_EQ(BeforeMinute->Items.size(), 1U);
        ASSERT_EQ(BeforeQuarterHour->Items.size(), 1U);

        const auto FutureNow = AlignUp(Now + Statistics::HistoryRetention + 900'000U, 900'000U);
        ASSERT_TRUE(Run(Store.Prune(FutureNow)));
        const auto AfterTenSecond = QueryRecord(TenSecond);
        const auto AfterMinute = QueryRecord(Minute);
        const auto AfterQuarterHour = QueryRecord(QuarterHour);
        ASSERT_TRUE(AfterTenSecond);
        ASSERT_TRUE(AfterMinute);
        ASSERT_TRUE(AfterQuarterHour);
        EXPECT_TRUE(AfterTenSecond->Items.empty());
        EXPECT_TRUE(AfterMinute->Items.empty());
        EXPECT_TRUE(AfterQuarterHour->Items.empty());
    }

    TEST_F(HistoryStoreStorage, PruneKeepsTheExactQuarterHourCutoff)
    {
        Open();
        Application::Storage::HistStore Store(Owner);
        const auto Now = CurrentTimeMilliseconds();
        constexpr std::uint64_t QuarterHour{900'000U};
        constexpr std::uint64_t OldAge{8U * 24U * 60U * 60U * 1'000U};
        const auto FutureNow = AlignUp(Now + Statistics::HistoryRetention - OldAge, QuarterHour);
        const auto Cutoff = FutureNow - Statistics::HistoryRetention;
        const auto Expired = MakeHistoryRecord("exact-prune-cutoff", Cutoff - QuarterHour, QuarterHour);
        const auto AtCutoff = MakeHistoryRecord("exact-prune-cutoff", Cutoff, QuarterHour);
        ASSERT_TRUE(Run(Store.Append({Expired, AtCutoff})));
        const auto BeforeExpired = QueryRecord(Expired);
        const auto BeforeCutoff = QueryRecord(AtCutoff);
        ASSERT_TRUE(BeforeExpired);
        ASSERT_TRUE(BeforeCutoff);
        ASSERT_EQ(BeforeExpired->Items.size(), 1U);
        ASSERT_EQ(BeforeCutoff->Items.size(), 1U);

        ASSERT_TRUE(Run(Store.Prune(FutureNow)));
        const auto AfterExpired = QueryRecord(Expired);
        ASSERT_TRUE(AfterExpired);
        EXPECT_TRUE(AfterExpired->Items.empty());
        const auto Retained = QueryRecord(AtCutoff);
        ASSERT_TRUE(Retained);
        ASSERT_EQ(Retained->Items.size(), 1U);
        EXPECT_EQ(Retained->Items.front().Timestamp, Cutoff);
    }
}
