/**
 * @file Queue.cpp
 * @brief 异步日志过滤、渲染代际切换与紧急回退测试。
 */
#include <gtest/gtest.h>

#include <Prism/Foundation/Utility/Diagnose/Detail/AsyncQueue.hpp>
#include <Prism/Foundation/Utility/Diagnose/Detail/Record.hpp>
#include <TestSupport/Prism/Diagnose/DiagEnv.hpp>

#include <chrono>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <memory>
#include <string>
#include <string_view>
#include <thread>

namespace
{

    /**
     * @brief 以二进制方式读取日志文件。
     * @param Path 待读取的文件路径。
     * @return 读取到的内容；打开失败或文件为空时返回空字符串。
     */
    [[nodiscard]] auto ReadFile(const std::filesystem::path& Path)
        -> std::string
    {
        std::ifstream Input(Path, std::ios::binary);
        return {std::istreambuf_iterator<char>{Input}, std::istreambuf_iterator<char>{}};
    }

    /**
     * @brief 检查文本是否只有结尾处的换行符。
     * @param Text 待读取的文本视图。
     * @return 首个换行符位于末尾时为 true，否则为 false。
     */
    [[nodiscard]] auto HasSingleLine(const std::string_view Text) noexcept
        -> bool
    {
        const auto Break = Text.find('\n');
        return Break != std::string_view::npos && Break + 1U == Text.size();
    }

    /**
     * @brief 轮询渲染代际关闭状态，直至观察到关闭或期限到达。
     * @param CloseState 借用的非空关闭状态句柄，调用期间保持有效。
     * @return 最终读取到已关闭且未失败时为 true，否则为 false。
     */
    [[nodiscard]] auto
    WaitForEpochClose(const std::shared_ptr<const Prism::Diagnose::Detail::RenderEpochCloseState>& CloseState)
        -> bool
    {
        const auto Deadline = std::chrono::steady_clock::now() + std::chrono::seconds{2};
        while (!CloseState->Closed.load(std::memory_order_acquire) &&
               std::chrono::steady_clock::now() < Deadline)
        {
            std::this_thread::yield();
        }
        return CloseState->Closed.load(std::memory_order_acquire) &&
            !CloseState->Failed.load(std::memory_order_acquire);
    }

    TEST(PrismLogger, AccessChannelAndAuditBypassOrdinaryLevelThreshold)
    {
        using Prism::Diagnose::Detail::AsyncQueue;
        using Prism::Diagnose::LogLevel;
        EXPECT_TRUE(AsyncQueue::ShouldWrite(LogLevel::Trace, LogLevel::Access));
        EXPECT_TRUE(AsyncQueue::ShouldWrite(LogLevel::Debug, LogLevel::Access));
        EXPECT_TRUE(AsyncQueue::ShouldWrite(LogLevel::Info, LogLevel::Access));
        EXPECT_TRUE(AsyncQueue::ShouldWrite(LogLevel::Access, LogLevel::Access));
        EXPECT_FALSE(AsyncQueue::ShouldWrite(LogLevel::Access, LogLevel::Warn));
        EXPECT_FALSE(AsyncQueue::ShouldWrite(LogLevel::Warn, LogLevel::Access));
        EXPECT_TRUE(AsyncQueue::ShouldWrite(LogLevel::Warn, LogLevel::Warn));
    }

    TEST(PrismLogger, AsyncBackendAcceptsAuditAtErrorThreshold)
    {
        Prism::TestSupport::DiagEnv Environment{"audit-level", 8U};
        Environment.Configuration().Logging.Level = Prism::Diagnose::LogLevel::Error;
        ASSERT_TRUE(Environment.Install());

        Prism::Diagnose::LogContext Context = Prism::Diagnose::LogContext::Empty();
        const auto Receipt = Environment.Runtime().Audit(Context, "SessionClosed Status=Failed");
        ASSERT_EQ(Receipt.Status, Prism::Diagnose::SubmissionStatus::Accepted);

        const auto Shutdown = Environment.Runtime().Shutdown();
        EXPECT_EQ(Shutdown.Status, Prism::Diagnose::SubmissionStatus::Closed);
    }

    TEST(PrismLogger, RetainedGenerationKeepsItsRenderModeAcrossHotEpochChange)
    {
        using Prism::Diagnose::LogLevel;
        using Prism::Diagnose::RenderMode;
        using Prism::Diagnose::SubmissionStatus;
        Prism::TestSupport::DiagEnv Environment{"render-epoch", 32U};
        Environment.Configuration().Mode = RenderMode::Structured;
        Environment.Configuration().TraceSelection.IncludeWorker = false;
        Environment.Configuration().Logging.RotateBytes = 4096U;
        Environment.Configuration().Logging.RotateFiles = 2U;
        ASSERT_TRUE(Environment.Install().has_value());

        auto OldEpoch = Environment.Runtime().CurrentEpoch();
        auto OldContext = Prism::Diagnose::LogContext::Empty().WithRenderEpoch(OldEpoch).With(
            Prism::Diagnose::Fields::Worker, Prism::WorkerId{41U});
        const auto OldClose = OldEpoch->CloseState();

        auto AbortedConfiguration = Environment.Configuration();
        AbortedConfiguration.Logging.Directory = Environment.Root() / "aborted" / "logs";
        AbortedConfiguration.Logging.FileName = "candidate.log";
        const auto AbortedPath =
            AbortedConfiguration.Logging.Directory / AbortedConfiguration.Logging.FileName;
        const auto AbortedDirectories = AbortedConfiguration.Logging.Directory;
        const auto AbortedParent = AbortedDirectories.parent_path();
        auto Aborted = Environment.Runtime().PrepareEpoch(AbortedConfiguration);
        ASSERT_TRUE(Aborted.has_value());
        auto AbortedEpoch = *Aborted;
        const auto AbortedClose = AbortedEpoch->CloseState();
        ASSERT_TRUE(std::filesystem::exists(AbortedPath));
        Aborted->reset();
        AbortedEpoch.reset();
        ASSERT_TRUE(WaitForEpochClose(AbortedClose));
        EXPECT_FALSE(std::filesystem::exists(AbortedPath));
        EXPECT_FALSE(std::filesystem::exists(AbortedDirectories));
        EXPECT_FALSE(std::filesystem::exists(AbortedParent));

        const auto OldFiltered =
            Environment.Runtime().Submit(LogLevel::Debug, OldContext, "old-debug-filtered");

        auto NewConfiguration = Environment.Configuration();
        NewConfiguration.Logging.Level = LogLevel::Debug;
        NewConfiguration.Logging.RotateBytes = 8192U;
        NewConfiguration.Mode = RenderMode::HumanWithFields;
        NewConfiguration.TraceSelection.IncludeWorker = true;
        auto Prepared = Environment.Runtime().PrepareEpoch(NewConfiguration);
        ASSERT_TRUE(Prepared.has_value()) << Prepared.error().Message;
        auto NewEpoch = *Prepared;
        Prepared->reset();
        const auto NewClose = NewEpoch->CloseState();
        auto NewContext = Prism::Diagnose::LogContext::Empty().WithRenderEpoch(NewEpoch).With(
            Prism::Diagnose::Fields::Worker, Prism::WorkerId{52U});
        ASSERT_TRUE(Environment.Runtime().PublishEpoch(NewEpoch));

        const auto OldBefore = Environment.Runtime().Submit(
            LogLevel::Info, OldContext, "old-structured-before " + std::string(3000U, 'o'));
        const auto NewDebug = Environment.Runtime().Submit(LogLevel::Debug, NewContext,
                                                           "new-human-debug " + std::string(5000U, 'h'));
        const auto OldAfter = Environment.Runtime().Submit(
            LogLevel::Info, OldContext, "old-structured-after-one " + std::string(3000U, 'a'));
        const auto OldAfterRotation = Environment.Runtime().Submit(
            LogLevel::Info, OldContext, "old-structured-after-two " + std::string(3000U, 'b'));
        EXPECT_EQ(OldFiltered.Status, SubmissionStatus::Filtered);
        EXPECT_EQ(OldBefore.Status, SubmissionStatus::Accepted);
        EXPECT_EQ(NewDebug.Status, SubmissionStatus::Accepted);
        EXPECT_EQ(OldAfter.Status, SubmissionStatus::Accepted);
        EXPECT_EQ(OldAfterRotation.Status, SubmissionStatus::Accepted);
        EXPECT_FALSE(OldClose->Closed.load(std::memory_order_acquire));

        const auto Flushed = Environment.Runtime().DrainOnControlThread(std::chrono::seconds{2});
        ASSERT_EQ(Flushed.Status, SubmissionStatus::Flushed);
        const auto Directory = Environment.Configuration().Logging.Directory;
        const auto StructuredArchive = ReadFile(Directory / "prism.structured.1.log");
        const auto HumanFieldsArchive = ReadFile(Directory / "prism.human-fields.1.log");
        const auto StructuredRotation = ReadFile(Directory / "prism.1.log");
        const auto Current = ReadFile(Directory / "prism.log");
        ASSERT_FALSE(StructuredArchive.empty());
        ASSERT_FALSE(HumanFieldsArchive.empty());
        ASSERT_FALSE(StructuredRotation.empty());
        ASSERT_FALSE(Current.empty());
        EXPECT_TRUE(HasSingleLine(StructuredArchive));
        EXPECT_TRUE(HasSingleLine(HumanFieldsArchive));
        EXPECT_TRUE(HasSingleLine(StructuredRotation));
        EXPECT_TRUE(HasSingleLine(Current));
        EXPECT_EQ(StructuredArchive.front(), '{');
        EXPECT_NE(StructuredArchive.find("old-structured-before"), std::string::npos);
        EXPECT_EQ(StructuredArchive.find("new-human-debug"), std::string::npos);
        EXPECT_EQ(HumanFieldsArchive.front(), '[');
        EXPECT_NE(HumanFieldsArchive.find("new-human-debug"), std::string::npos);
        EXPECT_NE(HumanFieldsArchive.find("[Worker=52]"), std::string::npos);
        EXPECT_EQ(HumanFieldsArchive.find("old-structured"), std::string::npos);
        EXPECT_EQ(StructuredRotation.front(), '{');
        EXPECT_NE(StructuredRotation.find("old-structured-after-one"), std::string::npos);
        EXPECT_EQ(Current.front(), '{');
        EXPECT_NE(Current.find("old-structured-after-two"), std::string::npos);
        EXPECT_EQ(Current.find("new-human-debug"), std::string::npos);
        EXPECT_EQ(Environment.Runtime().Written(), 4U);

        OldContext = {};
        OldEpoch.reset();
        ASSERT_TRUE(WaitForEpochClose(OldClose));
        NewContext = {};
        NewEpoch.reset();
        EXPECT_FALSE(NewClose->Closed.load(std::memory_order_acquire));
        const auto Closed = Environment.Runtime().Shutdown();
        EXPECT_EQ(Closed.Status, SubmissionStatus::Closed);
        EXPECT_TRUE(WaitForEpochClose(NewClose));
        const auto LogPath = Directory / "prism.log";
        const auto RenamedPath = std::filesystem::path(LogPath.string() + ".closed");
        std::error_code RenameError;
        std::filesystem::rename(LogPath, RenamedPath, RenameError);
        EXPECT_FALSE(RenameError);
    }

    TEST(PrismLogger, DistinctHumanRenderModesNeverShareAPhysicalFile)
    {
        using Prism::Diagnose::LogLevel;
        using Prism::Diagnose::RenderMode;
        using Prism::Diagnose::SubmissionStatus;
        Prism::TestSupport::DiagEnv Environment{"render-human-modes", 16U};
        Environment.Configuration().Mode = RenderMode::HumanWithFields;
        ASSERT_TRUE(Environment.Install().has_value());

        auto OldEpoch = Environment.Runtime().CurrentEpoch();
        auto OldContext = Prism::Diagnose::LogContext::Empty().WithRenderEpoch(OldEpoch).With(
            Prism::Diagnose::Fields::Worker, Prism::WorkerId{41U});
        const auto OldClose = OldEpoch->CloseState();
        auto CompactConfiguration = Environment.Configuration();
        CompactConfiguration.Mode = RenderMode::CompactHuman;
        CompactConfiguration.TraceSelection = {};
        auto CompactPrepared = Environment.PrepareEpochAfterRegistryContention(CompactConfiguration);
        ASSERT_TRUE(CompactPrepared.has_value()) << CompactPrepared.error().Message;
        auto CompactEpoch = *CompactPrepared;
        CompactPrepared->reset();
        const auto CompactClose = CompactEpoch->CloseState();
        auto CompactContext = Prism::Diagnose::LogContext::Empty()
                                  .WithRenderEpoch(CompactEpoch)
                                  .With(Prism::Diagnose::Fields::Worker, Prism::WorkerId{52U});
        ASSERT_TRUE(Environment.Runtime().PublishEpoch(CompactEpoch));

        const auto OldBefore =
            Environment.Runtime().Submit(LogLevel::Info, OldContext, "old-fields-before-mode-change");
        const auto Compact = Environment.Runtime().Submit(LogLevel::Info, CompactContext, "new-compact-mode");
        const auto OldAfter =
            Environment.Runtime().Submit(LogLevel::Info, OldContext, "old-fields-after-mode-change");
        EXPECT_EQ(OldBefore.Status, SubmissionStatus::Accepted);
        EXPECT_EQ(Compact.Status, SubmissionStatus::Accepted);
        EXPECT_EQ(OldAfter.Status, SubmissionStatus::Accepted);

        const auto Flushed = Environment.Runtime().DrainOnControlThread(std::chrono::seconds{2});
        ASSERT_EQ(Flushed.Status, SubmissionStatus::Flushed);
        const auto Directory = Environment.Configuration().Logging.Directory;
        const auto FieldsArchive = ReadFile(Directory / "prism.human-fields.1.log");
        const auto CompactArchive = ReadFile(Directory / "prism.compact-human.1.log");
        const auto Current = ReadFile(Directory / "prism.log");
        ASSERT_FALSE(FieldsArchive.empty());
        ASSERT_FALSE(CompactArchive.empty());
        ASSERT_FALSE(Current.empty());
        EXPECT_TRUE(HasSingleLine(FieldsArchive));
        EXPECT_TRUE(HasSingleLine(CompactArchive));
        EXPECT_TRUE(HasSingleLine(Current));
        EXPECT_NE(FieldsArchive.find("old-fields-before-mode-change"), std::string::npos);
        EXPECT_NE(FieldsArchive.find("[Worker=41]"), std::string::npos);
        EXPECT_EQ(FieldsArchive.find("new-compact-mode"), std::string::npos);
        EXPECT_NE(CompactArchive.find("new-compact-mode"), std::string::npos);
        EXPECT_NE(CompactArchive.find("[W52]"), std::string::npos);
        EXPECT_EQ(CompactArchive.find("[Worker=52]"), std::string::npos);
        EXPECT_EQ(CompactArchive.find("old-fields"), std::string::npos);
        EXPECT_NE(Current.find("old-fields-after-mode-change"), std::string::npos);
        EXPECT_NE(Current.find("[Worker=41]"), std::string::npos);
        EXPECT_EQ(Environment.Runtime().Written(), 3U);

        OldContext = {};
        OldEpoch.reset();
        CompactContext = {};
        CompactEpoch.reset();
        ASSERT_TRUE(WaitForEpochClose(OldClose));
        const auto Closed = Environment.Runtime().Shutdown();
        EXPECT_EQ(Closed.Status, SubmissionStatus::Closed);
        ASSERT_TRUE(WaitForEpochClose(CompactClose));
        const auto LogPath = Directory / "prism.log";
        const auto RenamedPath = std::filesystem::path(LogPath.string() + ".closed");
        std::error_code RenameError;
        std::filesystem::rename(LogPath, RenamedPath, RenameError);
        EXPECT_FALSE(RenameError);
    }

    TEST(PrismLogger, EmergencyFallbackRedactsAndBoundsOneWrite)
    {
        std::unique_ptr<std::FILE, decltype(&std::fclose)> EmergencyFile(std::tmpfile(), &std::fclose);
        ASSERT_NE(EmergencyFile, nullptr);
        Prism::Diagnose::Detail::EmergencyWriter Writer(EmergencyFile.get());
        Prism::Diagnose::Detail::SubmissionRecord Record;
        Record.Level = Prism::Diagnose::LogLevel::Error;
        Record.Context.Mode = Prism::Diagnose::RenderMode::CompactHuman;
        Record.Message = "password=fallback-canary " + std::string(4000U, 'x');

        EXPECT_TRUE(Writer.Write(Record));
        std::fflush(EmergencyFile.get());
        const auto End = std::ftell(EmergencyFile.get());
        ASSERT_GE(End, 0L);
        EXPECT_LE(static_cast<std::size_t>(End), 2048U);
        std::rewind(EmergencyFile.get());
        std::string Output(static_cast<std::size_t>(End), '\0');
        ASSERT_EQ(std::fread(Output.data(), 1U, Output.size(), EmergencyFile.get()), Output.size());
        EXPECT_NE(Output.find("password=<redacted>"), std::string::npos);
        EXPECT_EQ(Output.find("fallback-canary"), std::string::npos);
    }

} // namespace
