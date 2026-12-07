/**
 * @file CloseTest.cpp
 * @brief 测试 TUIC 准入关闭、数据报排空和 owner 释放。
 */
#include "../AdmitFlow/AdmitHelp.hpp"

namespace
{
    /** @brief 保存数据报关闭首次排空和重试的观察结果。 */
    struct DatagramCloseRetryProbe final
    {
        Net::any_io_executor Executor;
        std::shared_ptr<Prism::Tuic::ConnAdmit> Admission;
        std::shared_ptr<Prism::Testing::TuicAssociation::Probe> Association;
        std::optional<Prism::Fault::Failure> FirstFailure;
        std::optional<Prism::Fault::Failure> RetryFailure;
        std::exception_ptr Exception;
        bool Started{false};
        bool FirstCompleted{false};
        bool RetryCompleted{false};
        std::size_t ActiveAtFirstReturn{0};
    };

    [[nodiscard]] auto RetryFailureCode(const std::optional<Prism::Fault::Failure>& Failure)
        -> int
    {
        if (Failure)
        {
            return static_cast<int>(Failure->Code);
        }
        return -1;
    }

    [[nodiscard]] auto RetryFailureNative(const std::optional<Prism::Fault::Failure>& Failure)
        -> int
    {
        if (Failure)
        {
            return Failure->Native.value();
        }
        return -1;
    }

    /**
     * @brief 记录数据报排空重试的完成结果。
     * @param Probe 保存观察结果的共享状态。
     * @param Error 协程抛出的异常；没有异常时为空。
     * @param Result 排空结果；失败时保存错误。
     */
    auto FinishDatagramRetry(const std::shared_ptr<DatagramCloseRetryProbe>& Probe, std::exception_ptr Error,
        std::expected<void, Prism::Fault::Failure> Result)
        -> void
    {
        if (Error)
            Probe->Exception = std::move(Error);
        if (!Result)
            Probe->RetryFailure = Result.error();
        Probe->RetryCompleted = true;
    }

    /**
     * @brief 记录首次排空结果并在移除模拟关闭失败后发起重试。
     * @param Probe 保存观察结果和关联状态的共享对象。
     * @param Error 协程抛出的异常；没有异常时为空。
     * @param Result 首次排空结果；失败时保存错误。
     */
    auto FinishFirstDatagramDrain(const std::shared_ptr<DatagramCloseRetryProbe>& Probe,
        std::exception_ptr Error, std::expected<void, Prism::Fault::Failure> Result)
        -> void
    {
        if (Error)
            Probe->Exception = std::move(Error);
        if (!Result)
            Probe->FirstFailure = Result.error();
        Probe->ActiveAtFirstReturn = Probe->Association->Active;
        Probe->FirstCompleted = true;
        Probe->Association->CloseFailures = 0;
        Net::co_spawn(Probe->Executor, Probe->Admission->Drain(),
            [Probe](std::exception_ptr RetryError, std::expected<void, Prism::Fault::Failure> RetryResult)
            { FinishDatagramRetry(Probe, std::move(RetryError), std::move(RetryResult)); });
    }

    /**
     * @brief 首次调用时关闭准入并启动数据报排空。
     * @param Probe 保存准入对象和观察结果的共享状态。
     */
    auto StartDatagramCloseRetry(const std::shared_ptr<DatagramCloseRetryProbe>& Probe)
        -> void
    {
        if (std::exchange(Probe->Started, true))
            return;
        Probe->Admission->Close();
        Probe->Admission->OnClosed();
        Net::co_spawn(Probe->Executor, Probe->Admission->Drain(),
            [Probe](std::exception_ptr Error, std::expected<void, Prism::Fault::Failure> Result)
            { FinishFirstDatagramDrain(Probe, std::move(Error), std::move(Result)); });
    }

    /** @brief 保留取消 relay 的 gate、category、回调退出与 admission owner。 */
    struct SuspendedRelayProbe final
    {
        Net::any_io_executor Executor;
        std::weak_ptr<Prism::Tuic::ConnAdmit> Admission;
        std::shared_ptr<Gate> RelayGate;
        std::shared_ptr<Gate> RelayCompleted;
        boost::system::error_code RelayError;
        std::string RelayErrorCategory;
        bool GateRegistered{false};
        bool GateRegisteredAtClose{false};
        bool CallbackCancelled{false};
        bool CallbackExited{false};
    };

    /** @brief 记录原生 gate 的取消错误并唤醒测试等待者。 */
    auto RecordRelayCancellation(const std::shared_ptr<SuspendedRelayProbe>& Probe,
        boost::system::error_code Error)
        -> void
    {
        Probe->RelayError = Error;
        Probe->RelayErrorCategory = Error.category().name();
        Probe->CallbackCancelled =
            Error == Net::experimental::error::make_error_code(Net::experimental::error::channel_cancelled);
        (void)Probe->RelayCompleted->try_send(boost::system::error_code{});
    }

    /** @brief 仅在 relay gate 已登记后关闭 admission owner。 */
    auto CloseSuspendedRelayOwner(const std::shared_ptr<SuspendedRelayProbe>& Probe)
        -> void
    {
        Probe->GateRegisteredAtClose = Probe->GateRegistered;
        if (auto Admission = Probe->Admission.lock())
        {
            Admission->Close();
            Admission->OnClosed();
        }
    }

    /** @brief 等待 relay gate 被 admission 关闭取消并返回原成功结果。 */
    auto WaitForRelayCancellation(const std::shared_ptr<SuspendedRelayProbe>& Probe)
        -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>
    {
        const auto Cancellation = co_await Net::this_coro::cancellation_state;
        Probe->RelayGate->async_receive(Net::bind_cancellation_slot(Cancellation.slot(),
            [Probe](boost::system::error_code Error) { RecordRelayCancellation(Probe, Error); }));
        Probe->GateRegistered = true;
        Net::post(Probe->Executor, [Probe] { CloseSuspendedRelayOwner(Probe); });
        co_await Probe->RelayCompleted->async_receive(
            Net::bind_cancellation_slot(Net::cancellation_slot{}, Net::use_awaitable));
        Probe->CallbackExited = true;
        co_return std::expected<void, Prism::Fault::Failure>{};
    }

    /** @brief 保留取消 datagram exchange 的 gate、category、报告与 owner。 */
    struct SuspendedDatagramProbe final
    {
        Net::any_io_executor Executor;
        std::weak_ptr<Prism::Tuic::ConnAdmit> Admission;
        std::shared_ptr<Gate> ExchangeGate;
        std::shared_ptr<Gate> ExchangeCompleted;
        boost::system::error_code ExchangeError;
        std::string ExchangeErrorCategory;
        bool GateRegistered{false};
        bool GateRegisteredAtClose{false};
        bool CallbackCancelled{false};
        bool CallbackExited{false};
        std::size_t ReportCalls{0};
        std::size_t ExchangeCalls{0};
        Net::io_context* Context{nullptr};
        bool StopBeforeClose{false};
        Prism::Tuic::DatagramSessionReport SessionReport{};
    };

    /** @brief 记录 datagram gate 取消并唤醒完整等待协程。 */
    auto RecordExchangeCancellation(const std::shared_ptr<SuspendedDatagramProbe>& Probe,
        boost::system::error_code Error)
        -> void
    {
        Probe->ExchangeError = Error;
        Probe->ExchangeErrorCategory = Error.category().name();
        Probe->CallbackCancelled =
            Error == Net::experimental::error::make_error_code(Net::experimental::error::channel_cancelled);
        (void)Probe->ExchangeCompleted->try_send(boost::system::error_code{});
    }

    /** @brief 在 gate 注册后关闭 admission 与关联 owner。 */
    auto CloseSuspendedDatagramOwner(const std::shared_ptr<SuspendedDatagramProbe>& Probe)
        -> void
    {
        Probe->GateRegisteredAtClose = Probe->GateRegistered;
        if (Probe->StopBeforeClose && Probe->Context)
            Probe->Context->stop();
        if (auto Admission = Probe->Admission.lock())
        {
            Admission->Close();
            Admission->OnClosed();
        }
    }

    /** @brief 等待 association send 的取消回调退栈。 */
    auto WaitForDatagramCancellation(const std::shared_ptr<SuspendedDatagramProbe>& Probe,
        std::vector<std::uint8_t> Payload)
        -> Net::awaitable<bool>
    {
        ++Probe->ExchangeCalls;
        EXPECT_EQ(std::string(Payload.begin(), Payload.end()), "request-payload");
        const auto Cancellation = co_await Net::this_coro::cancellation_state;
        Probe->ExchangeGate->async_receive(Net::bind_cancellation_slot(Cancellation.slot(),
            [Probe](boost::system::error_code Error) { RecordExchangeCancellation(Probe, Error); }));
        Probe->GateRegistered = true;
        Net::post(Probe->Executor, [Probe] { CloseSuspendedDatagramOwner(Probe); });
        co_await Probe->ExchangeCompleted->async_receive(
            Net::bind_cancellation_slot(Net::cancellation_slot{}, Net::use_awaitable));
        Probe->CallbackExited = true;
        co_return false;
    }

    /** @brief 保存唯一终结报告，忽略单独的字节增量事件。 */
    auto RecordDatagramReport(const std::shared_ptr<SuspendedDatagramProbe>& Probe,
        Prism::Tuic::DatagramSessionReport Report)
        -> void
    {
        EXPECT_EQ(Report.AccountId, Prism::AccountId{42});
        if (Report.Kind == Prism::Foundation::TrafficEventKind::Bytes)
        {
            return;
        }
        ++Probe->ReportCalls;
        Probe->SessionReport = Report;
    }

    /** @brief 汇总上传失败测试的字节事件与唯一终结报告。 */
    struct UploadFailureObservation final
    {
        std::size_t ReportCalls{0};
        std::uint64_t ByteUploaded{0};
        Prism::Tuic::DatagramSessionReport SessionReport{};
    };

    /** @brief 保存上传结果与会话终结统计。 */
    auto RecordUploadFailureReport(const std::shared_ptr<UploadFailureObservation>& Observation,
        Prism::Tuic::DatagramSessionReport Report)
        -> void
    {
        EXPECT_EQ(Report.AccountId, Prism::AccountId{42});
        if (Report.Kind == Prism::Foundation::TrafficEventKind::Bytes)
        {
            Observation->ByteUploaded += Report.UploadedBytes;
            return;
        }
        ++Observation->ReportCalls;
        Observation->SessionReport = Report;
    }
} // namespace

TEST(TuicAdmission, CloseCancelsSuspendedRelayAndReleasesBothLeases)
{
    Net::io_context Io;
    AdmissionHarness Harness(Io);
    const auto Executor = Io.get_executor();
    auto Probe = std::make_shared<SuspendedRelayProbe>();
    Probe->Executor = Executor;
    Probe->RelayGate = std::make_shared<Gate>(Executor, 1);
    Probe->RelayCompleted = std::make_shared<Gate>(Executor, 1);
    Prism::Tuic::AdmissionServices Services;
    Services.RelayStream = [Probe](Prism::Tuic::StreamRelayRequest)
    { return WaitForRelayCancellation(Probe); };
    Harness.Install(std::move(Services));
    Probe->Admission = Harness.Admission();
    Harness.SubmitUnidirectional(MakeScriptedStream(Io.get_executor(), MakeAuthWire()).Provider);
    Harness.SubmitExporter(TestExporter);
    Harness.SubmitBidirectional(MakeScriptedStream(Io.get_executor(), MakeConnectWire()).Provider);
    Io.run();

    EXPECT_TRUE(Probe->GateRegisteredAtClose);
    EXPECT_TRUE(Probe->CallbackCancelled);
    const auto ExpectedRelayCancellation =
        Net::experimental::error::make_error_code(Net::experimental::error::channel_cancelled);
    EXPECT_EQ(Probe->RelayError, ExpectedRelayCancellation)
        << "actual value=" << Probe->RelayError.value() << " category=" << Probe->RelayErrorCategory;
    EXPECT_EQ(Probe->RelayErrorCategory, ExpectedRelayCancellation.category().name());
    EXPECT_TRUE(Probe->CallbackExited);
    EXPECT_EQ(Harness.Record()->Runtime()->ActiveStreams(), 0U);
    EXPECT_EQ(Harness.Record()->Runtime()->ActiveConnections(), 0U);
    EXPECT_EQ(Harness.CloseOwnerCalls(), 1U);
    Harness.CloseAndDrain();
}

TEST(TuicAdmission, CloseCancelsSuspendedDatagramExchange)
{
    Net::io_context Io;
    AdmissionHarness Harness(Io);
    const auto Executor = Io.get_executor();
    auto Probe = std::make_shared<SuspendedDatagramProbe>();
    Probe->Executor = Executor;
    Probe->ExchangeGate = std::make_shared<Gate>(Executor, 1);
    Probe->ExchangeCompleted = std::make_shared<Gate>(Executor, 1);
    Prism::Tuic::AdmissionServices Services;
    Services.ReportDatagramSession = [Probe](Prism::Tuic::DatagramSessionReport Report)
    { RecordDatagramReport(Probe, std::move(Report)); };
    auto AssociationProbe = std::make_shared<Prism::Testing::TuicAssociation::Probe>();
    AssociationProbe->BeforeSend = [Probe](auto Payload)
    { return WaitForDatagramCancellation(Probe, std::move(Payload)); };
    Services.Associations = std::make_shared<Prism::Testing::TuicAssociation::Factory>(AssociationProbe);
    Harness.Install(std::move(Services));
    Probe->Admission = Harness.Admission();
    auto Provider = std::make_shared<ScriptedDatagramProvider>(Executor, MakePacketWire());
    Harness.SubmitUnidirectional(MakeScriptedStream(Executor, MakeAuthWire()).Provider);
    Harness.SubmitExporter(TestExporter);
    Harness.SubmitDatagram(Provider);
    Io.run();

    EXPECT_TRUE(Probe->GateRegisteredAtClose);
    EXPECT_TRUE(Probe->CallbackCancelled);
    const auto ExpectedExchangeCancellation =
        Net::experimental::error::make_error_code(Net::experimental::error::channel_cancelled);
    EXPECT_EQ(Probe->ExchangeError, ExpectedExchangeCancellation)
        << "actual value=" << Probe->ExchangeError.value() << " category=" << Probe->ExchangeErrorCategory;
    EXPECT_EQ(Probe->ExchangeErrorCategory, ExpectedExchangeCancellation.category().name());
    EXPECT_TRUE(Probe->CallbackExited);
    EXPECT_GE(Provider->CancelCalls(), 1U);
    EXPECT_TRUE(Provider->IsClosed());
    EXPECT_EQ(Probe->ReportCalls, 1U);
    EXPECT_EQ(Probe->SessionReport.AccountId, Prism::AccountId{42});
    EXPECT_EQ(Probe->SessionReport.DatagramCount, 1U);
    EXPECT_EQ(Probe->SessionReport.UploadedBytes, 0U);
    EXPECT_EQ(Probe->SessionReport.DownloadedBytes, 0U);
    EXPECT_EQ(AssociationProbe->Opened, 1U);
    EXPECT_EQ(AssociationProbe->Closed, 1U);
    EXPECT_EQ(AssociationProbe->Drained, 1U);
    EXPECT_EQ(AssociationProbe->Active, 0U);
    EXPECT_EQ(Harness.Record()->Runtime()->ActiveConnections(), 0U);
    EXPECT_EQ(Harness.CloseOwnerCalls(), 1U);
    Harness.CloseAndDrain();
}

TEST(TuicAdmission, ReportsCompletedUploadWhenDatagramResponseFails)
{
    Net::io_context Io;
    AdmissionHarness Harness(Io);
    auto Observation = std::make_shared<UploadFailureObservation>();
    Prism::Tuic::AdmissionServices Services;
    auto AssociationProbe = std::make_shared<Prism::Testing::TuicAssociation::Probe>();
    AssociationProbe->ReceiveFailure = {Prism::Fault::Code::IoError};
    AssociationProbe->MakeReplies = [](auto, auto)
    { return std::vector<Prism::Testing::TuicAssociation::Reply>{}; };
    Services.Associations = std::make_shared<Prism::Testing::TuicAssociation::Factory>(AssociationProbe);
    Services.ReportDatagramSession = [Observation](Prism::Tuic::DatagramSessionReport Report)
    { RecordUploadFailureReport(Observation, std::move(Report)); };
    Harness.Install(std::move(Services));
    auto Provider = std::make_shared<ScriptedDatagramProvider>(Io.get_executor(), MakePacketWire());
    Harness.SubmitUnidirectional(MakeScriptedStream(Io.get_executor(), MakeAuthWire()).Provider);
    Harness.SubmitExporter(TestExporter);
    Harness.SubmitDatagram(Provider);
    Io.run();

    EXPECT_TRUE(Provider->IsClosed());
    EXPECT_EQ(Observation->ReportCalls, 1U);
    EXPECT_EQ(Observation->SessionReport.AccountId, Prism::AccountId{42});
    EXPECT_EQ(Observation->SessionReport.DatagramCount, 1U);
    EXPECT_EQ(Observation->SessionReport.UploadedBytes, std::string_view{"request-payload"}.size());
    EXPECT_EQ(Observation->SessionReport.DownloadedBytes, 0U);
    EXPECT_EQ(Observation->ByteUploaded, std::string_view{"request-payload"}.size());
    EXPECT_EQ(Observation->SessionReport.Kind, Prism::Foundation::TrafficEventKind::Completed);
    EXPECT_EQ(Harness.Record()->Runtime()->ActiveConnections(), 1U);
    Harness.CloseAndDrain();
}

TEST(TuicAdmission, WouldBlockDatagramCloseIsRetryableWithoutPersistentFailure)
{
    Net::io_context Io;
    AdmissionHarness Harness(Io);
    auto Probe = std::make_shared<DatagramCloseRetryProbe>();
    Probe->Executor = Io.get_executor();
    Probe->Association = std::make_shared<Prism::Testing::TuicAssociation::Probe>();
    Probe->Association->CloseFailures = 100U;
    Probe->Association->CloseFailure = {Prism::Fault::Code::WouldBlock};
    Probe->Association->IgnoreReceiveCancellation = true;
    Probe->Association->MakeReplies = [](auto, auto)
    { return std::vector<Prism::Testing::TuicAssociation::Reply>{}; };
    Prism::Tuic::AdmissionServices Services;
    Services.Associations = std::make_shared<Prism::Testing::TuicAssociation::Factory>(Probe->Association);
    Harness.Install(std::move(Services));
    Probe->Admission = Harness.TakeAdmission();
    const auto Weak = std::weak_ptr<DatagramCloseRetryProbe>(Probe);
    Probe->Association->OnReceive = [Weak]
    {
        if (const auto Value = Weak.lock())
            StartDatagramCloseRetry(Value);
    };
    ASSERT_TRUE(
        Probe->Admission->OnUnidirectional(MakeScriptedStream(Io.get_executor(), MakeAuthWire()).Provider));
    ASSERT_TRUE(Probe->Admission->OnExporter(TestExporter));
    ASSERT_TRUE(Probe->Admission->OnDatagram(
        std::make_shared<ScriptedDatagramProvider>(Io.get_executor(), MakePacketWire())));
    Io.run();

    EXPECT_FALSE(Probe->Exception);
    EXPECT_TRUE(Probe->FirstCompleted);
    ASSERT_TRUE(Probe->FirstFailure);
    EXPECT_EQ(Probe->FirstFailure->Code, Prism::Fault::Code::WouldBlock);
    EXPECT_GT(Probe->ActiveAtFirstReturn, 0U);
    EXPECT_TRUE(Probe->RetryCompleted);
    EXPECT_FALSE(Probe->RetryFailure) << "code=" << RetryFailureCode(Probe->RetryFailure)
                                      << " native=" << RetryFailureNative(Probe->RetryFailure);
    EXPECT_EQ(Probe->Association->Active, 0U);
    EXPECT_EQ(Probe->Association->Closed, 1U);
    EXPECT_EQ(Probe->Association->Drained, 1U);
    EXPECT_EQ(Harness.Record()->Runtime()->ActiveConnections(), 0U);
    Probe->Association->OnReceive = {};
    Probe->Admission.reset();
    Io.restart();
    Io.run();
}

TEST(TuicAdmission, AssociationCloseFailureIsReportedAfterRealDrain)
{
    Net::io_context Io;
    AdmissionHarness Harness(Io);
    auto AssociationProbe = std::make_shared<Prism::Testing::TuicAssociation::Probe>();
    const Prism::Fault::Failure Failure{Prism::Fault::Code::IoError,
        std::make_error_code(std::errc::io_error)};
    AssociationProbe->CloseFailures = 1U;
    AssociationProbe->CloseFailure = Failure;
    std::size_t ReportCalls = 0U;
    std::optional<Prism::Tuic::DatagramSessionReport> CompletedReport;
    Prism::Tuic::AdmissionServices Services;
    Services.Associations = std::make_shared<Prism::Testing::TuicAssociation::Factory>(AssociationProbe);
    Services.ReportDatagramSession = [&ReportCalls, &CompletedReport](
                                         Prism::Tuic::DatagramSessionReport Report)
    {
        if (Report.Kind == Prism::Foundation::TrafficEventKind::Completed)
        {
            ++ReportCalls;
            CompletedReport = std::move(Report);
        }
    };
    Harness.Install(std::move(Services));
    auto Admission = Harness.TakeAdmission();
    const auto Weak = std::weak_ptr<Prism::Tuic::ConnAdmit>(Admission);
    AssociationProbe->OnSend = [Weak](auto, auto)
    {
        if (auto Owner = Weak.lock())
        {
            Owner->Close();
            Owner->OnClosed();
        }
    };
    EXPECT_TRUE(Admission->OnUnidirectional(MakeScriptedStream(Io.get_executor(), MakeAuthWire()).Provider));
    EXPECT_TRUE(Admission->OnExporter(TestExporter));
    EXPECT_TRUE(Admission->OnDatagram(
        std::make_shared<ScriptedDatagramProvider>(Io.get_executor(), MakePacketWire())));
    Io.run();

    EXPECT_EQ(AssociationProbe->Opened, 1U);
    EXPECT_EQ(AssociationProbe->Closed, 1U);
    EXPECT_EQ(AssociationProbe->Drained, 1U);
    EXPECT_EQ(AssociationProbe->Active, 0U);
    Io.restart();
    std::optional<Prism::Fault::Failure> DrainFailure;
    std::exception_ptr Exception;
    Net::co_spawn(Io, Admission->Drain(),
        [&DrainFailure, &Exception](std::exception_ptr Error,
            std::expected<void, Prism::Fault::Failure> Result)
        {
            Exception = std::move(Error);
            if (!Exception && !Result)
                DrainFailure = Result.error();
        });
    Io.run();
    EXPECT_FALSE(Exception);
    ASSERT_TRUE(DrainFailure);
    EXPECT_EQ(DrainFailure->Code, Failure.Code);
    EXPECT_EQ(DrainFailure->Native, Failure.Native);
    EXPECT_EQ(ReportCalls, 1U);
    ASSERT_TRUE(CompletedReport);
    EXPECT_EQ(CompletedReport->Failure.Code, Failure.Code);
    EXPECT_EQ(CompletedReport->Failure.Native, Failure.Native);
    EXPECT_EQ(Harness.Record()->Runtime()->ActiveConnections(), 0U);
    AssociationProbe->OnSend = {};
    Admission.reset();
    Io.restart();
    Io.run();
}

TEST(TuicAdmission, RetriesWouldBlockOwnerCloseWithoutPersistentFailure)
{
    Net::io_context Io;
    AdmissionHarness Harness(Io);
    Harness.RejectNextCloseOwner({Prism::Fault::Code::WouldBlock});
    Harness.SetExpectedCloseOwnerCalls(2U);
    Harness.Install();
    const auto Admission = Harness.Admission();
    Harness.SubmitUnidirectional(MakeScriptedStream(Io.get_executor(), MakeAuthWire()).Provider);
    Harness.SubmitExporter(TestExporter);
    Io.run();
    ASSERT_EQ(Harness.Record()->Runtime()->ActiveConnections(), 1U);

    Io.restart();
    Admission->OnClosed();
    Io.run();
    ASSERT_EQ(Harness.CloseOwnerCalls(), 1U);

    std::optional<std::expected<void, Prism::Fault::Failure>> DrainResult;
    std::exception_ptr DrainException;
    Io.restart();
    Net::co_spawn(Io, Admission->Drain(),
        [&DrainResult, &DrainException](std::exception_ptr Error,
            std::expected<void, Prism::Fault::Failure> Result)
        {
            DrainException = std::move(Error);
            DrainResult.emplace(std::move(Result));
        });
    Io.run();

    EXPECT_FALSE(DrainException);
    ASSERT_TRUE(DrainResult.has_value());
    EXPECT_TRUE(*DrainResult);
    EXPECT_EQ(Harness.CloseOwnerCalls(), 2U);
    EXPECT_EQ(Harness.Record()->Runtime()->ActiveConnections(), 0U);
    Harness.CloseAndDrain();
}

TEST(TuicAdmission, PreservesRejectedOwnerCloseFailureUntilSameOwnerRetrySucceeds)
{
    Net::io_context Io;
    AdmissionHarness Harness(Io);
    const Prism::Fault::Failure OriginalFailure{Prism::Fault::Code::Blocked,
        std::make_error_code(std::errc::operation_not_permitted)};
    Harness.RejectCloseOwner(2U, OriginalFailure);
    Harness.SetExpectedCloseOwnerCalls(3U);
    Harness.Install();
    const auto Admission = Harness.Admission();
    Harness.SubmitUnidirectional(MakeScriptedStream(Io.get_executor(), MakeAuthWire()).Provider);
    Harness.SubmitExporter(TestExporter);
    Io.run();
    EXPECT_EQ(Harness.Record()->Runtime()->ActiveConnections(), 1U);

    Io.restart();
    Admission->OnClosed();
    Io.run();
    EXPECT_EQ(Harness.CloseOwnerCalls(), 1U);
    EXPECT_EQ(Harness.Record()->Runtime()->ActiveConnections(), 1U);

    Io.restart();
    std::optional<Prism::Fault::Failure> DrainFailure;
    std::exception_ptr DrainException;
    Net::co_spawn(Io, Admission->Drain(),
        [&DrainFailure, &DrainException](std::exception_ptr Error,
            std::expected<void, Prism::Fault::Failure> Result)
        {
            DrainException = std::move(Error);
            if (!DrainException && !Result)
                DrainFailure = Result.error();
        });
    Io.run();
    ASSERT_FALSE(DrainException);
    ASSERT_TRUE(DrainFailure);
    EXPECT_EQ(DrainFailure->Code, OriginalFailure.Code);
    EXPECT_EQ(DrainFailure->Native, OriginalFailure.Native);
    EXPECT_EQ(Harness.CloseOwnerCalls(), 2U);
    EXPECT_EQ(Harness.Record()->Runtime()->ActiveConnections(), 1U);

    Harness.CloseAndDrain();
    EXPECT_EQ(Harness.Record()->Runtime()->ActiveConnections(), 0U);
}

TEST(TuicAdmission, RetriesRejectedCloseReceiptsAfterExecutorRestart)
{
    Net::io_context Io;
    auto Storage = std::make_shared<Prism::Executor::CloseStore>();
    auto& Ownership = Net::use_service<Prism::Executor::ContextOwnership>(Io);
    Ownership.Storage = Storage;
    AdmissionHarness Harness(Io);
    const auto Executor = Io.get_executor();
    auto Probe = std::make_shared<SuspendedDatagramProbe>();
    Probe->Executor = Executor;
    Probe->Context = &Io;
    Probe->StopBeforeClose = true;
    Probe->ExchangeGate = std::make_shared<Gate>(Executor, 1);
    Probe->ExchangeCompleted = std::make_shared<Gate>(Executor, 1);
    Prism::Tuic::AdmissionServices Services;
    Services.ReportDatagramSession = [Probe](Prism::Tuic::DatagramSessionReport Report)
    { RecordDatagramReport(Probe, std::move(Report)); };
    auto AssociationProbe = std::make_shared<Prism::Testing::TuicAssociation::Probe>();
    AssociationProbe->BeforeSend = [Probe](auto Payload)
    { return WaitForDatagramCancellation(Probe, std::move(Payload)); };
    Services.Associations = std::make_shared<Prism::Testing::TuicAssociation::Factory>(AssociationProbe);
    Harness.Install(std::move(Services));
    Probe->Admission = Harness.Admission();
    const auto Admission = Harness.Admission();
    auto Provider = std::make_shared<ScriptedDatagramProvider>(Executor, MakePacketWire());
    Harness.SubmitUnidirectional(MakeScriptedStream(Executor, MakeAuthWire()).Provider);
    Harness.SubmitExporter(TestExporter);
    Io.run();
    ASSERT_EQ(Harness.Record()->Runtime()->ActiveConnections(), 1U);
    const auto StorageBaseline = Storage->Pending();

    Io.restart();
    Harness.SubmitDatagram(Provider);
    Io.run();

    ASSERT_TRUE(Probe->GateRegisteredAtClose);
    EXPECT_FALSE(Probe->CallbackCancelled);
    EXPECT_EQ(Probe->ExchangeCalls, 1U);
    EXPECT_GE(Storage->Pending(), StorageBaseline + 2U);
    EXPECT_EQ(Harness.CloseOwnerCalls(), 0U);
    EXPECT_EQ(Harness.Record()->Runtime()->ActiveConnections(), 1U);

    Net::io_context DrainIo;
    std::optional<Prism::Fault::Failure> DrainFailure;
    std::exception_ptr DrainException;
    Net::co_spawn(DrainIo, Admission->Drain(),
        [&DrainFailure, &DrainException](std::exception_ptr Error,
            std::expected<void, Prism::Fault::Failure> Result)
        {
            DrainException = std::move(Error);
            if (!DrainException && !Result)
                DrainFailure = Result.error();
        });
    DrainIo.run();
    ASSERT_FALSE(DrainException);
    ASSERT_TRUE(DrainFailure);
    EXPECT_EQ(DrainFailure->Code, Prism::Fault::Code::Blocked);
    EXPECT_EQ(Harness.Record()->Runtime()->ActiveConnections(), 1U);

    Io.restart();
    Storage->Retry();
    Io.run();
    const auto ExpectedCancellation =
        Net::experimental::error::make_error_code(Net::experimental::error::channel_cancelled);
    EXPECT_TRUE(Probe->CallbackCancelled);
    EXPECT_EQ(Probe->ExchangeError, ExpectedCancellation);
    EXPECT_EQ(Probe->ExchangeErrorCategory, ExpectedCancellation.category().name());
    EXPECT_TRUE(Probe->CallbackExited);
    EXPECT_EQ(Probe->ExchangeCalls, 1U);
    EXPECT_TRUE(Provider->IsClosed());
    EXPECT_EQ(Probe->ReportCalls, 1U);
    EXPECT_EQ(Probe->SessionReport.DatagramCount, 1U);
    EXPECT_EQ(Harness.CloseOwnerCalls(), 1U);
    EXPECT_EQ(Harness.Record()->Runtime()->ActiveConnections(), 0U);
    EXPECT_EQ(Harness.Record()->Runtime()->ActiveStreams(), 0U);
    EXPECT_EQ(Storage->Pending(), StorageBaseline);
    Harness.CloseAndDrain();
}

TEST(TuicAdmission, LastOwnerReleaseDestroysAdmissionOnConnectionExecutor)
{
    Net::io_context Io;
    AdmissionHarness Harness(Io);
    std::thread::id ExecutorThreadId{};
    std::promise<void> CloseOwnerCalled;
    auto CloseOwnerCompleted = CloseOwnerCalled.get_future();
    bool CloseOwnerOnExecutor = false;
    Harness.SetCloseOwnerObserver(
        [&]
        {
            CloseOwnerOnExecutor = std::this_thread::get_id() == ExecutorThreadId;
            CloseOwnerCalled.set_value();
        });
    Harness.Install();
    Harness.SubmitUnidirectional(MakeScriptedStream(Io.get_executor(), MakeAuthWire()).Provider);
    Harness.SubmitExporter(TestExporter);
    Io.run();
    EXPECT_EQ(Harness.Record()->Runtime()->ActiveConnections(), 1U);

    Io.restart();
    auto Work = Net::make_work_guard(Io);
    std::promise<std::thread::id> ExecutorReady;
    auto ExecutorReadyFuture = ExecutorReady.get_future();
    std::thread ExecutorThread(
        [&]
        {
            ExecutorReady.set_value(std::this_thread::get_id());
            Io.run();
        });
    ExecutorThreadId = ExecutorReadyFuture.get();
    auto LastOwner = Harness.TakeAdmission();
    EXPECT_FALSE(Harness.Admission());
    std::thread Releaser([Admission = std::move(LastOwner)]() mutable { Admission.reset(); });
    Releaser.join();
    CloseOwnerCompleted.get();
    Work.reset();
    ExecutorThread.join();

    EXPECT_TRUE(CloseOwnerOnExecutor);
    EXPECT_EQ(Harness.CloseOwnerCalls(), 1U);
    EXPECT_EQ(Harness.Record()->Runtime()->ActiveConnections(), 0U);
}
