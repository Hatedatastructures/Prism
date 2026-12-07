/** @file Shutdown.cpp @brief AnyTLS 本地关闭取消与根退休回归。 */
#include <Prism/Infra/Memory/Pool/Bytes.hpp>
#include <Prism/Infra/Support/Lifetime.hpp>
#include <Prism/Network/Transport/Activity/Owner.hpp>
#include <Prism/Protocols/Proxy/AnyTls/Admission.hpp>
#include <Prism/Runtime/Network/ActiveTransport.hpp>
#include <Prism/Runtime/Network/TransportDomain.hpp>

#include <boost/asio.hpp>
#include <boost/asio/experimental/channel.hpp>
#include <gtest/gtest.h>

#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <expected>
#include <memory>
#include <span>
#include <string>
#include <string_view>
#include <TestSupport/Fixtures/Stream/MemStream.hpp>
#include <utility>
#include <vector>

namespace
{
    namespace Net = boost::asio;
    using Failure = Prism::Fault::Failure;
    using Outcome = std::expected<void, Failure>;

    /** @brief 为关闭场景提供始终拒绝拨号的出站能力。 */
    class IdleEgress final : public Prism::Contract::StreamEgress
    {
    public:
        auto Connect(Prism::Network::Target)
            -> Net::awaitable<std::expected<Prism::SharedIoTransport, Failure>> override
        {
            co_return std::unexpected(Failure{Prism::Fault::Code::NotSupported});
        }
    };

    /** @brief 观察真实挂起读，并等待下层载体的物理 drain 回执。 */
    class ReadProbeTransmission final : public Prism::IoTransport
    {
    public:
        explicit ReadProbeTransmission(Prism::SharedIoTransport Next)
            : Prism::IoTransport(Next->Executor()), Next_(std::move(Next)),
              Activity_(Prism::IoTransport::Activity(), Next_->Activity()), ReadChanged_(Executor(), 1U)
        {
        }

        /** @brief 等待真实挂起读请求，避免依赖控制帧写入与客户端读回的调度顺序。 */
        [[nodiscard]] auto WaitForPendingRead()
            -> Net::awaitable<void>
        {
            while (PendingReads_.load(std::memory_order_acquire) == 0U)
                co_await ReadChanged_.async_receive(Net::use_awaitable);
        }

        [[nodiscard]] auto Activity() const noexcept
            -> std::shared_ptr<Prism::Contract::TransportAction> override
        {
            return Activity_.Activity();
        }

        [[nodiscard]] auto ChildActivity() const
            -> std::shared_ptr<Prism::Contract::TransportAction>
        {
            return Next_->Activity();
        }

        [[nodiscard]] auto CloseForwarded() const noexcept
            -> bool
        {
            return ChildCloseForwarded_.load(std::memory_order_acquire);
        }

        /** @brief 将当前挂起读的下层取消结果标记为超时，用于验证已退休错误路径。 */
        [[nodiscard]] auto TimeoutPendingRead()
            -> bool
        {
            TimeoutOnCancellation_.store(true, std::memory_order_release);
            const auto Canceled = Next_->Cancel();
            if (!Canceled)
                TimeoutOnCancellation_.store(false, std::memory_order_release);
            return static_cast<bool>(Canceled);
        }

    protected:
        auto StartRead(std::span<std::byte> Buffer, Completion Handler)
            -> void override
        {
            const auto Self =
                std::static_pointer_cast<ReadProbeTransmission>(Prism::IoTransport::shared_from_this());
            const auto Observation = std::make_shared<ReadObservation>();
            Next_->ReadSome(Buffer,
                [Self, Observation, Handler = std::move(Handler)](auto Result) mutable
                {
                    Self->RecordReadCompletion(*Observation, Result.Failure);
                    Handler(std::move(Result));
                });
            Self->PendingReads_.fetch_add(1U, std::memory_order_acq_rel);
            std::uint8_t Starting = 0U;
            if (Observation->Phase.compare_exchange_strong(Starting, 1U, std::memory_order_acq_rel))
            {
                (void)Self->ReadChanged_.try_send(boost::system::error_code{});
            }
            else
            {
                Self->PendingReads_.fetch_sub(1U, std::memory_order_acq_rel);
            }
        }

        auto StartWrite(std::span<const std::byte> Buffer, Completion Handler)
            -> void override
        {
            Next_->WriteSome(Buffer, std::move(Handler));
        }

        auto StartWriteShutdown(Completion Handler)
            -> void override
        {
            Next_->WriteShutdown(std::move(Handler));
        }

        [[nodiscard]] auto OnClose()
            -> ControlResult override
        {
            const auto Closed = Next_->Close();
            if (Closed)
            {
                ChildCloseForwarded_.store(true, std::memory_order_release);
                Activity_.RequireChildDrain();
            }
            return Closed;
        }

        [[nodiscard]] auto OnCancel()
            -> ControlResult override
        {
            return Next_->Cancel();
        }

    private:
        /** @brief 用原子阶段协调一次读取的提交与完成。 */
        struct ReadObservation final
        {
            std::atomic<std::uint8_t> Phase{0U};
        };

        /**
         * @brief 更新读完成状态，并按请求将取消结果标记为超时。
         * @param[in,out] Observation 本次读取的阶段记录。
         * @param[in,out] Result 下层读取的错误；仅在请求超时且原错误为取消时改写。
         */
        auto RecordReadCompletion(ReadObservation& Observation, Failure& Result)
            -> void
        {
            if (Observation.Phase.exchange(3U, std::memory_order_acq_rel) == 1U)
            {
                PendingReads_.fetch_sub(1U, std::memory_order_acq_rel);
                (void)ReadChanged_.try_send(boost::system::error_code{});
            }
            const auto TimeoutCancellation =
                TimeoutOnCancellation_.exchange(false, std::memory_order_acq_rel);
            if (TimeoutCancellation)
            {
                if (Result.Code == Prism::Fault::Code::Canceled)
                    Result = Failure{Prism::Fault::Code::Timeout};
            }
        }

        Prism::SharedIoTransport Next_;
        Prism::Transport::ActivityOwner Activity_;
        Net::experimental::channel<void(boost::system::error_code)> ReadChanged_;
        std::atomic<std::size_t> PendingReads_{0U};
        std::atomic<bool> ChildCloseForwarded_{false};
        std::atomic<bool> TimeoutOnCancellation_{false};
    };

    /** @brief 记录 AnyTLS 关闭场景的建立、取消、退休和错误结果。 */
    struct ShutdownResult final
    {
        bool SetupSucceeded{false};
        std::string SetupStage{"NotStarted"};
        Failure SetupFailure{};
        bool ServerSettingsReceived{false};
        bool NextFrameReadPending{false};
        bool CancelAccepted{false};
        bool RootCompleted{false};
        bool RootSucceeded{false};
        bool RootRetired{false};
        bool RootActivityDrained{false};
        bool ServerActivityDrained{false};
        bool ServerActivityRetired{false};
        bool ServerCloseForwarded{false};
        bool ChildActivityDrained{false};
        bool ChildActivityRetired{false};
        bool ActiveTransportsFinalized{false};
        Failure RootFailure{};
        Failure RootActivityFailure{};
        Failure ServerActivityFailure{};
        Failure ChildActivityFailure{};
        Failure ActiveTransportsFailure{};
        std::exception_ptr RootException;
        std::exception_ptr ScenarioException;
    };

    /** @brief 持有关闭测试的双方载体、根会话、活动和完成结果。 */
    struct ShutdownFixture final
    {
        explicit ShutdownFixture(Net::any_io_executor Executor) : RootCompleted(Executor, 1U)
        {
        }

        Prism::SharedIoTransport Client;
        std::shared_ptr<ReadProbeTransmission> Server;
        std::shared_ptr<Prism::Contract::MuxSession> Owner;
        std::shared_ptr<Prism::Contract::TransportAction> Activity;
        std::shared_ptr<Prism::Foundation::GenerationUseState> UseState;
        Prism::Runtime::ActTrans ActiveTransports;
        Net::experimental::channel<void(boost::system::error_code)> RootCompleted;
        Outcome RootOutcome;
        std::exception_ptr RootException;
        ShutdownResult Result;
    };

    /** @brief 在发送 frame 时循环处理短写与真实传输错误。 */
    [[nodiscard]] auto WriteAll(const Prism::SharedIoTransport& Stream,
        const std::span<const std::byte> Bytes)
        -> Net::awaitable<bool>
    {
        std::size_t Offset = 0U;
        while (Offset < Bytes.size())
        {
            const auto Result = co_await Stream->WriteSome(Bytes.subspan(Offset));
            if (Result.Failure.Failed() || Result.Bytes == 0U || Result.Bytes > Bytes.size() - Offset)
            {
                co_return false;
            }
            Offset += Result.Bytes;
        }
        co_return true;
    }

    /** @brief 读取一条 AnyTLS frame 并返回命令字；畸形或 EOF 返回 0xff。 */
    [[nodiscard]] auto ReadCommand(const Prism::SharedIoTransport& Stream)
        -> Net::awaitable<std::uint8_t>
    {
        std::array<std::byte, 7> Header{};
        const auto HeaderRead = co_await Stream->ReadExact(Header);
        if (HeaderRead.Failure.Failed())
            co_return 0xffU;
        const auto Length =
            (std::to_integer<std::size_t>(Header[5]) << 8U) | std::to_integer<std::size_t>(Header[6]);
        std::vector<std::byte> Payload(Length);
        const auto PayloadRead = co_await Stream->ReadExact(Payload);
        if (PayloadRead.Failure.Failed())
            co_return 0xffU;
        co_return std::to_integer<std::uint8_t>(Header[0]);
    }

    /** @brief 构造 AnyTLS ingress 输入并为本次根会话固定 GenerationUseState。 */
    [[nodiscard]] auto MakeAcceptInput(Prism::SharedIoTransport Inbound,
        const std::shared_ptr<Prism::Foundation::GenerationUseState>& UseState)
        -> Prism::Contract::StreamAcceptInput
    {
        Prism::Contract::StreamAcceptInput Input{std::move(Inbound), {},
            std::make_shared<Prism::Memory::BytePool>(Prism::Memory::BytePoolOptions{.BlockCount = 8U})};
        Input.GenerationUseState = UseState;
        return Input;
    }

    /** @brief 完成认证并启动 AnyTLS 根会话，等待服务端下一次 frame 读。 */
    [[nodiscard]] auto PrepareShutdownScenario(const std::shared_ptr<ShutdownFixture>& State)
        -> Net::awaitable<void>
    {
        State->Result.SetupStage = "MemoryPair";
        auto [ClientRaw, ServerRaw] = Prism::MakeMemoryPair(co_await Net::this_coro::executor);
        State->Client = std::make_shared<Prism::MemStream>(std::move(ClientRaw));
        auto RawServer = std::make_shared<Prism::MemStream>(std::move(ServerRaw));
        State->Server = std::make_shared<ReadProbeTransmission>(std::move(RawServer));

        std::string Auth;
        State->Result.SetupStage = "BuildAuthFrame";
        if (Prism::Anytls::BuildAuthFrame("shutdown-secret", 0U, Auth) != Prism::Error::None)
        {
            co_return;
        }
        State->Result.SetupStage = "WriteAuthFrame";
        if (!co_await WriteAll(State->Client, std::as_bytes(std::span(Auth))))
            co_return;

        State->UseState = std::make_shared<Prism::Foundation::GenerationUseState>();
        Prism::Anytls::Ingress Factory(
            {.Configuration = {"shutdown-secret"}, .Streams = {.Egress = std::make_shared<IdleEgress>()}});
        State->Result.SetupStage = "FactoryAccept";
        auto Accepted = co_await Factory.Accept(MakeAcceptInput(State->Server, State->UseState));
        if (!Accepted)
        {
            State->Result.SetupFailure = Accepted.error();
            co_return;
        }
        State->Owner = Accepted->Mux()->Session;
        State->Activity = State->Owner->Activity();
        State->Result.SetupStage = "TransportDomain";
        const auto Domain =
            Prism::Runtime::TransportDomain::Create(State->Activity->Executor(), State->Activity);
        if (!Domain)
        {
            State->Result.SetupFailure = Domain.error();
            co_return;
        }
        Prism::Contract::MuxRootRequest Request;
        Request.Lease = std::move(Accepted->AccountLease);
        Request.GenerationUseState = State->UseState;
        State->Result.SetupStage = "StoreMux";
        auto Stored = State->ActiveTransports.StoreMux(State->Owner, *Domain);
        if (!Stored)
        {
            State->Result.SetupFailure = Stored.error();
            co_return;
        }
        State->Result.SetupSucceeded = true;
        State->Result.SetupStage = "RootRun";
        auto RunOwner = std::move(*Stored);
        const auto RunExecutor = RunOwner->Activity()->Executor();
        auto Run = RunOwner->Run(std::move(Request));
        Net::co_spawn(RunExecutor, std::move(Run),
            [State, RunOwner = std::move(RunOwner)](std::exception_ptr Error, Outcome Result) mutable
            {
                (void)RunOwner;
                State->RootException = std::move(Error);
                State->RootOutcome = std::move(Result);
                State->Result.RootCompleted = true;
                (void)State->RootCompleted.try_send(boost::system::error_code{});
            });

        co_await State->Server->WaitForPendingRead();
        constexpr std::string_view SettingsText{"v=2\nclient=shutdown-test\n"};
        const auto SettingsBytes = std::as_bytes(std::span(SettingsText));
        auto Settings = Prism::Anytls::Encode({Prism::Anytls::Command::Settings, 0U,
            std::vector<std::byte>(SettingsBytes.begin(), SettingsBytes.end())});
        if (!co_await WriteAll(State->Client, Settings))
        {
            const auto Finalized = co_await State->ActiveTransports.Finalize();
            State->Result.ActiveTransportsFinalized = static_cast<bool>(Finalized);
            if (!Finalized)
                State->Result.ActiveTransportsFailure = Finalized.error();
            co_return;
        }
        State->Result.ServerSettingsReceived = co_await ReadCommand(State->Client) ==
            static_cast<std::uint8_t>(Prism::Anytls::Command::ServerSettings);
        if (!State->Result.ServerSettingsReceived)
        {
            const auto Finalized = co_await State->ActiveTransports.Finalize();
            State->Result.ActiveTransportsFinalized = static_cast<bool>(Finalized);
            if (!Finalized)
                State->Result.ActiveTransportsFailure = Finalized.error();
            co_return;
        }
        co_await State->Server->WaitForPendingRead();
        State->Result.NextFrameReadPending = true;
        co_return;
    }

    /** @brief 在下一次 frame 读挂起时触发 owner stop 或连接取消并排空资源。 */
    [[nodiscard]] auto FinishShutdownScenario(const std::shared_ptr<ShutdownFixture>& State,
        const bool StopOwner, const bool TimeoutPendingRead = false)
        -> Net::awaitable<void>
    {
        if (StopOwner)
        {
            const auto Finalized = co_await State->ActiveTransports.Finalize();
            State->Result.ActiveTransportsFinalized = static_cast<bool>(Finalized);
            if (!Finalized)
                State->Result.ActiveTransportsFailure = Finalized.error();
        }
        else
        {
            if (TimeoutPendingRead)
            {
                State->Result.CancelAccepted = State->Server->TimeoutPendingRead();
            }
            else
            {
                State->Result.CancelAccepted = static_cast<bool>(State->Server->Cancel());
            }
            co_await State->RootCompleted.async_receive(Net::use_awaitable);
            const auto Finalized = co_await State->ActiveTransports.Finalize();
            State->Result.ActiveTransportsFinalized = static_cast<bool>(Finalized);
            if (!Finalized)
                State->Result.ActiveTransportsFailure = Finalized.error();
        }
        if (StopOwner)
            co_await State->RootCompleted.async_receive(Net::use_awaitable);

        State->Result.RootSucceeded = static_cast<bool>(State->RootOutcome);
        if (!State->RootOutcome)
            State->Result.RootFailure = State->RootOutcome.error();
        State->Result.RootRetired = State->Owner->IsRetired();
        State->Result.RootException = State->RootException;
        State->Result.ServerCloseForwarded = State->Server->CloseForwarded();
        const auto ChildActivity = State->Server->ChildActivity();
        ChildActivity->Seal();
        const auto ChildDrain = co_await ChildActivity->Drain();
        State->Result.ChildActivityDrained = static_cast<bool>(ChildDrain);
        State->Result.ChildActivityRetired = ChildActivity->IsRetired();
        if (!ChildDrain)
            State->Result.ChildActivityFailure = ChildDrain.error();
        const auto ServerActivity = State->Server->Activity();
        ServerActivity->Seal();
        const auto ServerDrain = co_await ServerActivity->Drain();
        State->Result.ServerActivityDrained = static_cast<bool>(ServerDrain);
        State->Result.ServerActivityRetired = ServerActivity->IsRetired();
        if (!ServerDrain)
            State->Result.ServerActivityFailure = ServerDrain.error();
        State->Activity->Seal();
        const auto ActivityDrain = co_await State->Activity->Drain();
        State->Result.RootActivityDrained = static_cast<bool>(ActivityDrain);
        if (!ActivityDrain)
            State->Result.RootActivityFailure = ActivityDrain.error();
    }

    /** @brief 依次完成 AnyTLS 场景准备与选定的关闭路径。 */
    [[nodiscard]] auto RunShutdownScenario(const std::shared_ptr<ShutdownFixture>& State,
        const bool StopOwner, const bool TimeoutPendingRead = false)
        -> Net::awaitable<void>
    {
        co_await PrepareShutdownScenario(State);
        if (!State->Result.NextFrameReadPending)
            co_return;
        co_await FinishShutdownScenario(State, StopOwner, TimeoutPendingRead);
    }

    /** @brief 运行一次真实 AnyTLS owner 场景并收集根、Activity 与 ActTrans 回执。 */
    [[nodiscard]] auto ExecuteShutdownScenario(const bool StopOwner, const bool TimeoutPendingRead = false)
        -> ShutdownResult
    {
        Net::io_context Io;
        auto State = std::make_shared<ShutdownFixture>(Io.get_executor());
        Net::co_spawn(Io, RunShutdownScenario(State, StopOwner, TimeoutPendingRead),
            [State](std::exception_ptr Error) { State->Result.ScenarioException = std::move(Error); });
        Io.run();
        return State->Result;
    }
} // namespace

TEST(AnytlsSessionShutdown, OwnerCloseDrainsCanceledIdleFrameRead)
{
    const auto Result = ExecuteShutdownScenario(true);

    ASSERT_FALSE(Result.RootException);
    ASSERT_FALSE(Result.ScenarioException);
    ASSERT_TRUE(Result.SetupSucceeded)
        << "stage=" << Result.SetupStage << " code=" << static_cast<unsigned>(Result.SetupFailure.Code);
    ASSERT_TRUE(Result.ServerSettingsReceived);
    ASSERT_TRUE(Result.NextFrameReadPending);
    ASSERT_TRUE(Result.RootCompleted);
    EXPECT_TRUE(Result.RootSucceeded);
    EXPECT_TRUE(Result.RootFailure.Succeeded());
    EXPECT_TRUE(Result.RootRetired);
    EXPECT_TRUE(Result.RootActivityDrained);
    EXPECT_TRUE(Result.ServerActivityDrained);
    EXPECT_TRUE(Result.ServerActivityRetired);
    EXPECT_TRUE(Result.ServerCloseForwarded);
    EXPECT_TRUE(Result.ChildActivityDrained);
    EXPECT_TRUE(Result.ChildActivityRetired);
    EXPECT_TRUE(Result.ActiveTransportsFinalized);
}

TEST(AnytlsSessionShutdown, ExternalCancelWithoutOwnerStopRemainsFailure)
{
    const auto Result = ExecuteShutdownScenario(false);

    ASSERT_FALSE(Result.RootException);
    ASSERT_FALSE(Result.ScenarioException);
    ASSERT_TRUE(Result.SetupSucceeded)
        << "stage=" << Result.SetupStage << " code=" << static_cast<unsigned>(Result.SetupFailure.Code);
    ASSERT_TRUE(Result.ServerSettingsReceived);
    ASSERT_TRUE(Result.NextFrameReadPending);
    ASSERT_TRUE(Result.CancelAccepted);
    ASSERT_TRUE(Result.RootCompleted);
    EXPECT_FALSE(Result.RootSucceeded);
    EXPECT_EQ(Result.RootFailure.Code, Prism::Fault::Code::Canceled);
    EXPECT_TRUE(Result.RootRetired);
    EXPECT_TRUE(Result.RootActivityDrained);
    EXPECT_TRUE(Result.RootActivityFailure.Succeeded());
    EXPECT_TRUE(Result.ActiveTransportsFinalized);
    EXPECT_TRUE(Result.ActiveTransportsFailure.Succeeded());
    EXPECT_TRUE(Result.ServerCloseForwarded);
    EXPECT_TRUE(Result.ServerActivityRetired);
    EXPECT_TRUE(Result.ChildActivityRetired);
}

TEST(AnytlsSessionShutdown, TimedOutRunStillReleasesPhysicallyRetiredRoot)
{
    const auto Result = ExecuteShutdownScenario(false, true);

    ASSERT_FALSE(Result.RootException);
    ASSERT_FALSE(Result.ScenarioException);
    ASSERT_TRUE(Result.SetupSucceeded)
        << "stage=" << Result.SetupStage << " code=" << static_cast<unsigned>(Result.SetupFailure.Code);
    ASSERT_TRUE(Result.ServerSettingsReceived);
    ASSERT_TRUE(Result.NextFrameReadPending);
    ASSERT_TRUE(Result.CancelAccepted);
    ASSERT_TRUE(Result.RootCompleted);
    EXPECT_FALSE(Result.RootSucceeded);
    EXPECT_EQ(Result.RootFailure.Code, Prism::Fault::Code::Timeout);
    EXPECT_TRUE(Result.RootRetired);
    EXPECT_TRUE(Result.RootActivityDrained);
    EXPECT_TRUE(Result.RootActivityFailure.Succeeded());
    EXPECT_TRUE(Result.ActiveTransportsFinalized);
    EXPECT_TRUE(Result.ActiveTransportsFailure.Succeeded());
    EXPECT_TRUE(Result.ServerActivityRetired);
    EXPECT_TRUE(Result.ChildActivityRetired);
}
