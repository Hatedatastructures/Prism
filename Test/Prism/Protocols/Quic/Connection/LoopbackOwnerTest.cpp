/**
 * @file LoopbackOwnerTest.cpp
 * @brief 原生 QUIC 接收流与共享 socket 所有权测试。
 */
#include "../Core/LoopbackSupport.hpp"
#include "../Core/NativeDatagramSendTestAccess.hpp"
#include <TestSupport/Prism/Quic/StreamActivity.hpp>
#include <Prism/Protocols/Quic/QuicConnectionLifecycle.hpp>

namespace
{
    struct StopSendingRequest final
    {
        std::shared_ptr<Net::experimental::channel<void(boost::system::error_code)>> Started;
        Prism::Quic::SharedStreamProvider PeerStream;
        Net::any_io_executor Executor;
    };

    /** @brief 等写开始后延迟关闭 peer stream，触发对端 STOP_SENDING。 */
    auto StopSendingAfterWriteStarted(StopSendingRequest Request) -> Net::awaitable<bool>
    {
        boost::system::error_code StartError;
        co_await Request.Started->async_receive(
            Net::redirect_error(Net::use_awaitable, StartError));
        if (StartError) co_return false;
        Net::steady_timer Delay(Request.Executor);
        Delay.expires_after(std::chrono::milliseconds(10));
        co_await Delay.async_wait(Net::use_awaitable);
        Request.PeerStream->Close();
        co_return true;
    }

    /** @brief 返回指定 typed 半关闭失败的隔离 QUIC provider。 */
    class ShutdownFailureProvider final : public Prism::Quic::StreamProvider
    {
    public:
        ShutdownFailureProvider(
            Net::any_io_executor Executor,
            Prism::Fault::Failure Failure)
            : Executor_(std::move(Executor)), Failure_(std::move(Failure)),
              Activity_(std::make_shared<Prism::Testing::Quic::StreamProviderActivity>(Executor_))
        {
        }

        [[nodiscard]] auto Executor() const -> Net::any_io_executor override
        {
            return Executor_;
        }

        [[nodiscard]] auto Activity() const noexcept
            -> std::shared_ptr<Prism::Contract::CarrierActivity> override
        {
            return Activity_;
        }

        [[nodiscard]] auto Read(
            std::span<std::byte>,
            std::error_code &ErrorCode) -> Net::awaitable<std::size_t> override
        {
            const auto Operation = Activity_->BeginOperation();
            ErrorCode.clear();
            if (!Operation)
            {
                ErrorCode = std::make_error_code(std::errc::operation_canceled);
                co_return 0U;
            }
            co_return 0U;
        }

        [[nodiscard]] auto Write(
            std::span<const std::byte>,
            std::error_code &ErrorCode) -> Net::awaitable<std::size_t> override
        {
            const auto Operation = Activity_->BeginOperation();
            ErrorCode.clear();
            if (!Operation)
            {
                ErrorCode = std::make_error_code(std::errc::operation_canceled);
                co_return 0U;
            }
            co_return 0U;
        }

        [[nodiscard]] auto Close() -> Prism::Quic::StreamProvider::ControlResult override
        {
            Closed_ = true;
            Activity_->CompleteClose();
            return {};
        }

        [[nodiscard]] auto ShutdownWrite()
            -> Net::awaitable<ShutdownResult> override
        {
            const auto Operation = Activity_->BeginOperation();
            if (!Operation)
            {
                co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Canceled});
            }
            co_return std::unexpected(Failure_);
        }

        [[nodiscard]] auto WaitForWriteAcknowledgement()
            -> Net::awaitable<ShutdownResult> override
        {
            const auto Operation = Activity_->BeginOperation();
            if (!Operation)
            {
                co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Canceled});
            }
            co_return std::unexpected(Failure_);
        }

        [[nodiscard]] auto StreamId() const noexcept -> std::int64_t override
        {
            return 1;
        }

        [[nodiscard]] auto IsClosed() const noexcept -> bool override
        {
            return Closed_;
        }

    private:
        Net::any_io_executor Executor_;
        Prism::Fault::Failure Failure_;
        std::shared_ptr<Prism::Testing::Quic::StreamProviderActivity> Activity_;
        bool Closed_{false};
    };

    /** @brief 无协议子资源的 QUIC lifecycle probe，用于 executor 拒绝后重试关闭。 */
    class RetryCloseLifecycle final : public Prism::Protocols::QuicConnectionLifecycle
    {
    public:
        explicit RetryCloseLifecycle(Prism::Protocols::QuicConnectionPreparation Input)
            : QuicConnectionLifecycle(std::move(Input))
        {
        }

        [[nodiscard]] auto CloseCalls() const noexcept -> std::size_t
        {
            return CloseCalls_;
        }

    private:
        auto CloseProtocol() -> void override
        {
            ++CloseCalls_;
        }

        [[nodiscard]] auto DrainProtocol()
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>> override
        {
            co_return std::expected<void, Prism::Fault::Failure>{};
        }

        std::size_t CloseCalls_{0};
    };

    /** @brief 保留 typed 半关闭结果与异步异常。 */
    struct ShutdownWriteCompletion final
    {
        std::optional<Prism::Quic::StreamProvider::ShutdownResult> Result{};
        std::exception_ptr Exception{};
    };

    struct CreditWaitWriteCompletion final
    {
        std::size_t Bytes{0};
        std::error_code Error{};
    };

    /** @brief 驱动并取回 native stream 的 ShutdownWrite 回执。 */
    auto RunShutdownWrite(
        const Prism::Quic::SharedStreamProvider &Provider,
        Net::io_context &Context) -> ShutdownWriteCompletion
    {
        ShutdownWriteCompletion Completion;
        Net::co_spawn(
            Context, Provider->ShutdownWrite(),
            [&Completion](
                std::exception_ptr Error,
                Prism::Quic::StreamProvider::ShutdownResult Result)
            {
                Completion.Exception = std::move(Error);
                Completion.Result = std::move(Result);
            });
        Context.restart();
        Context.run();
        return Completion;
    }

    auto RunPeerResetRead(NativeLoopbackPeers &Peers) -> Net::awaitable<void>
    {
        Peers.Server->Start();
        Peers.Client->Start();
        const auto Handshake = co_await (
            Peers.Client->WaitHandshake() && Peers.Server->WaitHandshake());
        EXPECT_TRUE(std::get<0>(Handshake));
        EXPECT_TRUE(std::get<1>(Handshake));
        if (!std::get<0>(Handshake) || !std::get<1>(Handshake))
        {
            Peers.Client->Close();
            Peers.Server->Close();
            co_return;
        }
        auto OpenedClientStream = co_await Peers.Client->OpenBidirectionalStream();
        EXPECT_TRUE(OpenedClientStream);
        if (!OpenedClientStream)
        {
            Peers.Client->Close();
            Peers.Server->Close();
            co_return;
        }
        auto ClientStream = std::move(*OpenedClientStream);
        const std::array<std::byte, 1> Announcement{std::byte{0x5A}};
        std::error_code WriteError;
        EXPECT_EQ(co_await ClientStream->Write(Announcement, WriteError), Announcement.size());
        EXPECT_FALSE(WriteError);
        auto AcceptedServerStream = co_await Peers.Server->AcceptBidirectionalStream();
        EXPECT_TRUE(AcceptedServerStream);
        if (!AcceptedServerStream)
        {
            Peers.Client->Close();
            Peers.Server->Close();
            co_return;
        }
        auto ServerStream = std::move(*AcceptedServerStream);
        std::array<std::byte, 1> Buffer{};
        std::error_code ReadError;
        EXPECT_EQ(co_await ServerStream->Read(Buffer, ReadError), Announcement.size());
        EXPECT_FALSE(ReadError);
        EXPECT_EQ(Buffer, Announcement);
        EXPECT_TRUE(ClientStream->Close());
        ReadError.clear();
        const auto ReadCount = co_await ServerStream->Read(Buffer, ReadError);
        EXPECT_EQ(ReadCount, 0U);
        EXPECT_EQ(ReadError, std::make_error_code(std::errc::connection_reset));
        Peers.Client->Close();
        Peers.Server->Close();
        const auto [ClientDrain, ServerDrain] = co_await (
            Peers.Client->Drain() && Peers.Server->Drain());
        EXPECT_TRUE(ClientDrain);
        EXPECT_TRUE(ServerDrain);
        EXPECT_TRUE(Peers.Client->IsRetired());
        EXPECT_TRUE(Peers.Server->IsRetired());
    }

    auto RunCreditWaitStopSending(
        NativeLoopbackPeers &Peers,
        Net::io_context &Io) -> Net::awaitable<void>
    {
        Peers.Server->Start();
        Peers.Client->Start();
        const auto Handshake = co_await (
            Peers.Client->WaitHandshake() && Peers.Server->WaitHandshake());
        EXPECT_TRUE(std::get<0>(Handshake));
        EXPECT_TRUE(std::get<1>(Handshake));
        if (!std::get<0>(Handshake) || !std::get<1>(Handshake))
        {
            Peers.Client->Close();
            Peers.Server->Close();
            co_return;
        }
        auto OpenedStreams = co_await OpenAndAcceptBidirectionalStreams(Peers.Client, Peers.Server);
        EXPECT_TRUE(OpenedStreams);
        if (!OpenedStreams)
        {
            Peers.Client->Close();
            Peers.Server->Close();
            co_return;
        }
        auto [ClientStream, ServerStream] = std::move(*OpenedStreams);

        std::vector<std::byte> Message((1U << 20U) + 1U, std::byte{0x5A});
        auto Started = std::make_shared<Net::experimental::channel<void(boost::system::error_code)>>(
            Io.get_executor(), 1);
        auto Writer = [&]() -> Net::awaitable<std::pair<std::size_t, std::error_code>>
        {
            (void)Started->try_send(boost::system::error_code{});
            std::error_code WriteError;
            const auto Written = co_await ClientStream->Write(Message, WriteError);
            co_return std::pair{Written, WriteError};
        };
        const auto [WriteResult, StopCompleted] = co_await (
            Writer() && StopSendingAfterWriteStarted({Started, ServerStream, Io.get_executor()}));
        EXPECT_TRUE(StopCompleted);
        EXPECT_LT(WriteResult.first, Message.size());
        EXPECT_EQ(WriteResult.second, std::make_error_code(std::errc::broken_pipe));
        Peers.Client->Close();
        Peers.Server->Close();
    }

    auto RunStreamCreditWaitDoesNotBlockSibling(
        NativeLoopbackPeers &Peers,
        Net::io_context &Io) -> Net::awaitable<void>
    {
        Peers.Server->Start();
        Peers.Client->Start();
        const auto Handshake = co_await (
            Peers.Client->WaitHandshake() && Peers.Server->WaitHandshake());
        EXPECT_TRUE(std::get<0>(Handshake));
        EXPECT_TRUE(std::get<1>(Handshake));
        if (!std::get<0>(Handshake) || !std::get<1>(Handshake))
        {
            Peers.Client->Close();
            Peers.Server->Close();
            co_return;
        }

        auto First = co_await OpenAndAcceptBidirectionalStreams(Peers.Client, Peers.Server);
        auto Second = co_await OpenAndAcceptBidirectionalStreams(Peers.Client, Peers.Server);
        EXPECT_TRUE(First);
        EXPECT_TRUE(Second);
        if (!First || !Second)
        {
            Peers.Client->Close();
            Peers.Server->Close();
            co_return;
        }
        auto [FirstClient, FirstServer] = std::move(*First);
        auto [SecondClient, SecondServer] = std::move(*Second);

        using StartedChannel = Net::experimental::channel<void(boost::system::error_code)>;
        using CompletionChannel =
            Net::experimental::channel<void(boost::system::error_code, CreditWaitWriteCompletion)>;
        auto Started = std::make_shared<StartedChannel>(Io.get_executor(), 1);
        auto Completion = std::make_shared<CompletionChannel>(Io.get_executor(), 1);
        auto Payload = std::make_shared<std::vector<std::byte>>(128U * 1024U, std::byte{0x5A});
        Net::co_spawn(
            Io.get_executor(),
            [FirstClient, Payload, Started]() -> Net::awaitable<CreditWaitWriteCompletion>
            {
                (void)Started->try_send(boost::system::error_code{});
                CreditWaitWriteCompletion Result;
                try
                {
                    Result.Bytes = co_await FirstClient->Write(*Payload, Result.Error);
                }
                catch (...)
                {
                    Result.Error = std::make_error_code(std::errc::io_error);
                }
                co_return Result;
            },
            [Completion](
                std::exception_ptr Error, CreditWaitWriteCompletion Result)
            {
                if (Error)
                    Result.Error = std::make_error_code(std::errc::io_error);
                (void)Completion->try_send(boost::system::error_code{}, Result);
            });
        boost::system::error_code StartError;
        co_await Started->async_receive(Net::redirect_error(Net::use_awaitable, StartError));
        EXPECT_FALSE(StartError);
        co_await Net::post(Io.get_executor(), Net::use_awaitable);

        auto NativeDatagram = std::dynamic_pointer_cast<Prism::Quic::Detail::NativeDatagram>(
            Peers.Client->Datagram());
        auto ClientOwner = NativeDatagram
            ? Prism::Quic::Detail::NativeDatagramSendTestAccess::Owner(*NativeDatagram)
            : std::shared_ptr<Prism::Quic::Detail::NativeConnection>{};
        const bool FirstCompleted = Completion->ready();
        bool PermitAvailable =
            ClientOwner && Prism::Quic::Detail::NativeDatagramSendTestAccess::TakeWritePermit(*ClientOwner);
        const bool ReservationOpen = ClientOwner &&
            Prism::Quic::Detail::NativeDatagramSendTestAccess::HasOpenOutboundReservation(*ClientOwner);
        if (PermitAvailable)
        {
            EXPECT_TRUE(
                Prism::Quic::Detail::NativeDatagramSendTestAccess::ReturnWritePermit(*ClientOwner));
        }
        EXPECT_TRUE(ClientOwner);
        EXPECT_FALSE(FirstCompleted);
        EXPECT_TRUE(PermitAvailable);
        EXPECT_FALSE(ReservationOpen);

        if (ClientOwner && !FirstCompleted && PermitAvailable && !ReservationOpen)
        {
            const std::array<std::byte, 1> SiblingPayload{std::byte{0xA5}};
            std::error_code WriteError;
            EXPECT_EQ(co_await SecondClient->Write(SiblingPayload, WriteError), SiblingPayload.size());
            EXPECT_FALSE(WriteError);

            std::array<std::byte, 2> Received{};
            const auto Read = co_await ReadExactStream(SecondServer, Received);
            EXPECT_EQ(Read, Received.size());
            EXPECT_EQ(Received[0], std::byte{0x5A});
            EXPECT_EQ(Received[1], std::byte{0xA5});
        }

        CloseStreamForTest(FirstClient);
        CloseStreamForTest(FirstServer);
        CloseStreamForTest(SecondClient);
        CloseStreamForTest(SecondServer);
        Peers.Client->Close();
        Peers.Server->Close();
        boost::system::error_code CompletionError;
        (void)co_await Completion->async_receive(
            Net::redirect_error(Net::use_awaitable, CompletionError));
        const auto Drained = co_await (Peers.Client->Drain() && Peers.Server->Drain());
        EXPECT_TRUE(std::get<0>(Drained));
        EXPECT_TRUE(std::get<1>(Drained));
    }
    /** @brief 验证单流物理回执不等待仍活动的连接收发循环。 */
    auto RunStreamActivityRetiresWhileConnectionRemainsLive(
        NativeLoopbackPeers &Peers) -> Net::awaitable<void>
    {
        Peers.Server->Start();
        Peers.Client->Start();
        const auto Handshake = co_await (
            Peers.Client->WaitHandshake() && Peers.Server->WaitHandshake());
        EXPECT_TRUE(std::get<0>(Handshake));
        EXPECT_TRUE(std::get<1>(Handshake));
        if (!std::get<0>(Handshake) || !std::get<1>(Handshake))
        {
            Peers.Client->Close();
            Peers.Server->Close();
            co_return;
        }

        auto OpenedStreams = co_await OpenAndAcceptBidirectionalStreams(Peers.Client, Peers.Server);
        EXPECT_TRUE(OpenedStreams);
        if (!OpenedStreams)
        {
            Peers.Client->Close();
            Peers.Server->Close();
            co_return;
        }
        auto [ClientStream, ServerStream] = std::move(*OpenedStreams);
        const auto ClientAdapter = std::make_shared<Prism::Quic::StreamAdapter>(
            ClientStream->Executor(), ClientStream);
        const auto ClientActivity = ClientAdapter->Activity();
        const auto ServerActivity = ServerStream->Activity();
        EXPECT_TRUE(ClientActivity);
        EXPECT_TRUE(ServerActivity);
        if (!ClientActivity || !ServerActivity)
        {
            Peers.Client->Close();
            Peers.Server->Close();
            co_return;
        }

        const auto ClientClose = ClientAdapter->Close();
        EXPECT_TRUE(ClientClose);
        if (!ClientClose)
        {
            Peers.Client->Close();
            Peers.Server->Close();
            co_return;
        }
        const auto ServerClose = ServerStream->Close();
        EXPECT_TRUE(ServerClose);
        if (!ServerClose)
        {
            Peers.Client->Close();
            Peers.Server->Close();
            co_return;
        }
        const auto [ClientDrain, ServerDrain] = co_await (
            ClientActivity->Drain() && ServerActivity->Drain());
        EXPECT_TRUE(ClientDrain);
        EXPECT_TRUE(ServerDrain);
        EXPECT_TRUE(ClientActivity->IsRetired());
        EXPECT_TRUE(ServerActivity->IsRetired());
        EXPECT_FALSE(Peers.Client->Health().Closed);
        EXPECT_FALSE(Peers.Server->Health().Closed);
        if (!ClientDrain || !ServerDrain)
        {
            Peers.Client->Close();
            Peers.Server->Close();
            co_return;
        }

        auto OpenedNextStreams = co_await OpenAndAcceptBidirectionalStreams(Peers.Client, Peers.Server);
        EXPECT_TRUE(OpenedNextStreams);
        if (!OpenedNextStreams)
        {
            Peers.Client->Close();
            Peers.Server->Close();
            co_return;
        }
        auto [NextClientStream, NextServerStream] = std::move(*OpenedNextStreams);
        const auto NextClientClose = NextClientStream->Close();
        const auto NextServerClose = NextServerStream->Close();
        EXPECT_TRUE(NextClientClose);
        EXPECT_TRUE(NextServerClose);
        if (!NextClientClose || !NextServerClose)
        {
            Peers.Client->Close();
            Peers.Server->Close();
            co_return;
        }
        const auto [NextClientDrain, NextServerDrain] = co_await (
            NextClientStream->Activity()->Drain() &&
            NextServerStream->Activity()->Drain());
        EXPECT_TRUE(NextClientDrain);
        EXPECT_TRUE(NextServerDrain);

        Peers.Client->Close();
        Peers.Server->Close();
        const auto ServerDrainResult = co_await Peers.Server->Drain();
        EXPECT_TRUE(ServerDrainResult);
    }
}

TEST(NativeQuicLoopback, StreamAdapterPreservesTypedShutdownFailure)
{
    Net::io_context Ioc;
    const std::error_code NativeError(73, std::system_category());
    const Prism::Fault::Failure Failure{Prism::Fault::Code::IoError, NativeError};
    auto Provider = std::make_shared<ShutdownFailureProvider>(Ioc.get_executor(), Failure);
    auto Adapter = std::make_shared<Prism::Quic::StreamAdapter>(Ioc.get_executor(), Provider);
    std::optional<Prism::Transmission::ControlResult> Result;
    std::exception_ptr Exception;

    Net::co_spawn(
        Ioc, Adapter->WriteShutdown(),
        [&Result, &Exception](
            std::exception_ptr Error,
            Prism::Transmission::ControlResult Value)
        {
            Exception = std::move(Error);
            Result = std::move(Value);
        });
    Ioc.run();

    ASSERT_TRUE(Result.has_value());
    EXPECT_FALSE(Exception);
    ASSERT_FALSE(*Result);
    EXPECT_EQ(Result->error().Code, Failure.Code);
    EXPECT_EQ(Result->error().Native, NativeError);
    EXPECT_FALSE(Provider->IsClosed());
    Ioc.restart();
    EXPECT_TRUE(Adapter->Close());
    EXPECT_GT(Ioc.run(), 0U);
    EXPECT_TRUE(Provider->IsClosed());
}

TEST(NativeQuicLoopback, DatagramCancelPinsConnectionUntilQueuedOwnerUnwinds)
{
    auto Context = Prism::Executor::ContextOwner::Create();
    std::weak_ptr<Prism::Executor::ContextOwner> WeakContext = Context;
    auto Socket = std::make_shared<Net::ip::udp::socket>(Context->Io);
    Prism::Quic::ClientOptions Options;
    Options.Executor = Context->Io.get_executor();
    Options.Socket = Socket;
    auto Native = std::make_shared<Prism::Quic::Detail::NativeConnection>(Options);
    auto Datagram = Native->DatagramProvider();
    ASSERT_TRUE(Datagram);

    Datagram->Cancel();
    Native.reset();
    Datagram.reset();
    Options.Socket.reset();
    Options.Executor = {};
    Socket.reset();
    Context.reset();
    auto RetainedContext = WeakContext.lock();
    ASSERT_TRUE(RetainedContext);
    EXPECT_GT(RetainedContext->Io.run(), 0U);
    RetainedContext.reset();
    EXPECT_TRUE(WeakContext.expired());
}

TEST(NativeQuicLoopback, ShutdownAwaitablePinsProviderBeforeFirstSchedule)
{
    auto Context = Prism::Executor::ContextOwner::Create();
    std::weak_ptr<Prism::Executor::ContextOwner> WeakContext = Context;
    auto Socket = std::make_shared<Net::ip::udp::socket>(Context->Io);
    Prism::Quic::ClientOptions Options;
    Options.Executor = Context->Io.get_executor();
    Options.Socket = Socket;
    auto Native = std::make_shared<Prism::Quic::Detail::NativeConnection>(Options);
    auto State = std::make_shared<Prism::Quic::Detail::StreamState>(Options.Executor, 7);
    auto Provider = std::make_shared<Prism::Quic::Detail::NativeStream>(Native, State);
    auto Shutdown = Provider->ShutdownWrite();

    Native.reset();
    Provider.reset();
    State.reset();
    Options.Socket.reset();
    Options.Executor = {};
    Socket.reset();
    Context.reset();
    auto RetainedContext = WeakContext.lock();
    ASSERT_TRUE(RetainedContext);

    std::optional<Prism::Quic::StreamProvider::ShutdownResult> Result;
    std::exception_ptr Exception;
    Net::co_spawn(
        RetainedContext->Io, std::move(Shutdown),
        [&Result, &Exception](
            std::exception_ptr Error,
            Prism::Quic::StreamProvider::ShutdownResult Value)
        {
            Exception = std::move(Error);
            Result = std::move(Value);
        });
    RetainedContext->Io.run();

    ASSERT_TRUE(Result.has_value());
    EXPECT_FALSE(Exception);
    EXPECT_FALSE(*Result);
    RetainedContext.reset();
    EXPECT_TRUE(WeakContext.expired());
}
TEST(NativeQuicLoopback, LifecycleCloseRequestRetriesAfterExecutorRestart)
{
    auto Context = Prism::Executor::ContextOwner::Create();
    Prism::Protocols::QuicConnectionPreparation Preparation;
    Preparation.Listener.Executor = Context->Io.get_executor();
    auto Lifecycle = std::make_shared<RetryCloseLifecycle>(std::move(Preparation));

    Context->Io.stop();
    const auto Rejected = Lifecycle->RequestClose();
    ASSERT_FALSE(Rejected);
    EXPECT_EQ(Rejected.error().Code, Prism::Fault::Code::Blocked);
    EXPECT_EQ(Lifecycle->CloseCalls(), 0U);

    Context->Io.restart();
    const auto Retried = Lifecycle->RequestClose();
    ASSERT_TRUE(Retried);
    EXPECT_TRUE(Lifecycle->RequestClose());

    std::optional<std::expected<void, Prism::Fault::Failure>> DrainResult;
    std::exception_ptr Exception;
    Net::co_spawn(
        Context->Io, Lifecycle->Drain(),
        [&DrainResult, &Exception](
            std::exception_ptr Error,
            std::expected<void, Prism::Fault::Failure> Result)
        {
            Exception = std::move(Error);
            DrainResult = std::move(Result);
        });
    Context->Io.run();

    ASSERT_TRUE(DrainResult.has_value());
    EXPECT_FALSE(Exception);
    EXPECT_TRUE(*DrainResult);
    EXPECT_EQ(Lifecycle->CloseCalls(), 1U);
}

TEST(NativeQuicLoopback, PeerResetUnblocksReadWithoutFakingFin)
{
    Net::io_context Io;
    NativeLoopbackPeers Peers(Io);
    const auto ClosePeers = [&Peers]
    {
        Peers.Client->Close();
        Peers.Server->Close();
    };
    RunLoopback(Io, RunPeerResetRead(Peers),
        LoopbackLifecycle{ClosePeers, ClosePeers, std::chrono::seconds(5)});
}

TEST(NativeQuicLoopback, StreamActivityRetiresBeforeConnectionLoop)
{
    Net::io_context Io;
    NativeLoopbackPeers Peers(Io);
    const auto ClosePeers = [&Peers]
    {
        Peers.Client->Close();
        Peers.Server->Close();
    };
    RunLoopback(Io, RunStreamActivityRetiresWhileConnectionRemainsLive(Peers),
        LoopbackLifecycle{ClosePeers, ClosePeers, std::chrono::seconds(5)});
}
TEST(NativeQuicLoopback, PeerStopSendingWakesCreditBlockedWrite)
{
    Net::io_context Io;
    NativeLoopbackPeers Peers(Io);
    const auto ClosePeers = [&Peers]
    {
        Peers.Client->Close();
        Peers.Server->Close();
    };
    RunLoopback(Io, RunCreditWaitStopSending(Peers, Io),
        LoopbackLifecycle{ClosePeers, ClosePeers, std::chrono::seconds(5)});
}

TEST(NativeQuicLoopback, StreamCreditWaitDoesNotBlockSiblingStream)
{
    Net::io_context Io;
    NativeLoopbackPeers Peers(Io);
    const auto ClosePeers = [&Peers]
    {
        Peers.Client->Close();
        Peers.Server->Close();
    };
    RunLoopback(Io, RunStreamCreditWaitDoesNotBlockSibling(Peers, Io),
        LoopbackLifecycle{ClosePeers, ClosePeers, std::chrono::seconds(5)});
}

TEST(NativeQuicLoopback, BareAcceptedStreamRetainsChannelExecutorAfterNativeRelease)
    {
        auto Context=Prism::Executor::ContextOwner::Create();
        std::weak_ptr<Prism::Executor::ContextOwner> WeakContext=Context;
        Prism::Quic::SharedStreamProvider Survivor;
        {
            NativeLoopbackPeers Peers(Context->Io);
            RunLoopback(Context->Io,RetainAcceptedStream(Peers,Survivor),
                LoopbackLifecycle{
                    [&Peers]{Peers.Client->Close();Peers.Server->Close();},
                    [] {}, std::chrono::seconds(5)});
        }
        ASSERT_TRUE(Survivor);
        EXPECT_TRUE(Survivor->IsClosed());
        ASSERT_GT(Context.use_count(), 1);

        const Prism::Fault::Failure ExpectedFailure{
            Prism::Fault::Code::Canceled};
        Survivor->Close();
        const auto FirstShutdown = RunShutdownWrite(Survivor, Context->Io);
        ASSERT_TRUE(FirstShutdown.Result.has_value());
        EXPECT_FALSE(FirstShutdown.Exception);
        ASSERT_FALSE(*FirstShutdown.Result);
        EXPECT_EQ(FirstShutdown.Result->error().Code, ExpectedFailure.Code);
        EXPECT_EQ(FirstShutdown.Result->error().Native, ExpectedFailure.Native);
        Context->Io.restart();
        EXPECT_EQ(Context->Io.run(), 0U);

        Context.reset();
        EXPECT_FALSE(WeakContext.expired());
        Survivor->Close();
        auto RetainedContext = WeakContext.lock();
        ASSERT_TRUE(RetainedContext);
        const auto FinalShutdown = RunShutdownWrite(Survivor, RetainedContext->Io);
        ASSERT_TRUE(FinalShutdown.Result.has_value());
        EXPECT_FALSE(FinalShutdown.Exception);
        ASSERT_FALSE(*FinalShutdown.Result);
        EXPECT_EQ(FinalShutdown.Result->error().Code, ExpectedFailure.Code);
        EXPECT_EQ(FinalShutdown.Result->error().Native, ExpectedFailure.Native);
        RetainedContext.reset();
        Survivor.reset();
        EXPECT_TRUE(WeakContext.expired());
    }

    TEST(NativeQuicLoopback, SharedSocketSecondServerCannotCloseFirstSocket)
    {
        Net::io_context Ioc;
        auto ServerTls=std::make_shared<Ssl::context>(Ssl::context::tlsv13_server);
        auto ServerSocket = std::make_shared<Net::ip::udp::socket>(
            Ioc, Net::ip::udp::endpoint(Net::ip::address_v4::loopback(), 0));

        Prism::Quic::ServerOptions Options{};
        Options.Executor = Ioc.get_executor();
        Options.Socket = ServerSocket;
        Options.TlsContext = ServerTls;
        Options.Sender = Prism::Testing::Quic::MakeSender(ServerSocket);
        auto First = std::make_shared<Prism::Quic::Server>(Options);
        auto Second = std::make_shared<Prism::Quic::Server>(Options);

        RunLoopback(
            Ioc,
            [&]() -> Net::awaitable<void>
            {
                First->Start();
                Second->Start();
                Second->Close();
                EXPECT_TRUE(ServerSocket->is_open());
                First->Close();
                co_return;
            },
            LoopbackLifecycle{
            [First, Second]()
            {
                First->Close();
                Second->Close();
            }, [] {}, std::chrono::seconds(5)});
    }

