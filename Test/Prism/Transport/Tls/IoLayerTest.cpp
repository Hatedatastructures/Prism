/**
 * @file IoLayerTest.cpp
 * @brief 真实 TLS 握手、密文预读、终态和双向装饰链回归。
 */
#include <Prism/Transport/Connector.hpp>
#include <Prism/Transport/IByteStream.hpp>
#include <Prism/Transport/Preview.hpp>
#include <Prism/Transport/RelaySession.hpp>
#include <Prism/Transport/Reliable.hpp>
#include <Prism/Transport/TlsStream.hpp>

#include <boost/asio.hpp>
#include <boost/asio/experimental/awaitable_operators.hpp>
#include <boost/asio/ssl/context.hpp>
#include <gtest/gtest.h>
#include <openssl/ssl.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <cstddef>
#include <exception>
#include <filesystem>
#include <iostream>
#include <memory>
#include <span>
#include <stdexcept>
#include <system_error>
#include <thread>
#include <utility>
#include <variant>
#include <vector>

#include "../Core/Resources.hpp"

namespace
{
    namespace Net = boost::asio;
    using Net::experimental::awaitable_operators::operator&&;

    constexpr auto ScenarioDeadline = std::chrono::seconds(10);
    constexpr std::size_t ClientHelloPrefixBytes = 6;
    constexpr std::size_t OuterPrefixBytes = 2;
    constexpr std::size_t TlsRecordHeaderBytes = 5;
    constexpr std::size_t DuplexRounds = 32;
    constexpr std::size_t BackpressureBytes = 64U * 1024U * 1024U;
    constexpr std::array SocketBytes{std::byte{'E'}, std::byte{'F'}};
    constexpr std::array WriteBytes{std::byte{'G'}, std::byte{'H'}};
    constexpr std::array ExpectedBytes{std::byte{'A'}, std::byte{'B'}, std::byte{'C'}, std::byte{'D'},
        std::byte{'E'}, std::byte{'F'}};

    enum class ScenarioKind
    {
        NestedPrefix,
        TerminalPrefix,
        OpaqueDecorator,
        DirectNestedPrefix,
        DirectNestedBackpressure,
        DirectOpaqueDecorator
    };

    struct SocketPair final
    {
        Net::ip::tcp::socket Server;
        Net::ip::tcp::socket Peer;
    };

    struct ScenarioResult final
    {
        std::array<std::byte, ExpectedBytes.size()> Data{};
        std::size_t Bytes{0};
        boost::system::error_code Error;
        boost::system::error_code StickyError;
        std::size_t StickyBytes{0};
        bool SocketBytesPreserved{false};
        std::size_t DecoratorReads{0};
        std::size_t DecoratorWrites{0};
        bool WrittenBytesMatch{false};
        bool TlsVerified{false};
        bool TimedOut{false};
        bool Completed{false};
        bool DirectLeaseProbed{false};
        bool DirectLeaseHeld{false};
        bool SocketBuffersConfigured{false};
        bool DirectIdleBeforeWrite{false};
        bool PendingWriteObserved{false};
        bool PendingWriteZeroBytes{false};
        bool BackpressureReleased{false};
        bool WriteCompletionObserved{false};
        bool WriteCanceled{false};
        bool DirectOperationReleased{false};
        bool CompletionTimedOut{false};
        bool Drained{false};
        std::size_t WriteCompletedBytes{0};
        boost::system::error_code WriteCompletionError;
        std::size_t RelayAcquisitions{0};
    };

    /** @brief 具备 relay 能力的不透明装饰器；TLS 直连白名单必须在探测前拒绝它。 */
    class ObservedDecorator final : public Prism::Transmission
    {
    public:
        explicit ObservedDecorator(Prism::SharedTransmission Inner)
            : Prism::Transmission(Inner->Executor()), Inner_(std::move(Inner))
        {
        }
        [[nodiscard]] auto NextLayer() noexcept -> Prism::Transmission* override
        {
            return Inner_.get();
        }
        [[nodiscard]] auto NextLayer() const noexcept -> const Prism::Transmission* override
        {
            return Inner_.get();
        }
        [[nodiscard]] auto Reads() const noexcept -> std::size_t
        {
            return Reads_;
        }
        [[nodiscard]] auto Writes() const noexcept -> std::size_t
        {
            return Writes_;
        }
        [[nodiscard]] auto RelayAcquisitions() const noexcept -> std::size_t
        {
            return RelayAcquisitions_;
        }
        [[nodiscard]] auto AcquireRelayStream() -> std::unique_ptr<Prism::Transport::IByteStream> override
        {
            ++RelayAcquisitions_;
            return Inner_->AcquireRelayStream();
        }

    protected:
        auto StartRead(std::span<std::byte> Buffer, Completion Handler) -> void override
        {
            ++Reads_;
            Inner_->ReadSome(Buffer, std::move(Handler));
        }
        auto StartWrite(std::span<const std::byte> Buffer, Completion Handler) -> void override
        {
            ++Writes_;
            Inner_->WriteSome(Buffer, std::move(Handler));
        }
        auto StartWriteShutdown(Completion Handler) -> void override
        {
            Inner_->WriteShutdown(std::move(Handler));
        }
        [[nodiscard]] auto OnClose() -> ControlResult override
        {
            return Inner_->Close();
        }
        [[nodiscard]] auto OnCancel() -> ControlResult override
        {
            return Inner_->Cancel();
        }

    private:
        Prism::SharedTransmission Inner_;
        std::size_t Reads_{0};
        std::size_t Writes_{0};
        std::size_t RelayAcquisitions_{0};
    };

    [[nodiscard]] auto ConnectLoopback(Net::any_io_executor Executor) -> SocketPair
    {
        Net::ip::tcp::acceptor Acceptor(Executor, {Net::ip::address_v4::loopback(), 0});
        Net::ip::tcp::socket Peer(Executor);
        Peer.connect(Acceptor.local_endpoint());
        return {Acceptor.accept(), std::move(Peer)};
    }

    [[nodiscard]] auto AddPreview(const Prism::SharedTransmission& Inner, Prism::Transport::PrefixInput Input)
        -> Prism::SharedTransmission
    {
        auto Result = Prism::Transport::PreviewTransport::Create(Inner, std::move(Input));
        if (!Result)
            throw std::runtime_error("TLS scenario could not allocate its preview");
        return std::move(*Result);
    }

    /** @brief 保留真实上下文、socket、TLS facade 和所有预读 owner 到关闭及 Drain 完成。 */
    class TlsFixture final
    {
    public:
        TlsFixture(Net::io_context& Context, ScenarioKind Kind, Net::any_io_executor Executor)
            : Context_(Context), Kind_(Kind), ServerContext_(Net::ssl::context::tls_server),
              PeerContext_(Net::ssl::context::tls_client), Deadline_(Context, ScenarioDeadline)
        {
            const auto Repository = std::filesystem::path{PRISM_TEST_REPO_ROOT};
            const auto Certificate = (Repository / "cert.pem").generic_string();
            ServerContext_.use_certificate_chain_file(Certificate);
            ServerContext_.use_private_key_file((Repository / "key.pem").generic_string(),
                Net::ssl::context::pem);
            PeerContext_.load_verify_file(Certificate);
            PeerContext_.set_verify_mode(Net::ssl::verify_peer);
            auto Pair = ConnectLoopback(std::move(Executor));
            ServerSocket_ = std::make_shared<Prism::Transport::Reliable>(std::move(Pair.Server));
            PeerSocket_ = std::make_shared<Prism::Transport::Reliable>(std::move(Pair.Peer));
            Peer_ = std::make_shared<Prism::Transport::TlsStream>(Prism::Transport::Connector(PeerSocket_),
                PeerContext_);
            if (SSL_set1_host(Peer_->native_handle(), "localhost") != 1)
                throw std::runtime_error("TLS scenario could not set hostname verification");
        }

        auto ArmDeadline(ScenarioResult& Result) -> void
        {
            Deadline_.async_wait(
                [Server = ServerSocket_, Peer = PeerSocket_, &Result](const boost::system::error_code& Error)
                {
                    if (Error)
                        return;
                    Result.TimedOut = true;
                    (void)Server->Cancel();
                    (void)Server->Close();
                    (void)Peer->Cancel();
                    (void)Peer->Close();
                });
        }

        auto Handshake(ScenarioResult& Result) -> Net::awaitable<void>
        {
            co_await (Peer_->async_handshake(Net::ssl::stream_base::client, Net::use_awaitable) &&
                HandshakeServer());
            Result.TlsVerified = SSL_get_verify_result(Peer_->native_handle()) == X509_V_OK;
        }

        auto ReadPayload(ScenarioResult& Result) -> Net::awaitable<void>
        {
            co_await Net::async_write(*Peer_, Net::buffer(ExpectedBytes), Net::use_awaitable);
            Result.Bytes = co_await Net::async_read(*Server_, Net::buffer(Result.Data),
                Net::redirect_error(Net::use_awaitable, Result.Error));
        }

        auto Duplex(ScenarioResult& Result) -> Net::awaitable<void>
        {
            co_await (ReadDuplex(Result) && WriteDuplex(Result));
            if (Observed_)
            {
                Result.DecoratorReads = Observed_->Reads();
                Result.DecoratorWrites = Observed_->Writes();
                Result.RelayAcquisitions = Observed_->RelayAcquisitions();
            }
        }

        auto ReadTerminal(ScenarioResult& Result) -> Net::awaitable<void>
        {
            co_await Net::async_write(*Peer_, Net::buffer(ExpectedBytes), Net::use_awaitable);
            auto Ciphertext = co_await CaptureRecord();
            const boost::system::error_code Reset = Net::error::connection_reset;
            Inner_ = AddPreview(ServerSocket_,
                {Ciphertext, Prism::Testing::MakeTransportBytes(),
                    Prism::Fault::FromNative(static_cast<std::error_code>(Reset))});
            Server_->next_layer() = Prism::Transport::Connector(Inner_);
            const auto Sentinel = co_await PeerSocket_->WriteExact(SocketBytes);
            if (Sentinel.Bytes != SocketBytes.size() || Sentinel.Failure.Failed())
                throw std::runtime_error("TLS scenario could not write its socket sentinel");
            Result.Bytes = co_await Server_->async_read_some(Net::buffer(Result.Data),
                Net::redirect_error(Net::use_awaitable, Result.Error));
            std::array<std::byte, 1> Extra{};
            Result.StickyBytes = co_await Server_->async_read_some(Net::buffer(Extra),
                Net::redirect_error(Net::use_awaitable, Result.StickyError));
            std::array<std::byte, SocketBytes.size()> Pending{};
            const auto Raw = co_await ServerSocket_->ReadExact(Pending);
            Result.SocketBytesPreserved =
                Raw.Bytes == Pending.size() && Raw.Failure.Succeeded() && Pending == SocketBytes;
        }

        auto ProbeDirectLease(ScenarioResult& Result) -> void
        {
            if (Kind_ != ScenarioKind::DirectNestedPrefix)
                return;
            Result.DirectLeaseProbed = true;
            Result.DirectLeaseHeld = !ServerSocket_->ReleaseSocket().has_value();
        }

        /** @brief 真实 TLS 写形成背压时，观察叶 token 与未完成写同时存在。 */
        auto BackpressuredWrite(ScenarioResult& Result) -> Net::awaitable<void>
        {
            struct WriteState final
            {
                std::vector<std::byte> Payload;
                boost::system::error_code Error;
                std::size_t Bytes{0};
                bool Completed{false};
            };

            auto State = std::make_shared<WriteState>();
            State->Payload.assign(BackpressureBytes, std::byte{0x5a});
            boost::system::error_code SendBufferError;
            boost::system::error_code ReceiveBufferError;
            ServerSocket_->NativeSocket().set_option(Net::socket_base::send_buffer_size(4096),
                SendBufferError);
            PeerSocket_->NativeSocket().set_option(Net::socket_base::receive_buffer_size(4096),
                ReceiveBufferError);
            Result.SocketBuffersConfigured = !SendBufferError && !ReceiveBufferError;

            Net::steady_timer CompletionGuard(Context_);
            CompletionGuard.expires_after(std::chrono::seconds(5));
            CompletionGuard.async_wait([this, &Result](const boost::system::error_code& Error)
                { OnBackpressureWatchdog(Result, Error); });

            Result.DirectIdleBeforeWrite = !ServerSocket_->HasActiveDirectOperation();
            Net::async_write(*Server_, Net::buffer(State->Payload),
                [State](const boost::system::error_code& Error, const std::size_t Bytes)
                {
                    State->Error = Error;
                    State->Bytes = Bytes;
                    State->Completed = true;
                });
            while (!State->Completed && !Result.TimedOut)
            {
                if (!State->Completed && ServerSocket_->HasActiveDirectOperation())
                {
                    Result.PendingWriteObserved = true;
                    Result.PendingWriteZeroBytes = State->Bytes == 0;
                    break;
                }
                co_await Net::post(Server_->get_executor(), Net::use_awaitable);
            }
            if (Result.PendingWriteObserved || Result.TimedOut)
            {
                const auto Cancel = ServerSocket_->Cancel();
                const auto PeerClose = PeerSocket_->Close();
                Result.BackpressureReleased = Cancel.has_value() || PeerClose.has_value();
            }
            while (!State->Completed || ServerSocket_->HasActiveDirectOperation())
                co_await Net::post(Server_->get_executor(), Net::use_awaitable);
            (void)CompletionGuard.cancel();

            Result.WriteCompletionObserved = State->Completed;
            Result.WriteCompletedBytes = State->Bytes;
            Result.WriteCompletionError = State->Error;
            Result.WriteCanceled = State->Completed && Result.PendingWriteZeroBytes &&
                (static_cast<bool>(State->Error) || State->Bytes < BackpressureBytes);
            Result.DirectOperationReleased = !ServerSocket_->HasActiveDirectOperation();
        }

        auto Close(ScenarioResult& Result) -> Net::awaitable<void>
        {
            for (const auto& Carrier : {Outer_, Inner_, Prism::SharedTransmission(Observed_),
                     Prism::SharedTransmission(ServerSocket_), Prism::SharedTransmission(PeerSocket_)})
                if (Carrier)
                    Prism::Testing::ExpectFixtureCloseReceipt(co_await Prism::Testing::CloseFixture(Carrier));
            if (Server_)
            {
                const auto Drained = co_await Server_->Activity()->Drain();
                EXPECT_TRUE(Drained.has_value());
                Result.Drained = Drained.has_value();
            }
            const auto PeerDrained = co_await Peer_->Activity()->Drain();
            EXPECT_TRUE(PeerDrained.has_value());
            Result.Drained = Result.Drained && PeerDrained.has_value();
            Deadline_.cancel();
        }

    private:
        auto OnBackpressureWatchdog(ScenarioResult& Result, const boost::system::error_code& Error) -> void
        {
            if (Error)
                return;
            Result.CompletionTimedOut = true;
            (void)ServerSocket_->Cancel();
            (void)ServerSocket_->Close();
            (void)PeerSocket_->Close();
            Context_.stop();
        }

        auto HandshakeServer() -> Net::awaitable<void>
        {
            Prism::SharedTransmission Carrier = ServerSocket_;
            if (Kind_ == ScenarioKind::NestedPrefix || Kind_ == ScenarioKind::DirectNestedPrefix ||
                Kind_ == ScenarioKind::DirectNestedBackpressure)
            {
                std::array<std::byte, ClientHelloPrefixBytes> Prefix{};
                const auto Read = co_await ServerSocket_->ReadExact(Prefix);
                if (Read.Bytes != Prefix.size() || Read.Failure.Failed())
                    throw std::runtime_error("TLS scenario could not pre-read ClientHello");
                const auto Bytes = Prism::Testing::MakeTransportBytes();
                Inner_ = AddPreview(ServerSocket_, {std::span(Prefix).subspan(OuterPrefixBytes), Bytes, {}});
                Outer_ = AddPreview(Inner_, {std::span(Prefix).first(OuterPrefixBytes), Bytes, {}});
                Carrier = Outer_;
            }
            if (Kind_ == ScenarioKind::OpaqueDecorator || Kind_ == ScenarioKind::DirectOpaqueDecorator)
            {
                Observed_ = std::make_shared<ObservedDecorator>(ServerSocket_);
                Carrier = Observed_;
            }
            Server_ = std::make_shared<Prism::Transport::TlsStream>(
                Prism::Transport::Connector(std::move(Carrier)), ServerContext_);
            co_await Server_->async_handshake(Net::ssl::stream_base::server, Net::use_awaitable);
        }

        auto CaptureRecord() -> Net::awaitable<std::vector<std::byte>>
        {
            std::array<std::byte, TlsRecordHeaderBytes> Header{};
            const auto HeaderRead = co_await ServerSocket_->ReadExact(Header);
            if (HeaderRead.Bytes != Header.size() || HeaderRead.Failure.Failed())
                throw std::runtime_error("TLS scenario could not read its record header");
            const auto Length =
                (std::to_integer<std::size_t>(Header[3]) << 8U) | std::to_integer<std::size_t>(Header[4]);
            std::vector<std::byte> Ciphertext(Header.size() + Length);
            std::copy(Header.begin(), Header.end(), Ciphertext.begin());
            const auto Payload =
                co_await ServerSocket_->ReadExact(std::span(Ciphertext).subspan(Header.size()));
            if (Payload.Bytes != Length || Payload.Failure.Failed())
                throw std::runtime_error("TLS scenario could not read its complete ciphertext");
            co_return Ciphertext;
        }

        auto ReadDuplex(ScenarioResult& Result) -> Net::awaitable<void>
        {
            for (std::size_t Round = 0; Round < DuplexRounds; ++Round)
            {
                co_await ReadPayload(Result);
                if (Result.Error || Result.Data != ExpectedBytes)
                    throw std::runtime_error("TLS scenario changed its inbound plaintext");
            }
        }

        auto WriteDuplex(ScenarioResult& Result) -> Net::awaitable<void>
        {
            Result.WrittenBytesMatch = true;
            for (std::size_t Round = 0; Round < DuplexRounds; ++Round)
            {
                const auto Written =
                    co_await Net::async_write(*Server_, Net::buffer(WriteBytes), Net::use_awaitable);
                std::array<std::byte, WriteBytes.size()> Received{};
                co_await Net::async_read(*Peer_, Net::buffer(Received), Net::use_awaitable);
                if (Written != WriteBytes.size() || Received != WriteBytes)
                    Result.WrittenBytesMatch = false;
            }
        }

        Net::io_context& Context_;
        ScenarioKind Kind_;
        Net::ssl::context ServerContext_;
        Net::ssl::context PeerContext_;
        std::shared_ptr<Prism::Transport::Reliable> ServerSocket_;
        std::shared_ptr<Prism::Transport::Reliable> PeerSocket_;
        Prism::SharedTransmission Inner_;
        Prism::SharedTransmission Outer_;
        std::shared_ptr<ObservedDecorator> Observed_;
        std::shared_ptr<Prism::Transport::TlsStream> Server_;
        std::shared_ptr<Prism::Transport::TlsStream> Peer_;
        Net::steady_timer Deadline_;
    };

    struct ScenarioRun final
    {
        ScenarioKind Kind;
        ScenarioResult& Result;
        Net::io_context& Context;
        Net::any_io_executor Executor;
    };

    auto ReadScenario(ScenarioRun Run) -> Net::awaitable<void>
    {
        TlsFixture Fixture(Run.Context, Run.Kind, Run.Executor);
        Fixture.ArmDeadline(Run.Result);
        std::exception_ptr BusinessFailure;
        try
        {
            co_await Fixture.Handshake(Run.Result);
            if (Run.Kind == ScenarioKind::TerminalPrefix)
                co_await Fixture.ReadTerminal(Run.Result);
            else if (Run.Kind == ScenarioKind::OpaqueDecorator ||
                Run.Kind == ScenarioKind::DirectOpaqueDecorator)
                co_await Fixture.Duplex(Run.Result);
            else if (Run.Kind == ScenarioKind::DirectNestedPrefix)
                co_await Fixture.Duplex(Run.Result);
            else if (Run.Kind == ScenarioKind::DirectNestedBackpressure)
            {
                co_await Fixture.Duplex(Run.Result);
                for (std::size_t Turn = 0; Turn < 2; ++Turn)
                    co_await Net::post(Run.Executor, Net::use_awaitable);
                co_await Fixture.BackpressuredWrite(Run.Result);
            }
            else
                co_await Fixture.ReadPayload(Run.Result);
        }
        catch (...)
        {
            BusinessFailure = std::current_exception();
        }
        Fixture.ProbeDirectLease(Run.Result);
        co_await Fixture.Close(Run.Result);
        if (BusinessFailure)
            std::rethrow_exception(BusinessFailure);
        Run.Result.Completed = true;
    }

    [[nodiscard]] auto RunScenario(ScenarioKind Kind) -> ScenarioResult
    {
        Net::io_context Context;
        ScenarioResult Result;
        std::exception_ptr Exception;
        const bool Direct = Kind == ScenarioKind::DirectNestedPrefix ||
            Kind == ScenarioKind::DirectNestedBackpressure || Kind == ScenarioKind::DirectOpaqueDecorator;
        const Net::strand<Net::any_io_executor> DirectExecutor(Context.get_executor());
        Net::any_io_executor Executor =
            Direct ? Net::any_io_executor(DirectExecutor) : Net::any_io_executor(Context.get_executor());
        Net::co_spawn(Executor, ReadScenario({Kind, Result, Context, Executor}),
            [&Exception](std::exception_ptr Error) { Exception = std::move(Error); });
        std::thread Worker;
        if (Kind == ScenarioKind::OpaqueDecorator || Kind == ScenarioKind::DirectOpaqueDecorator)
            Worker = std::thread([&Context] { Context.run(); });
        Context.run();
        if (Worker.joinable())
            Worker.join();
        if (Exception)
            std::rethrow_exception(Exception);
        return Result;
    }

    struct DeferredCloseState final
    {
        std::shared_ptr<Prism::Transport::Reliable> Carrier;
        bool CloseAccepted{false};
        bool ClosePending{false};
        bool StillOpenWhileOperationHeld{false};
        bool ActiveBeforeSecondAcquire{false};
        bool SecondAcquireRejected{false};
        Prism::Fault::Failure FirstDispatchFailure;
        Prism::Fault::Failure DrainFailure;
        std::array<bool, 2> OpenSnapshots{};
        std::array<bool, 2> RetiredSnapshots{};
        std::size_t CloseCalls{0};
        std::size_t DrainCalls{0};
        std::size_t RetryLowerBound{0};
        bool TimedOut{false};
        std::exception_ptr Failure;
    };

    auto RunDeferredClose(std::shared_ptr<DeferredCloseState> State) -> Net::awaitable<void>
    {
        auto Operation = State->Carrier->AcquireDirectOperation();
        if (!Operation)
            throw std::runtime_error("direct-operation reservation was rejected");
        ++State->CloseCalls;
        const auto Closed = State->Carrier->Close();
        if (!Closed)
            throw std::runtime_error("direct-operation close was rejected");
        State->CloseAccepted = true;
        const auto Pending = co_await State->Carrier->AwaitCloseDispatch();
        if (!Pending)
            State->FirstDispatchFailure = Pending.error();
        State->ClosePending = !Pending && Pending.error().Code == Prism::Fault::Code::WouldBlock;
        State->StillOpenWhileOperationHeld = State->Carrier->IsOpen();
        State->ActiveBeforeSecondAcquire = State->Carrier->HasActiveDirectOperation();
        State->OpenSnapshots[0] = State->Carrier->IsOpen();
        State->RetiredSnapshots[0] = State->Carrier->Activity()->IsRetired();
        auto Second = State->Carrier->AcquireDirectOperation();
        State->SecondAcquireRejected = !Second;
        Second.reset();
        Operation.reset();
        ++State->DrainCalls;
        const auto Result = co_await State->Carrier->Activity()->Drain();
        if (!Result)
            State->DrainFailure = Result.error();
        State->RetryLowerBound = State->ClosePending && Result.has_value() ? 1U : 0U;
        State->OpenSnapshots[1] = State->Carrier->IsOpen();
        State->RetiredSnapshots[1] = State->Carrier->Activity()->IsRetired();
    }

    struct RelayOpenState final
    {
        std::shared_ptr<Prism::Transport::Reliable> Carrier;
        Net::any_io_executor Executor;
        bool Guarded{false};
        bool Rejected{false};
        bool StillOpen{false};
        bool OpenedAfterRelease{false};
        bool ReopenedFinished{false};
        bool Cleaned{false};
        std::exception_ptr Failure;
    };

    auto RunRejectedRelayOpen(std::shared_ptr<RelayOpenState> State) -> Net::awaitable<void>
    {
        auto Operation = State->Carrier->AcquireDirectOperation();
        if (!Operation)
            throw std::runtime_error("direct-operation reservation was rejected");

        Net::steady_timer Guard(State->Executor);
        Guard.expires_after(std::chrono::seconds(2));
        auto OpenTask = Prism::Transport::RelaySession::Open(State->Carrier, State->Executor);
        auto Race = co_await Net::experimental::awaitable_operators::operator||(std::move(OpenTask),
            Guard.async_wait(Net::use_awaitable));
        (void)Guard.cancel();
        if (Race.index() == 1U)
        {
            State->Guarded = true;
            Operation.reset();
            const auto Closed = State->Carrier->Close();
            EXPECT_TRUE(Closed.has_value()) << "carrier close after guard failed";
            if (Closed)
            {
                const auto Drained = co_await State->Carrier->Activity()->Drain();
                EXPECT_TRUE(Drained.has_value()) << "carrier drain after guard failed";
            }
            co_return;
        }

        auto Session = std::move(std::get<0>(Race));
        State->Rejected = !Session;
        State->StillOpen = State->Carrier->IsOpen();
        if (Session)
        {
            EXPECT_TRUE(Session->Finish().has_value()) << "unexpected session finish failed";
            Session.reset();
        }
        Operation.reset();
        auto Reopened = co_await Prism::Transport::RelaySession::Open(State->Carrier, State->Executor);
        State->OpenedAfterRelease = Reopened != nullptr;
        if (Reopened)
        {
            State->ReopenedFinished = Reopened->Finish().has_value();
            Reopened.reset();
        }
        const auto Closed = State->Carrier->Close();
        bool Delivered = false;
        if (Closed)
            Delivered = (co_await State->Carrier->AwaitCloseDispatch()).has_value();
        const auto Result = co_await State->Carrier->Activity()->Drain();
        State->Cleaned = State->ReopenedFinished && Closed.has_value() && Delivered && Result.has_value();
    }
} // namespace

TEST(TlsIoLayer, ReadsEveryNestedPreviewBeforeTheSocket)
{
    const auto Result = RunScenario(ScenarioKind::NestedPrefix);
    ASSERT_TRUE(Result.Completed);
    ASSERT_FALSE(Result.TimedOut);
    ASSERT_TRUE(Result.TlsVerified);
    EXPECT_FALSE(Result.Error) << Result.Error.message();
    EXPECT_EQ(Result.Bytes, ExpectedBytes.size());
    EXPECT_EQ(Result.Data, ExpectedBytes);
}

TEST(TlsIoLayer, PreservesLastPrefixBytesAndStickyTerminal)
{
    const auto Result = RunScenario(ScenarioKind::TerminalPrefix);
    ASSERT_TRUE(Result.Completed);
    ASSERT_FALSE(Result.TimedOut);
    ASSERT_TRUE(Result.TlsVerified);
    EXPECT_FALSE(Result.Error) << Result.Error.message();
    EXPECT_EQ(Result.Bytes, ExpectedBytes.size());
    EXPECT_EQ(Result.Data, ExpectedBytes);
    EXPECT_TRUE(Result.SocketBytesPreserved);
    EXPECT_EQ(Result.StickyBytes, 0U);
    EXPECT_EQ(Result.StickyError, Net::error::connection_reset);
}

TEST(TlsIoLayer, PreservesOpaqueDecoratorReadsAndWrites)
{
    const auto Result = RunScenario(ScenarioKind::OpaqueDecorator);
    ASSERT_TRUE(Result.Completed);
    ASSERT_FALSE(Result.TimedOut);
    ASSERT_TRUE(Result.TlsVerified);
    EXPECT_FALSE(Result.Error) << Result.Error.message();
    EXPECT_EQ(Result.Bytes, ExpectedBytes.size());
    EXPECT_EQ(Result.Data, ExpectedBytes);
    EXPECT_TRUE(Result.WrittenBytesMatch);
    EXPECT_GT(Result.DecoratorReads, 0U);
    EXPECT_GT(Result.DecoratorWrites, 0U);
    EXPECT_EQ(Result.RelayAcquisitions, 0U);
}

TEST(TlsIoLayer, HoldsOwningLeaseAcrossDirectNestedPreview)
{
    const auto Result = RunScenario(ScenarioKind::DirectNestedPrefix);
    ASSERT_TRUE(Result.Completed);
    ASSERT_FALSE(Result.TimedOut);
    ASSERT_TRUE(Result.TlsVerified);
    EXPECT_FALSE(Result.Error) << Result.Error.message();
    EXPECT_EQ(Result.Bytes, ExpectedBytes.size());
    EXPECT_EQ(Result.Data, ExpectedBytes);
    EXPECT_TRUE(Result.DirectLeaseProbed);
    EXPECT_TRUE(Result.DirectLeaseHeld);
    EXPECT_TRUE(Result.WrittenBytesMatch);
}

TEST(TlsIoLayer, RealTlsWriteHoldsLeafDirectOperationUntilCompletion)
{
    const auto Result = RunScenario(ScenarioKind::DirectNestedBackpressure);
    ASSERT_FALSE(Result.CompletionTimedOut);
    ASSERT_TRUE(Result.Completed);
    ASSERT_FALSE(Result.TimedOut);
    ASSERT_TRUE(Result.TlsVerified);
    ASSERT_TRUE(Result.WrittenBytesMatch);
    ASSERT_TRUE(Result.SocketBuffersConfigured);
    ASSERT_TRUE(Result.DirectIdleBeforeWrite);
    ASSERT_TRUE(Result.PendingWriteObserved);
    ASSERT_TRUE(Result.PendingWriteZeroBytes);
    ASSERT_TRUE(Result.BackpressureReleased);
    ASSERT_TRUE(Result.WriteCompletionObserved);
    ASSERT_TRUE(Result.WriteCanceled)
        << "error=" << Result.WriteCompletionError.message() << ", bytes=" << Result.WriteCompletedBytes;
    ASSERT_TRUE(Result.DirectOperationReleased);
    ASSERT_TRUE(Result.Drained);
}

TEST(TlsIoLayer, RejectsRelayCapableOpaqueDecoratorBeforeLease)
{
    const auto Result = RunScenario(ScenarioKind::DirectOpaqueDecorator);
    ASSERT_TRUE(Result.Completed);
    ASSERT_FALSE(Result.TimedOut);
    ASSERT_TRUE(Result.TlsVerified);
    EXPECT_FALSE(Result.Error) << Result.Error.message();
    EXPECT_EQ(Result.Bytes, ExpectedBytes.size());
    EXPECT_EQ(Result.Data, ExpectedBytes);
    EXPECT_TRUE(Result.WrittenBytesMatch);
    EXPECT_GT(Result.DecoratorReads, 0U);
    EXPECT_GT(Result.DecoratorWrites, 0U);
    EXPECT_EQ(Result.RelayAcquisitions, 0U);
}

TEST(TlsIoLayer, DefersLeafCloseUntilDirectOperationReturns)
{
    Net::io_context Context;
    auto Pair = ConnectLoopback(Context.get_executor());
    auto State = std::make_shared<DeferredCloseState>();
    State->Carrier = std::make_shared<Prism::Transport::Reliable>(std::move(Pair.Server));

    Net::steady_timer Watchdog(Context);
    Watchdog.expires_after(std::chrono::seconds(5));
    Watchdog.async_wait(
        [State, &Context](const boost::system::error_code& Error)
        {
            if (Error)
                return;
            State->TimedOut = true;
            (void)State->Carrier->Cancel();
            (void)State->Carrier->Close();
            Context.stop();
        });

    Net::co_spawn(Context, RunDeferredClose(State),
        [State, &Watchdog](std::exception_ptr Error)
        {
            State->Failure = std::move(Error);
            (void)Watchdog.cancel();
        });
    Context.run();
    std::cout << "[DeferredClose] first=" << State->FirstDispatchFailure.Succeeded()
              << " first.code=" << static_cast<int>(State->FirstDispatchFailure.Code)
              << " first.native=" << State->FirstDispatchFailure.Native.category().name() << ':'
              << State->FirstDispatchFailure.Native.value() << " drain=" << State->DrainFailure.Succeeded()
              << " drain.code=" << static_cast<int>(State->DrainFailure.Code)
              << " drain.native=" << State->DrainFailure.Native.category().name() << ':'
              << State->DrainFailure.Native.value() << " close.calls=" << State->CloseCalls
              << " retry.min=" << State->RetryLowerBound << " drain.calls=" << State->DrainCalls << " open=["
              << State->OpenSnapshots[0] << ',' << State->OpenSnapshots[1] << "] retired=["
              << State->RetiredSnapshots[0] << ',' << State->RetiredSnapshots[1] << ']' << std::endl;
    if (State->Failure)
        std::rethrow_exception(State->Failure);
    ASSERT_FALSE(State->TimedOut);
    EXPECT_TRUE(State->CloseAccepted);
    EXPECT_TRUE(State->ClosePending);
    EXPECT_TRUE(State->StillOpenWhileOperationHeld);
    EXPECT_TRUE(State->ActiveBeforeSecondAcquire);
    EXPECT_TRUE(State->SecondAcquireRejected);
    EXPECT_EQ(State->CloseCalls, 1U);
    EXPECT_EQ(State->DrainCalls, 1U);
    EXPECT_EQ(State->RetryLowerBound, 1U);
    EXPECT_FALSE(State->OpenSnapshots[1]);
    EXPECT_TRUE(State->DrainFailure.Succeeded());
    EXPECT_TRUE(State->RetiredSnapshots[1]);
}

/** @brief active direct token 必须让 RelaySession::Open 立即拒绝，而不是等待释放。 */
TEST(TlsIoLayer, RejectsRelayOpenWhileDirectOperationActive)
{
    Net::io_context Context;
    const Net::strand<Net::any_io_executor> Strand(Context.get_executor());
    auto Pair = ConnectLoopback(Strand);
    auto State = std::make_shared<RelayOpenState>();
    State->Carrier = std::make_shared<Prism::Transport::Reliable>(std::move(Pair.Server));
    State->Executor = Net::any_io_executor(Strand);
    Net::co_spawn(Strand, RunRejectedRelayOpen(State),
        [State](std::exception_ptr Error) { State->Failure = std::move(Error); });
    Context.run();
    if (State->Failure)
        std::rethrow_exception(State->Failure);
    EXPECT_FALSE(State->Guarded);
    EXPECT_TRUE(State->Rejected);
    EXPECT_TRUE(State->StillOpen);
    EXPECT_TRUE(State->OpenedAfterRelease);
    EXPECT_TRUE(State->ReopenedFinished);
    EXPECT_TRUE(State->Cleaned);
}
