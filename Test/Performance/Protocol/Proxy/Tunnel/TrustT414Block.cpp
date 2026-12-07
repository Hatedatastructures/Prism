/** @file TrustT414Block.cpp @brief TrustTunnel H2 submit block 真实 TCP 基准。 */
#include <Prism/Network/Relay.hpp>
#include <Prism/Network/Transport/Relay/BufferPool.hpp>

#include <boost/asio/co_spawn.hpp>
#include <boost/asio/detached.hpp>
#include <boost/asio/experimental/awaitable_operators.hpp>
#include <boost/asio/post.hpp>
#include <boost/asio/steady_timer.hpp>

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <exception>
#include <expected>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <system_error>
#include <TestSupport/Fixtures/Stream/MemStream.hpp>
#include <utility>
#include <vector>

#include "../../../../Prism/Protocols/Proxy/TrustTunnel/Auth/DgramHelp.hpp"
#include "TrustT414Util.hpp"

namespace
{
    using Net::experimental::awaitable_operators::operator&&;
    using Net::experimental::awaitable_operators::operator||;
    using Prism::Testing::T414SubmitBlockPerf::ProcessPeakPrivateBytes;
    using Prism::Testing::T414SubmitBlockPerf::ProcessSample;
    using Prism::Testing::T414SubmitBlockPerf::SampleProcess;
    using Prism::Testing::T414SubmitBlockPerf::WaitForRunnerGate;

    constexpr std::size_t PayloadBytes = 64U * 1024U * 1024U;
    constexpr std::size_t BufferBytes = 64U * 1024U;
    constexpr std::uint64_t HashOffset = 1469598103934665603ULL;
    constexpr std::uint64_t HashPrime = 1099511628211ULL;

    /** @brief 累计直连中继的获取、读写和半关闭计数及错误。 */
    struct DirectCounters final
    {
        std::atomic<std::size_t> Attempts{0};
        std::atomic<std::size_t> Acquired{0};
        std::atomic<std::size_t> ReadCalls{0};
        std::atomic<std::size_t> ReadBytes{0};
        std::atomic<int> ReadFailureCode{0};
        std::atomic<int> ReadFailureNative{0};
        std::atomic<std::size_t> WriteCalls{0};
        std::atomic<std::size_t> WriteBytes{0};
        std::atomic<int> WriteFailureCode{0};
        std::atomic<int> WriteFailureNative{0};
        std::atomic<std::size_t> ShutdownCalls{0};
        std::atomic<std::size_t> ShutdownSucceeded{0};
        std::atomic<int> ShutdownFailureCode{0};
        std::atomic<int> ShutdownFailureNative{0};
    };

    /** @brief 包装中继字节流并记录读写和半关闭观测。 */
    class ObservedRelayStream final : public Prism::Transport::ByteStream
    {
    public:
        ObservedRelayStream(std::unique_ptr<Prism::Transport::ByteStream> Inner,
            std::shared_ptr<DirectCounters> Counters)
            : Inner_(std::move(Inner)), Counters_(std::move(Counters))
        {
        }

        [[nodiscard]] auto ReadSome(const std::span<std::byte> Buffer)
            -> Net::awaitable<Prism::IoResult> override
        {
            const auto Result = co_await Inner_->ReadSome(Buffer);
            ++Counters_->ReadCalls;
            Counters_->ReadBytes += Result.Bytes;
            if (Result.Failure.Failed())
            {
                Counters_->ReadFailureCode = static_cast<int>(Result.Failure.Code);
                Counters_->ReadFailureNative = Result.Failure.Native.value();
            }
            co_return Result;
        }

        [[nodiscard]] auto WriteSome(const std::span<const std::byte> Buffer)
            -> Net::awaitable<Prism::IoResult> override
        {
            const auto Result = co_await Inner_->WriteSome(Buffer);
            ++Counters_->WriteCalls;
            Counters_->WriteBytes += Result.Bytes;
            if (Result.Failure.Failed())
            {
                Counters_->WriteFailureCode = static_cast<int>(Result.Failure.Code);
                Counters_->WriteFailureNative = Result.Failure.Native.value();
            }
            co_return Result;
        }

        [[nodiscard]] auto ShutdownWrite()
            -> Net::awaitable<ControlResult> override
        {
            const auto Result = co_await Inner_->ShutdownWrite();
            ++Counters_->ShutdownCalls;
            if (Result)
            {
                ++Counters_->ShutdownSucceeded;
            }
            else
            {
                Counters_->ShutdownFailureCode = static_cast<int>(Result.error().Code);
                Counters_->ShutdownFailureNative = Result.error().Native.value();
            }
            co_return Result;
        }

        [[nodiscard]] auto Executor() const
            -> Net::any_io_executor override
        {
            return Inner_->Executor();
        }

    private:
        std::unique_ptr<Prism::Transport::ByteStream> Inner_;
        std::shared_ptr<DirectCounters> Counters_;
    };

    /** @brief 包装载体并在获取字节流时安装中继观测。 */
    class ObservedTransmission final : public Prism::IoTransport
    {
    public:
        ObservedTransmission(Prism::SharedIoTransport Inner, std::shared_ptr<DirectCounters> Counters)
            : Prism::IoTransport(Inner->Executor()), Inner_(std::move(Inner)), Counters_(std::move(Counters))
        {
        }

        [[nodiscard]] auto Executor() const
            -> ExecutorType override
        {
            return Inner_->Executor();
        }

        [[nodiscard]] auto Activity() const noexcept
            -> std::shared_ptr<Prism::Contract::TransportAction> override
        {
            return Inner_->Activity();
        }

        [[nodiscard]] auto AcquireRelayStream()
            -> std::unique_ptr<Prism::Transport::ByteStream> override
        {
            ++Counters_->Attempts;
            auto Stream = Inner_->AcquireRelayStream();
            if (Stream)
            {
                ++Counters_->Acquired;
                return std::make_unique<ObservedRelayStream>(std::move(Stream), Counters_);
            }
            return Stream;
        }

        auto SetTimeout(const std::chrono::milliseconds Timeout)
            -> void override
        {
            Inner_->SetTimeout(Timeout);
        }

        [[nodiscard]] auto IsOpen() const
            -> bool override
        {
            return Inner_->IsOpen();
        }

    private:
        auto StartRead(std::span<std::byte> Buffer, Completion Handler)
            -> void override
        {
            Inner_->ReadSome(Buffer, std::move(Handler));
        }

        auto StartWrite(std::span<const std::byte> Buffer, Completion Handler)
            -> void override
        {
            Inner_->WriteSome(Buffer, std::move(Handler));
        }

        auto StartWriteShutdown(Completion Handler)
            -> void override
        {
            Inner_->WriteShutdown(std::move(Handler));
        }

        [[nodiscard]] auto OnClose()
            -> ControlResult override
        {
            return Inner_->Close();
        }

        [[nodiscard]] auto OnCancel()
            -> ControlResult override
        {
            return Inner_->Cancel();
        }

        Prism::SharedIoTransport Inner_;
        std::shared_ptr<DirectCounters> Counters_;
    };

    /** @brief 持有 TrustTunnel 性能客户端的 TLS、会话、载体和失败状态。 */
    struct PerfClient final
    {
        Prism::Fault::Failure Failure;
        std::shared_ptr<Ssl::context> Tls;
        std::shared_ptr<Trusttunnel::Detail::Http2ClientState> State;
        Prism::SharedIoTransport Transport;
    };

    /** @brief 保存客户端载荷写入的状态、字节数和错误。 */
    struct ClientWriteResult final
    {
        bool Success{false};
        std::size_t Bytes{0};
        Prism::Fault::Failure Failure;
    };

    /** @brief 保存客户端回显读取、载荷校验和 EOF 结果。 */
    struct ClientReadResult final
    {
        bool PayloadSucceeded{false};
        bool EofSucceeded{false};
        bool PatternMismatch{false};
        std::size_t Bytes{0};
        Prism::Fault::Failure Failure;
        Prism::Fault::Failure EofFailure;
    };

    /** @brief 保存回显目标的传输、半关闭和错误结果。 */
    struct EchoTargetResult final
    {
        bool Success{false};
        std::size_t Bytes{0};
        Prism::Fault::Failure ReadFailure;
        Prism::Fault::Failure WriteFailure;
        Prism::Fault::Failure ShutdownFailure;
    };

    [[nodiscard]] auto HashBytes(std::uint64_t Value, const std::span<const std::byte> Bytes) noexcept
        -> std::uint64_t
    {
        for (const auto Byte : Bytes)
        {
            Value ^= static_cast<std::uint8_t>(Byte);
            Value *= HashPrime;
        }
        return Value;
    }

    auto FillPattern(const std::span<std::byte> Bytes) noexcept
        -> void
    {
        for (std::size_t Index = 0; Index < Bytes.size(); ++Index)
            Bytes[Index] = static_cast<std::byte>((Index * 131U + 17U) & 0xFFU);
    }

    auto WriteClientPayload(const Prism::SharedIoTransport& Transport)
        -> Net::awaitable<ClientWriteResult>
    {
        std::vector<std::byte> Buffer(BufferBytes);
        FillPattern(Buffer);
        ClientWriteResult Result;
        while (Result.Bytes < PayloadBytes)
        {
            const auto Size = (std::min)(Buffer.size(), PayloadBytes - Result.Bytes);
            const auto Written =
                co_await Transport->WriteExact(std::span<const std::byte>(Buffer).first(Size));
            if (Written.Failure.Failed() || Written.Bytes != Size)
            {
                Result.Failure = Written.Failure;
                co_return Result;
            }
            Result.Bytes += Size;
        }
        Result.Success = true;
        co_return Result;
    }

    auto ReadClientEcho(const Prism::SharedIoTransport& Transport)
        -> Net::awaitable<ClientReadResult>
    {
        std::vector<std::byte> Buffer(BufferBytes);
        std::vector<std::byte> Expected(BufferBytes);
        FillPattern(Expected);
        ClientReadResult Result;
        while (Result.Bytes < PayloadBytes)
        {
            const auto Size = (std::min)(Buffer.size(), PayloadBytes - Result.Bytes);
            const auto Read = co_await Transport->ReadExact(std::span<std::byte>(Buffer).first(Size));
            if (Read.Failure.Failed() || Read.Bytes != Size)
            {
                Result.Failure = Read.Failure;
                co_return Result;
            }
            if (std::memcmp(Buffer.data(), Expected.data(), Size) != 0)
            {
                Result.PatternMismatch = true;
                co_return Result;
            }
            Result.Bytes += Size;
        }
        Result.PayloadSucceeded = true;
        co_return Result;
    }

    auto EchoTarget(const std::shared_ptr<Prism::MemStream>& Stream, std::shared_ptr<std::uint64_t> Hash)
        -> Net::awaitable<EchoTargetResult>
    {
        std::vector<std::byte> Buffer(BufferBytes);
        EchoTargetResult Result;
        auto CurrentHash = HashOffset;
        while (Result.Bytes < PayloadBytes)
        {
            const auto Read = co_await Stream->ReadSome(Buffer);
            Result.ReadFailure = Read.Failure;
            if (Read.Failure.Failed() || Read.Bytes == 0U || Read.Bytes > PayloadBytes - Result.Bytes)
                co_return Result;
            CurrentHash = HashBytes(CurrentHash, std::span<const std::byte>(Buffer).first(Read.Bytes));
            const auto Written =
                co_await Stream->WriteExact(std::span<const std::byte>(Buffer).first(Read.Bytes));
            Result.WriteFailure = Written.Failure;
            if (Written.Failure.Failed() || Written.Bytes != Read.Bytes)
                co_return Result;
            Result.Bytes += Read.Bytes;
            *Hash = CurrentHash;
        }
        const auto Shutdown = co_await Stream->WriteShutdown();
        if (!Shutdown)
        {
            Result.ShutdownFailure = Shutdown.error();
            co_return Result;
        }
        Result.Success = true;
        co_return Result;
    }

    /** @brief 持有 TrustTunnel 性能场景的服务端、客户端及完成状态。 */
    struct PerfFixture final
    {
        Net::io_context IoContext;
        Tcp::acceptor Acceptor;
        Ssl::context ServerTls;
        AuthFixture Auth;
        Trusttunnel::SharedWireAuthBinding Binding;
        Trusttunnel::IngressFac Factory;
        std::shared_ptr<Net::experimental::channel<void(boost::system::error_code)>> Done;
        std::shared_ptr<Net::experimental::channel<void(boost::system::error_code)>> RelayDone;
        std::shared_ptr<DirectCounters> Direct;
        std::exception_ptr ServerException;
        std::exception_ptr ClientException;
        std::chrono::duration<double> WallTime{};
        std::array<std::size_t, 2> RelayTotal{};
        std::array<Prism::Fault::Failure, 2> RelayDirectionFailure{};
        std::uint64_t TargetHash{0};
        std::size_t TargetBytes{0};
        Prism::Fault::Failure RelayFailure;
        Prism::Fault::Failure ClientSetupFailure;
        Prism::Fault::Failure ClientCloseFailure;
        Prism::Fault::Failure ClientDrainFailure;
        Prism::Fault::Failure RelayWaitFailure;
        ClientWriteResult ClientWrite;
        ClientReadResult ClientRead;
        EchoTargetResult EchoResult;
        ProcessSample ProcessBefore;
        ProcessSample ProcessAfter;
        bool RelaySucceeded{false};
        bool RelayDataComplete{false};
        bool ClientCorrect{false};
        bool ClientClosed{false};
        bool ClientDrained{false};
        bool TimedOut{false};
        bool MainCompleted{false};
        bool TlsReady{false};
        int Completed{0};

        PerfFixture()
            : Acceptor(IoContext, Tcp::endpoint(Tcp::v4(), 0)), ServerTls(Ssl::context::tlsv13_server),
              Auth(MakeAuthFixture(Prism::AccountId{4201}, "perf-user:perf-password")),
              Binding(Trusttunnel::MakeWireAuthBinding(
                  Trusttunnel::ServerConfig{"perf-user", "perf-password"}, Auth.Authenticator)),
              Factory(Trusttunnel::IngressOptions{Binding}),
              Done(std::make_shared<Net::experimental::channel<void(boost::system::error_code)>>(
                  IoContext.get_executor(), 1)),
              RelayDone(std::make_shared<Net::experimental::channel<void(boost::system::error_code)>>(
                  IoContext.get_executor(), 1)),
              Direct(std::make_shared<DirectCounters>()), TlsReady(LoadSelfSigned(ServerTls))
        {
            if (TlsReady)
                SSL_CTX_set_alpn_select_cb(ServerTls.native_handle(), SelectH2, nullptr);
        }

        [[nodiscard]] auto Port() const
            -> std::uint16_t
        {
            return Acceptor.local_endpoint().port();
        }

        auto AcceptRaw()
            -> Net::awaitable<Prism::SharedIoTransport>
        {
            boost::system::error_code Error;
            auto Socket = co_await Acceptor.async_accept(Net::redirect_error(Net::use_awaitable, Error));
            if (Error)
                co_return Prism::SharedIoTransport{};
            co_return std::make_shared<Prism::Transport::Reliable>(std::move(Socket));
        }

        auto RelayToTarget(Prism::SharedIoTransport Inbound, const std::shared_ptr<Prism::MemStream>& Target,
            const std::shared_ptr<Prism::MemStream>& EchoEndpoint)
            -> Net::awaitable<void>
        {
            auto Observed = std::make_shared<ObservedTransmission>(std::move(Inbound), Direct);
            auto Bytes = std::make_shared<Prism::Memory::BytePool>();
            auto Buffers = std::make_shared<Prism::Transport::BufferPool>(Bytes, Observed->Executor());
            auto Hash = std::make_shared<std::uint64_t>();
            const auto [Relay, EchoValue] = co_await (
                Prism::Network::Relay::Run(Prism::Network::Relay::Request{.Inbound = std::move(Observed),
                    .Outbound = Target,
                    .BufferSize = BufferBytes,
                    .IdleTimeout = std::chrono::seconds(5),
                    .Observation = {},
                    .Bytes = Bytes,
                    .FirstTransfer = {},
                    .RelayBuffers = Buffers}) &&
                EchoTarget(EchoEndpoint, Hash));
            RelayTotal = Relay.Total;
            RelaySucceeded = Relay.Failure.Succeeded() || Relay.Failure.Code == Prism::Fault::Code::Eof;
            RelayDataComplete = RelaySucceeded ||
                (Relay.Failure.Code == Prism::Fault::Code::WouldBlock && Relay.Total[0] == PayloadBytes &&
                    Relay.Total[1] == PayloadBytes);
            RelayFailure = Relay.Failure;
            RelayDirectionFailure = Relay.DirectionFailure;
            EchoResult = EchoValue;
            TargetHash = *Hash;
            TargetBytes = RelayTotal[0];
        }

        auto RunServer()
            -> Net::awaitable<void>
        {
            auto Raw = co_await AcceptRaw();
            if (!Raw)
                co_return;
            auto Accepted = co_await Trusttunnel::AcceptHttp2(
                Trusttunnel::Http2AcceptRequest{std::move(Raw), ServerTls, Binding});
            if (!Accepted)
                co_return;
            auto Outcome = co_await Factory.Accept(
                Prism::Contract::StreamAcceptInput{.Inbound = std::move(Accepted->Transport),
                    .Metadata = {},
                    .Bytes = std::make_shared<Prism::Memory::BytePool>()});
            if (!Outcome)
                co_return;
            auto Plane = std::move(*Outcome);
            auto* Stream = Plane.Stream();
            if (!Stream || !Stream->Transport)
                co_return;
            auto Pair = Prism::MakeMemoryPair(IoContext.get_executor());
            auto TargetRelay = std::make_shared<Prism::MemStream>(std::move(Pair.first));
            auto TargetEcho = std::make_shared<Prism::MemStream>(std::move(Pair.second));
            auto Inbound = Stream->Transport;
            co_await RelayToTarget(std::move(Inbound), TargetRelay, TargetEcho);
            (void)RelayDone->try_send(boost::system::error_code{});
        }

        auto OpenClient()
            -> Net::awaitable<PerfClient>
        {
            PerfClient Result;
            Tcp::socket Socket(co_await Net::this_coro::executor);
            boost::system::error_code ConnectError;
            co_await Socket.async_connect(Tcp::endpoint(Net::ip::address_v4::loopback(), Port()),
                Net::redirect_error(Net::use_awaitable, ConnectError));
            if (ConnectError)
            {
                Result.Failure = Prism::Fault::FromNative(static_cast<std::error_code>(ConnectError));
                co_return Result;
            }
            auto Raw = std::make_shared<Prism::Transport::Reliable>(std::move(Socket));
            Result.Tls = std::make_shared<Ssl::context>(Ssl::context::tlsv13_client);
            Result.Tls->set_verify_mode(Ssl::verify_none);
            auto Prepared = co_await Prism::Contract::InboundAdmission::Prepare(Raw);
            if (!Prepared)
            {
                Result.Failure = Prepared.error();
                co_return Result;
            }
            auto Admission = std::move(*Prepared);
            auto Stream = co_await Trusttunnel::Detail::ConnectHttp2Tls(
                Trusttunnel::Detail::Http2TlsClientRequest{.Raw = std::move(Raw),
                    .SslContext = *Result.Tls,
                    .ServerName = "example.com"},
                Admission);
            if (!Stream)
            {
                Result.Failure = Stream.error();
                co_return Result;
            }
            auto Encrypted = std::make_shared<Prism::Transport::Encrypted>(std::move(*Stream));
            auto Endpoint = co_await Prism::Transport::Encrypted::Activate(Encrypted);
            if (!Endpoint)
            {
                Result.Failure = co_await Admission.Retire(Endpoint.error());
                co_return Result;
            }
            Result.State = Trusttunnel::Detail::MakeHttp2ClientState(Encrypted, std::move(*Endpoint));
            const auto Tracked = Admission.Track(std::static_pointer_cast<Prism::IoTransport>(Encrypted));
            if (!Tracked)
            {
                Result.Failure = co_await Admission.Retire(Tracked.error());
                co_return Result;
            }
            const auto Driver = Trusttunnel::Detail::StartHttp2ClientDriver(Result.State);
            if (Driver.Failed())
            {
                Result.Failure =
                    co_await Trusttunnel::Detail::RetireHttp2ClientFactory(Admission, Result.State, Driver);
                co_return Result;
            }
            Result.State->Session->SendSettings();
            const auto StreamResult = Result.State->Session->OpenStream(
                {{":method", "CONNECT"}, {":authority", "example.com:443"},
                    {"proxy-authorization", Trusttunnel::BasicAuth("perf-user", "perf-password")}},
                false);
            if (!StreamResult || *StreamResult < 0)
            {
                Prism::Fault::Failure StreamFailure;
                if (StreamResult)
                {
                    StreamFailure = Prism::Fault::Failure{Prism::Fault::Code::ProtocolError};
                }
                else
                {
                    StreamFailure = StreamResult.error();
                }
                Result.Failure = co_await Admission.Retire(StreamFailure);
                co_return Result;
            }
            Result.State->Transport->BindStream(*StreamResult);
            const auto Flushed = co_await Trusttunnel::Detail::FlushHttp2ClientFrames(Result.State);
            if (!Flushed)
            {
                Result.Failure = co_await Admission.Retire(Flushed.error());
                co_return Result;
            }
            boost::system::error_code ResponseError;
            const auto Response = co_await Result.State->Response->async_receive(
                Net::redirect_error(Net::use_awaitable, ResponseError));
            if (ResponseError || !Response)
            {
                if (ResponseError)
                {
                    Result.Failure = Prism::Fault::FromNative(static_cast<std::error_code>(ResponseError));
                }
                else
                {
                    Result.Failure = Response.error();
                }
                Result.Failure = co_await Admission.Retire(Result.Failure);
                co_return Result;
            }
            Admission.Release();
            Result.Transport = Result.State->Transport;
            Result.Transport->SetTimeout(std::chrono::seconds(30));
            co_return Result;
        }

        auto RunClient()
            -> Net::awaitable<void>
        {
            auto Client = co_await OpenClient();
            if (Client.Failure.Failed() || !Client.Transport || !Client.State)
            {
                ClientSetupFailure = Client.Failure;
                co_return;
            }
            ProcessBefore = SampleProcess();
            // 墙钟只覆盖并发负载写入与回显读取，关闭和排空在计时后进行。
            const auto Start = std::chrono::steady_clock::now();
            const auto [WriteResult, ReadResult] =
                co_await (WriteClientPayload(Client.Transport) && ReadClientEcho(Client.Transport));
            const auto End = std::chrono::steady_clock::now();
            ProcessAfter = SampleProcess();
            WallTime = End - Start;
            ClientWrite = WriteResult;
            ClientRead = ReadResult;
            const auto Shutdown = co_await Client.Transport->WriteShutdown();
            if (!Shutdown)
            {
                ClientWrite.Success = false;
                ClientWrite.Failure = Shutdown.error();
            }
            std::array<std::byte, 1> EndByte{};
            const auto Eof = co_await Client.Transport->ReadSome(EndByte);
            ClientRead.EofFailure = Eof.Failure;
            ClientRead.EofSucceeded =
                Eof.Bytes == 0U && (Eof.Failure.Succeeded() || Eof.Failure.Code == Prism::Fault::Code::Eof);
            boost::system::error_code RelayWaitError;
            co_await RelayDone->async_receive(Net::redirect_error(Net::use_awaitable, RelayWaitError));
            if (RelayWaitError)
                RelayWaitFailure = Prism::Fault::FromNative(static_cast<std::error_code>(RelayWaitError));
            ClientCorrect = ClientWrite.Success && ClientRead.PayloadSucceeded && ClientRead.EofSucceeded &&
                RelayWaitFailure.Succeeded();
            const auto Closed = Client.State->Close();
            if (!Closed)
            {
                ClientCorrect = false;
                ClientCloseFailure = Closed.error();
            }
            ClientClosed = static_cast<bool>(Closed);
            const auto Drained = co_await Client.State->Drain();
            if (!Drained)
            {
                ClientCorrect = false;
                ClientDrainFailure = Drained.error();
            }
            ClientDrained = static_cast<bool>(Drained) && Client.State->IsRetired();
            if (!ClientDrained)
                ClientCorrect = false;
        }

        auto Watchdog()
            -> Net::awaitable<void>
        {
            Net::steady_timer Timer(co_await Net::this_coro::executor);
            Timer.expires_after(std::chrono::seconds(60));
            boost::system::error_code DoneError;
            boost::system::error_code TimerError;
            auto DoneWait = Done->async_receive(Net::redirect_error(Net::use_awaitable, DoneError));
            auto TimerWait = Timer.async_wait(Net::redirect_error(Net::use_awaitable, TimerError));
            const auto Result = co_await (std::move(DoneWait) || std::move(TimerWait));
            if (Result.index() == 0 && !DoneError)
            {
                MainCompleted = true;
                IoContext.stop();
            }
            else if (Result.index() == 1 && !TimerError)
            {
                TimedOut = true;
                Acceptor.close();
                IoContext.stop();
            }
        }

        auto Complete()
            -> void
        {
            if (++Completed == 2)
                (void)Done->try_send(boost::system::error_code{});
        }
    };

    /** @brief 交付客户端或服务端协程结果；借用的夹具须保持至完成回调返回。 */
    struct Completion final
    {
        PerfFixture* Fixture;
        bool Server{false};

        auto operator()(std::exception_ptr Error) const
            -> void
        {
            if (Server)
                Fixture->ServerException = std::move(Error);
            else
                Fixture->ClientException = std::move(Error);
            Fixture->Complete();
        }
    };

    TEST(TrusttunnelSubmitBlockPerf, RealTcpBulk)
    {
        PerfFixture Fixture;
        ASSERT_TRUE(WaitForRunnerGate());
        ASSERT_TRUE(Fixture.TlsReady);
        ASSERT_TRUE(Fixture.Auth.Directory);
        const auto ListenPort = Fixture.Port();
        Net::co_spawn(Fixture.IoContext, Fixture.RunServer(), Completion{&Fixture, true});
        Net::co_spawn(Fixture.IoContext, Fixture.RunClient(), Completion{&Fixture, false});
        Net::co_spawn(Fixture.IoContext, Fixture.Watchdog(), Net::detached);
        Fixture.IoContext.run();
        Fixture.Acceptor.close();
        if (Fixture.ServerException)
            std::rethrow_exception(Fixture.ServerException);
        if (Fixture.ClientException)
            std::rethrow_exception(Fixture.ClientException);

        const auto Seconds = Fixture.WallTime.count();
        const auto MiB = static_cast<double>(PayloadBytes) / (1024.0 * 1024.0);
        double MiBPerSecond = 0.0;
        if (Seconds > 0.0)
        {
            MiBPerSecond = MiB / Seconds;
        }
        std::uint64_t ProcessUser = 0U;
        if (Fixture.ProcessAfter.User100ns >= Fixture.ProcessBefore.User100ns)
        {
            ProcessUser = Fixture.ProcessAfter.User100ns - Fixture.ProcessBefore.User100ns;
        }
        std::uint64_t ProcessKernel = 0U;
        if (Fixture.ProcessAfter.Kernel100ns >= Fixture.ProcessBefore.Kernel100ns)
        {
            ProcessKernel = Fixture.ProcessAfter.Kernel100ns - Fixture.ProcessBefore.Kernel100ns;
        }
        const auto GiB = static_cast<double>(PayloadBytes) / (1024.0 * 1024.0 * 1024.0);
        const auto ProcessCpuSecondsPerGiB = static_cast<double>(ProcessUser + ProcessKernel) * 1e-7 / GiB;
        const auto* Arm = std::getenv("PRISM_T414_ARM");
        if (!Arm)
        {
            Arm = "unset";
        }
        const auto PeakPrivateBytes = ProcessPeakPrivateBytes();
        std::printf("T414_PERF arm=%s bytes=%zu wall_s=%.9f mib_s=%.6f "
                    "process_user_100ns=%llu process_kernel_100ns=%llu "
                    "process_cpu_seconds_per_gib=%.6f process_sample_available=%d "
                    "peak_private_bytes=%llu listen_port=%u direct_attempts=%zu "
                    "direct_acquired=%zu direct_read_calls=%zu direct_read_bytes=%zu "
                    "direct_read_failure=%d:%d direct_write_calls=%zu direct_write_bytes=%zu "
                    "direct_write_failure=%d:%d direct_shutdown_calls=%zu direct_shutdown_ok=%zu "
                    "direct_shutdown_failure=%d:%d relay_total=%zu,%zu relay_ok=%d "
                    "relay_data_complete=%d echo_ok=%d client_ok=%d "
                    "timeout=%d main_completed=%d relay_failure=%d:%d relay_dir0_failure=%d:%d "
                    "relay_dir1_failure=%d:%d client_setup_failure=%d:%d "
                    "client_write=%d client_write_bytes=%zu client_write_failure=%d:%d "
                    "client_read_payload=%d client_read_bytes=%zu client_read_mismatch=%d "
                    "client_read_failure=%d:%d client_read_eof=%d client_read_eof_failure=%d:%d "
                    "relay_wait_failure=%d:%d "
                    "client_close=%d client_close_failure=%d:%d "
                    "client_drained=%d client_drain_failure=%d:%d "
                    "echo_bytes=%zu echo_read_failure=%d:%d echo_write_failure=%d:%d "
                    "echo_shutdown_failure=%d:%d target_hash=%llu\n",
            Arm, PayloadBytes, Seconds, MiBPerSecond, static_cast<unsigned long long>(ProcessUser),
            static_cast<unsigned long long>(ProcessKernel), ProcessCpuSecondsPerGiB,
            static_cast<int>(Fixture.ProcessBefore.Available && Fixture.ProcessAfter.Available),
            static_cast<unsigned long long>(PeakPrivateBytes), ListenPort, Fixture.Direct->Attempts.load(),
            Fixture.Direct->Acquired.load(), Fixture.Direct->ReadCalls.load(),
            Fixture.Direct->ReadBytes.load(), Fixture.Direct->ReadFailureCode.load(),
            Fixture.Direct->ReadFailureNative.load(), Fixture.Direct->WriteCalls.load(),
            Fixture.Direct->WriteBytes.load(), Fixture.Direct->WriteFailureCode.load(),
            Fixture.Direct->WriteFailureNative.load(), Fixture.Direct->ShutdownCalls.load(),
            Fixture.Direct->ShutdownSucceeded.load(), Fixture.Direct->ShutdownFailureCode.load(),
            Fixture.Direct->ShutdownFailureNative.load(), Fixture.RelayTotal[0], Fixture.RelayTotal[1],
            static_cast<int>(Fixture.RelaySucceeded), static_cast<int>(Fixture.RelayDataComplete),
            static_cast<int>(Fixture.EchoResult.Success), static_cast<int>(Fixture.ClientCorrect),
            static_cast<int>(Fixture.TimedOut), static_cast<int>(Fixture.MainCompleted),
            static_cast<int>(Fixture.RelayFailure.Code), Fixture.RelayFailure.Native.value(),
            static_cast<int>(Fixture.RelayDirectionFailure[0].Code),
            Fixture.RelayDirectionFailure[0].Native.value(),
            static_cast<int>(Fixture.RelayDirectionFailure[1].Code),
            Fixture.RelayDirectionFailure[1].Native.value(),
            static_cast<int>(Fixture.ClientSetupFailure.Code), Fixture.ClientSetupFailure.Native.value(),
            static_cast<int>(Fixture.ClientWrite.Success), Fixture.ClientWrite.Bytes,
            static_cast<int>(Fixture.ClientWrite.Failure.Code), Fixture.ClientWrite.Failure.Native.value(),
            static_cast<int>(Fixture.ClientRead.PayloadSucceeded), Fixture.ClientRead.Bytes,
            static_cast<int>(Fixture.ClientRead.PatternMismatch),
            static_cast<int>(Fixture.ClientRead.Failure.Code), Fixture.ClientRead.Failure.Native.value(),
            static_cast<int>(Fixture.ClientRead.EofSucceeded),
            static_cast<int>(Fixture.ClientRead.EofFailure.Code),
            Fixture.ClientRead.EofFailure.Native.value(), static_cast<int>(Fixture.RelayWaitFailure.Code),
            Fixture.RelayWaitFailure.Native.value(), static_cast<int>(Fixture.ClientClosed),
            static_cast<int>(Fixture.ClientCloseFailure.Code), Fixture.ClientCloseFailure.Native.value(),
            static_cast<int>(Fixture.ClientDrained), static_cast<int>(Fixture.ClientDrainFailure.Code),
            Fixture.ClientDrainFailure.Native.value(), Fixture.EchoResult.Bytes,
            static_cast<int>(Fixture.EchoResult.ReadFailure.Code),
            Fixture.EchoResult.ReadFailure.Native.value(),
            static_cast<int>(Fixture.EchoResult.WriteFailure.Code),
            Fixture.EchoResult.WriteFailure.Native.value(),
            static_cast<int>(Fixture.EchoResult.ShutdownFailure.Code),
            Fixture.EchoResult.ShutdownFailure.Native.value(),
            static_cast<unsigned long long>(Fixture.TargetHash));

        EXPECT_FALSE(Fixture.TimedOut);
        EXPECT_TRUE(Fixture.MainCompleted);
        EXPECT_TRUE(Fixture.RelayDataComplete);
        EXPECT_TRUE(Fixture.EchoResult.Success);
        EXPECT_TRUE(Fixture.ClientCorrect);
        EXPECT_EQ(Fixture.RelayTotal[0], PayloadBytes);
        EXPECT_EQ(Fixture.RelayTotal[1], PayloadBytes);
        EXPECT_EQ(Fixture.TargetBytes, PayloadBytes);
        EXPECT_NE(Fixture.TargetHash, 0U);
        EXPECT_GT(Seconds, 0.0);
#ifdef _WIN32
        EXPECT_TRUE(Fixture.ProcessBefore.Available);
        EXPECT_TRUE(Fixture.ProcessAfter.Available);
        EXPECT_GT(ProcessUser + ProcessKernel, 0U);
        EXPECT_GT(PeakPrivateBytes, 0U);
#endif
    }
} // namespace
