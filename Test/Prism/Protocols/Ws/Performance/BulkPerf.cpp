/**
 * @file BulkPerf.cpp
 * @brief WebSocket 真实 loopback TCP/TLS 批量回显基准。
 */

#include <Prism/Foundation/ByteSpan.hpp>
#include <Prism/Foundation/Fault/Failure.hpp>
#include <Prism/Foundation/Memory/BytePool.hpp>
#include <Prism/Protocols/Ws/Ws.hpp>
#include <Prism/Transport/ActivityGroupFactory.hpp>
#include <Prism/Transport/Encrypted.hpp>
#include <Prism/Transport/Reliable.hpp>

#include <boost/asio/awaitable.hpp>
#include <boost/asio/co_spawn.hpp>
#include <boost/asio/deferred.hpp>
#include <boost/asio/experimental/awaitable_operators.hpp>
#include <boost/asio/experimental/channel.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/ip/tcp.hpp>
#include <boost/asio/ssl.hpp>
#include <boost/asio/this_coro.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <boost/system/error_code.hpp>
#include <gtest/gtest.h>
#include <openssl/ssl.h>
#include <openssl/tls1.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <exception>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <memory>
#include <numeric>
#include <span>
#include <stdexcept>
#include <string>
#include <system_error>
#include <utility>
#include <vector>

#include "BulkPerfAlloc.hpp"
#include "BulkPerfControl.hpp"

#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#endif

namespace
{
    namespace Net = boost::asio;
    namespace Ws = Prism::Ws;
    namespace Allocation = Prism::Tests::WsBulkPerf;
    namespace Control = Prism::Tests::WsBulkPerfControl;
    using Prism::SharedTransmission;
    using Net::experimental::awaitable_operators::operator&&;
    using Tcp = Net::ip::tcp;

    const std::size_t FrameBytes = Control::FrameBytes;
    const std::size_t WarmupBytes = Control::WarmupBytes;
    const std::size_t MeasuredBytes = Control::MeasuredBytes;
    constexpr std::size_t OffsetBytes = sizeof(std::uint64_t);
    using Signal = Net::experimental::channel<void(boost::system::error_code)>;

    struct IoCounters final
    {
        std::size_t ReadCalls{0};
        std::size_t WriteCalls{0};
        std::size_t ShutdownCalls{0};
        std::size_t ReadBytes{0};
        std::size_t WriteBytes{0};

        auto Reset() noexcept -> void
        {
            *this = {};
        }
    };

    struct BulkResult final
    {
        bool ClientCorrect{false};
        bool ServerCorrect{false};
        bool ClientRetired{false};
        bool ServerRetired{false};
        std::size_t Frames{0};
        std::size_t ClientWrites{0};
        std::size_t ClientReads{0};
        std::size_t ServerReads{0};
        std::size_t ServerWrites{0};
        double WallSeconds{0.0};
        double ThroughputMiBPerSecond{0.0};
        double CpuSeconds{0.0};
        double CpuSecondsPerGiB{0.0};
        double LatencyP50Ms{0.0};
        double LatencyP95Ms{0.0};
        double LatencyP99Ms{0.0};
        IoCounters ClientLower;
        IoCounters ServerLower;
        Allocation::AllocationSnapshot Allocations;
        std::string TlsVersion;
        std::string TlsCipher;
        std::string ClientStage{"setup"};
        std::string ServerStage{"setup"};
        Prism::Fault::Failure ClientFailure;
        Prism::Fault::Failure ServerFailure;
        std::exception_ptr Exception;
    };

    struct WsContexts final
    {
        std::shared_ptr<Net::ssl::context> Client;
        std::shared_ptr<Net::ssl::context> Server;
    };

    struct TlsPair final
    {
        SharedTransmission Client;
        SharedTransmission Server;
    };

    struct PeerRun final
    {
        std::shared_ptr<BulkResult> Result;
        std::shared_ptr<Signal> Ready;
        std::shared_ptr<Signal> Go;
        std::shared_ptr<IoCounters> Lower;
        SharedTransmission Tls;
    };

    struct ClientBuffers final
    {
        explicit ClientBuffers(std::vector<std::byte> Template) : Source(std::move(Template)), Echo(Source)
        {
        }

        std::vector<std::byte> Source;
        std::vector<std::byte> Echo;
    };

    class CountingTransmission final : public Prism::Transmission
    {
    public:
        CountingTransmission(SharedTransmission Inner, std::shared_ptr<IoCounters> Counters)
            : Prism::Transmission(Inner->Executor()), Inner_(std::move(Inner)),
              Counters_(std::move(Counters)),
              Activity_(
                  Prism::Transport::MakeActivityGroup(Prism::Transmission::Activity(), {Inner_->Activity()}))
        {
        }

        [[nodiscard]] auto Executor() const -> ExecutorType override
        {
            return Inner_ ? Inner_->Executor() : ExecutorType{};
        }

        [[nodiscard]] auto Activity() const noexcept
            -> std::shared_ptr<Prism::Contract::CarrierActivity> override
        {
            return Activity_;
        }

        [[nodiscard]] auto TransportType() const noexcept -> Type override
        {
            return Inner_->TransportType();
        }

        auto SetTimeout(std::chrono::milliseconds Timeout) -> void override
        {
            Inner_->SetTimeout(Timeout);
        }

        [[nodiscard]] auto IsOpen() const -> bool override
        {
            return Inner_ && Inner_->IsOpen();
        }

        [[nodiscard]] auto NextLayer() noexcept -> Prism::Transmission* override
        {
            return Inner_.get();
        }

        [[nodiscard]] auto NextLayer() const noexcept -> const Prism::Transmission* override
        {
            return Inner_.get();
        }

        auto StartRead(std::span<std::byte> Buffer, Completion Handler) -> void override
        {
            auto Owner =
                std::static_pointer_cast<CountingTransmission>(Prism::Transmission::shared_from_this());
            Net::async_initiate<Completion, void(Prism::IoResult)>(
                Net::co_composed<void(Prism::IoResult)>(ReadWork{}, Executor()), Handler,
                ReadInput{std::move(Owner), Buffer});
        }

        auto StartWrite(std::span<const std::byte> Buffer, Completion Handler) -> void override
        {
            auto Owner =
                std::static_pointer_cast<CountingTransmission>(Prism::Transmission::shared_from_this());
            Net::async_initiate<Completion, void(Prism::IoResult)>(
                Net::co_composed<void(Prism::IoResult)>(WriteWork{}, Executor()), Handler,
                WriteInput{std::move(Owner), Buffer});
        }

        auto StartWriteShutdown(Completion Handler) -> void override
        {
            ++Counters_->ShutdownCalls;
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
        struct ReadInput final
        {
            std::shared_ptr<CountingTransmission> Owner;
            std::span<std::byte> Buffer;
        };

        struct WriteInput final
        {
            std::shared_ptr<CountingTransmission> Owner;
            std::span<const std::byte> Buffer;
        };

        struct ReadWork final
        {
            template <class State>
            auto operator()(State Operation, ReadInput Input) const -> void
            {
                Prism::Transmission::ConfigureIo(Operation);
                auto& Counters = *Input.Owner->Counters_;
                ++Counters.ReadCalls;
                Counters.ReadBytes += Input.Buffer.size();
                const auto Result = co_await Net::co_spawn(Input.Owner->Executor(),
                    Input.Owner->Inner_->ReadSome(Input.Buffer), Net::deferred);
                co_return std::tuple{Result};
            }
        };

        struct WriteWork final
        {
            template <class State>
            auto operator()(State Operation, WriteInput Input) const -> void
            {
                Prism::Transmission::ConfigureIo(Operation);
                auto& Counters = *Input.Owner->Counters_;
                ++Counters.WriteCalls;
                Counters.WriteBytes += Input.Buffer.size();
                const auto Result = co_await Net::co_spawn(Input.Owner->Executor(),
                    Input.Owner->Inner_->WriteSome(Input.Buffer), Net::deferred);
                co_return std::tuple{Result};
            }
        };

        SharedTransmission Inner_;
        std::shared_ptr<IoCounters> Counters_;
        std::shared_ptr<Prism::Contract::CarrierActivity> Activity_;
    };

    [[nodiscard]] auto MakeContexts() -> WsContexts
    {
        WsContexts Contexts{std::make_shared<Net::ssl::context>(Net::ssl::context::tls_client),
            std::make_shared<Net::ssl::context>(Net::ssl::context::tls_server)};
        const auto Repository = std::filesystem::path{PRISM_TEST_REPO_ROOT};
        const auto Certificate = (Repository / "cert.pem").string();
        const auto PrivateKey = (Repository / "key.pem").string();
        Contexts.Server->use_certificate_chain_file(Certificate);
        Contexts.Server->use_private_key_file(PrivateKey, Net::ssl::context::pem);
        Contexts.Client->load_verify_file(Certificate);
        Contexts.Client->set_verify_mode(Net::ssl::verify_peer);
        for (auto* Context : {Contexts.Client.get(), Contexts.Server.get()})
        {
            if (SSL_CTX_set_min_proto_version(Context->native_handle(), TLS1_3_VERSION) != 1 ||
                SSL_CTX_set_max_proto_version(Context->native_handle(), TLS1_3_VERSION) != 1)
            {
                throw std::runtime_error("could not freeze WebSocket TLS 1.3 context");
            }
        }
        if (SSL_CTX_set_num_tickets(Contexts.Server->native_handle(), 0) != 1)
        {
            throw std::runtime_error("could not disable WebSocket TLS tickets");
        }
        (void)SSL_CTX_set_session_cache_mode(Contexts.Server->native_handle(), SSL_SESS_CACHE_OFF);
        return Contexts;
    }

    [[nodiscard]] auto MakeTransportBytes() -> std::shared_ptr<Prism::Memory::BytePool>
    {
        return std::make_shared<Prism::Memory::BytePool>(Prism::Memory::BytePoolOptions{64U * 1024U, 64U});
    }

    [[nodiscard]] auto MakeTcpPair(Net::any_io_executor Executor)
        -> std::pair<SharedTransmission, SharedTransmission>
    {
        Tcp::acceptor Acceptor(Executor, {Net::ip::address_v4::loopback(), 0});
        Tcp::socket Client(Executor);
        Client.connect(Acceptor.local_endpoint());
        auto Server = Acceptor.accept();
        Client.set_option(Tcp::no_delay(true));
        Server.set_option(Tcp::no_delay(true));
        return {Prism::Transport::MakeReliable(std::move(Client)),
            Prism::Transport::MakeReliable(std::move(Server))};
    }

    [[nodiscard]] auto MakeTlsPair(const WsContexts& Contexts, SharedTransmission ClientRaw,
        SharedTransmission ServerRaw) -> Net::awaitable<TlsPair>
    {
        const auto Deadline = std::chrono::steady_clock::now() + std::chrono::seconds(30);
        auto ClientHandshake =
            Prism::Transport::Encrypted::SslHandshake({std::move(ClientRaw), *Contexts.Client, Deadline,
                MakeTransportBytes(), Prism::Transport::Encrypted::HandshakeRole::Client, "localhost"});
        auto ServerHandshake =
            Prism::Transport::Encrypted::SslHandshake({std::move(ServerRaw), *Contexts.Server, Deadline,
                MakeTransportBytes(), Prism::Transport::Encrypted::HandshakeRole::Server, {}});
        auto [ClientResult, ServerResult] =
            co_await (std::move(ClientHandshake) && std::move(ServerHandshake));
        if (ClientResult.Failure.Failed() || !ClientResult.Stream)
        {
            throw std::runtime_error("WebSocket client TLS handshake failed");
        }
        if (ServerResult.Failure.Failed() || !ServerResult.Stream)
        {
            throw std::runtime_error("WebSocket server TLS handshake failed");
        }
        co_return TlsPair{
            Prism::Transport::MakeEncrypted(std::move(ClientResult.Stream), std::move(ClientResult.Bytes)),
            Prism::Transport::MakeEncrypted(std::move(ServerResult.Stream), std::move(ServerResult.Bytes))};
    }

    [[nodiscard]] auto ProcessCpuSeconds() -> double
    {
#ifdef _WIN32
        FILETIME Creation{};
        FILETIME Exit{};
        FILETIME Kernel{};
        FILETIME User{};
        if (::GetProcessTimes(::GetCurrentProcess(), &Creation, &Exit, &Kernel, &User) == 0)
        {
            throw std::runtime_error("GetProcessTimes failed");
        }
        ULARGE_INTEGER KernelTicks{};
        ULARGE_INTEGER UserTicks{};
        KernelTicks.LowPart = Kernel.dwLowDateTime;
        KernelTicks.HighPart = Kernel.dwHighDateTime;
        UserTicks.LowPart = User.dwLowDateTime;
        UserTicks.HighPart = User.dwHighDateTime;
        return static_cast<double>(KernelTicks.QuadPart + UserTicks.QuadPart) / 10000000.0;
#else
        return static_cast<double>(std::clock()) / static_cast<double>(CLOCKS_PER_SEC);
#endif
    }

    [[nodiscard]] auto MakeTemplate() -> std::vector<std::byte>
    {
        std::vector<std::byte> Result(FrameBytes);
        std::uint32_t State = 0x9E3779B9U;
        for (std::size_t Index = OffsetBytes; Index < Result.size(); ++Index)
        {
            State ^= State << 13U;
            State ^= State >> 17U;
            State ^= State << 5U;
            Result[Index] = static_cast<std::byte>(State >> 24U);
        }
        return Result;
    }

    auto SetOffset(std::vector<std::byte>& Buffer, const std::uint64_t Offset) -> void
    {
        std::memcpy(Buffer.data(), &Offset, OffsetBytes);
    }

    [[nodiscard]] auto HasOffset(const std::vector<std::byte>& Buffer, const std::uint64_t Offset) -> bool
    {
        std::uint64_t Actual = 0;
        std::memcpy(&Actual, Buffer.data(), OffsetBytes);
        return Actual == Offset;
    }

    [[nodiscard]] auto DescribeFailure(const Prism::Fault::Failure& Failure) -> std::string
    {
        if (Failure.Succeeded())
        {
            return {};
        }
        const auto Native = Failure.Native.message();
        if (Native.empty())
        {
            return std::string{Prism::Fault::Describe(Failure.Code)};
        }
        return std::string{Prism::Fault::Describe(Failure.Code)} + ": " + Native;
    }

    [[nodiscard]] auto CloseAndDrain(const std::shared_ptr<Ws::StreamTransport>& Transport)
        -> Net::awaitable<bool>
    {
        if (!Transport)
        {
            co_return false;
        }
        const auto Closed = Transport->Close();
        const auto Drained = co_await Transport->Activity()->Drain();
        co_return Closed && Drained && Transport->Activity()->IsRetired();
    }

    auto CaptureTlsInfo(const SharedTransmission& Transport, BulkResult& Result) -> void
    {
        const auto Encrypted = std::dynamic_pointer_cast<Prism::Transport::Encrypted>(Transport);
        if (!Encrypted)
        {
            return;
        }
        const auto* TlsHandle = Encrypted->Stream().native_handle();
        Result.TlsVersion = SSL_get_version(TlsHandle);
        if (const auto* Cipher = SSL_get_current_cipher(TlsHandle))
        {
            Result.TlsCipher = SSL_CIPHER_get_name(Cipher);
        }
    }

    auto RunClientWarmup(const std::shared_ptr<Ws::StreamTransport>& Connection, BulkResult& Result,
        ClientBuffers& Buffers) -> Net::awaitable<void>
    {
        Result.ClientStage = "warmup";
        for (std::size_t Offset = 0; Offset < WarmupBytes; Offset += FrameBytes)
        {
            SetOffset(Buffers.Source, Offset);
            const auto Write = co_await Connection->WriteExact(Buffers.Source);
            if (Write.Failure.Failed() || Write.Bytes != Buffers.Source.size())
            {
                Result.ClientFailure = Write.Failure;
                throw std::runtime_error("client WebSocket warmup write failed");
            }
            const auto Read = co_await Connection->ReadExact(Buffers.Echo);
            if (Read.Failure.Failed() || Read.Bytes != Buffers.Echo.size())
            {
                Result.ClientFailure = Read.Failure;
                throw std::runtime_error("client WebSocket warmup read failed");
            }
            if (Buffers.Echo != Buffers.Source)
            {
                Result.ClientFailure = {Prism::Fault::Code::BadMessage};
                throw std::runtime_error("client WebSocket warmup mismatch");
            }
        }
    }

    auto RunClientMeasurement(const std::shared_ptr<Ws::StreamTransport>& Connection, BulkResult& Result,
        ClientBuffers& Buffers) -> Net::awaitable<void>
    {
        std::vector<double> Latencies;
        Latencies.reserve(MeasuredBytes / FrameBytes);
        const auto CpuStarted = ProcessCpuSeconds();
        const auto Started = std::chrono::steady_clock::now();
        Result.ClientStage = "measurement";
        for (std::size_t Offset = 0; Offset < MeasuredBytes; Offset += FrameBytes)
        {
            SetOffset(Buffers.Source, WarmupBytes + Offset);
            const auto BlockStarted = std::chrono::steady_clock::now();
            const auto Write = co_await Connection->WriteExact(Buffers.Source);
            if (Write.Failure.Failed() || Write.Bytes != Buffers.Source.size())
            {
                Result.ClientFailure = Write.Failure;
                throw std::runtime_error("client WebSocket measured write failed");
            }
            const auto Read = co_await Connection->ReadExact(Buffers.Echo);
            if (Read.Failure.Failed() || Read.Bytes != Buffers.Echo.size())
            {
                Result.ClientFailure = Read.Failure;
                throw std::runtime_error("client WebSocket measured read failed");
            }
            const auto BlockFinished = std::chrono::steady_clock::now();
            Latencies.push_back(
                std::chrono::duration<double, std::milli>(BlockFinished - BlockStarted).count());
            if (Buffers.Echo != Buffers.Source)
            {
                Result.ClientFailure = {Prism::Fault::Code::BadMessage};
                throw std::runtime_error("client WebSocket measured mismatch");
            }
            ++Result.ClientWrites;
            ++Result.ClientReads;
        }
        const auto Finished = std::chrono::steady_clock::now();
        const auto CpuFinished = ProcessCpuSeconds();
        Result.Allocations = Allocation::EndAllocationWindow();
        Result.WallSeconds = std::chrono::duration<double>(Finished - Started).count();
        Result.CpuSeconds = (std::max)(0.0, CpuFinished - CpuStarted);
        Result.Frames = MeasuredBytes / FrameBytes;
        Result.ThroughputMiBPerSecond =
            static_cast<double>(MeasuredBytes) / (1024.0 * 1024.0) / Result.WallSeconds;
        const auto MeasuredGiB = static_cast<double>(MeasuredBytes) / (1024.0 * 1024.0 * 1024.0);
        Result.CpuSecondsPerGiB = Result.CpuSeconds / MeasuredGiB;
        std::sort(Latencies.begin(), Latencies.end());
        const auto Percentile = [&Latencies](const double Position) -> double
        {
            const auto Index =
                static_cast<std::size_t>(Position * static_cast<double>(Latencies.size() - 1U));
            return Latencies[Index];
        };
        Result.LatencyP50Ms = Percentile(0.50);
        Result.LatencyP95Ms = Percentile(0.95);
        Result.LatencyP99Ms = Percentile(0.99);
        Result.ClientCorrect = true;
    }

    auto RunServer(PeerRun Peer) -> Net::awaitable<void>
    {
        const auto& Result = Peer.Result;
        const auto& Ready = Peer.Ready;
        const auto& Go = Peer.Go;
        std::shared_ptr<Ws::StreamTransport> Connection;
        std::exception_ptr Failure;
        try
        {
            auto Counting = std::make_shared<CountingTransmission>(std::move(Peer.Tls), Peer.Lower);
            Result->ServerStage = "ws-accept";
            auto Accepted = co_await Ws::Accept(Ws::AcceptOptions{Counting, MakeTransportBytes(), {}});
            if (!Accepted)
            {
                Result->ServerFailure = Accepted.error();
                throw std::runtime_error("server WebSocket accept failed");
            }
            Connection = std::move(Accepted->Connection);
            std::vector<std::byte> Buffer(FrameBytes);
            std::size_t Offset = 0;
            while (Offset < WarmupBytes + MeasuredBytes)
            {
                if (Offset == WarmupBytes)
                {
                    Result->ServerStage = "measurement-ready";
                    (void)Ready->try_send(boost::system::error_code{});
                    (void)co_await Go->async_receive(Net::use_awaitable);
                    Result->ServerStage = "measurement";
                }
                const auto Read = co_await Connection->ReadExact(Buffer);
                if (Read.Failure.Failed() || Read.Bytes != Buffer.size())
                {
                    Result->ServerFailure = Read.Failure;
                    throw std::runtime_error("server WebSocket bulk read failed");
                }
                if (!HasOffset(Buffer, Offset))
                {
                    Result->ServerFailure = {Prism::Fault::Code::BadMessage};
                    throw std::runtime_error("server WebSocket bulk order mismatch");
                }
                const auto Write = co_await Connection->WriteExact(Buffer);
                if (Write.Failure.Failed() || Write.Bytes != Buffer.size())
                {
                    Result->ServerFailure = Write.Failure;
                    throw std::runtime_error("server WebSocket bulk write failed");
                }
                Offset += Buffer.size();
                ++Result->ServerReads;
                ++Result->ServerWrites;
            }
            Result->ServerCorrect = true;
            (void)co_await Go->async_receive(Net::use_awaitable);
            Result->ServerStage = "retire";
            Result->ServerRetired = co_await CloseAndDrain(Connection);
            if (!Result->ServerRetired)
            {
                throw std::runtime_error("server WebSocket retirement failed");
            }
            Result->ServerStage = "complete";
        }
        catch (...)
        {
            Failure = std::current_exception();
            Result->ServerCorrect = false;
        }
        if (Failure && Connection)
        {
            (void)Connection->Close();
            (void)co_await Connection->Activity()->Drain();
        }
        (void)Ready->try_send(boost::system::error_code{});
        (void)Go->try_send(boost::system::error_code{});
    }

    auto RunClient(PeerRun Peer) -> Net::awaitable<void>
    {
        const auto& Result = Peer.Result;
        const auto& Ready = Peer.Ready;
        const auto& Go = Peer.Go;
        std::shared_ptr<Ws::StreamTransport> Connection;
        std::exception_ptr Failure;
        try
        {
            CaptureTlsInfo(Peer.Tls, *Result);
            auto Counting = std::make_shared<CountingTransmission>(std::move(Peer.Tls), Peer.Lower);
            Result->ClientStage = "ws-connect";
            auto Connected = co_await Ws::Connect(
                Ws::ConnectOptions{Counting, MakeTransportBytes(), Ws::ClientOptions{"example.com"}});
            if (!Connected)
            {
                Result->ClientFailure = Connected.error();
                throw std::runtime_error("client WebSocket connect failed");
            }
            Connection = std::move(Connected->Connection);
            ClientBuffers Buffers(MakeTemplate());
            co_await RunClientWarmup(Connection, *Result, Buffers);
            Result->ClientStage = "measurement-ready";
            (void)co_await Ready->async_receive(Net::use_awaitable);
            Peer.Lower->Reset();
            Allocation::BeginAllocationWindow();
            (void)Go->try_send(boost::system::error_code{});
            co_await RunClientMeasurement(Connection, *Result, Buffers);
            (void)Go->try_send(boost::system::error_code{});
            Result->ClientStage = "retire";
            Result->ClientRetired = co_await CloseAndDrain(Connection);
            if (!Result->ClientRetired)
            {
                throw std::runtime_error("client WebSocket retirement failed");
            }
            Result->ClientStage = "complete";
        }
        catch (...)
        {
            Failure = std::current_exception();
            Result->ClientCorrect = false;
            if (Result->Allocations.Calls == 0)
            {
                Result->Allocations = Allocation::EndAllocationWindow();
            }
            (void)Go->try_send(boost::system::error_code{});
        }
        if (Failure && Connection)
        {
            (void)Connection->Close();
            (void)co_await Connection->Activity()->Drain();
        }
    }

    auto RunScenario(const std::shared_ptr<BulkResult>& Result, const WsContexts Contexts)
        -> Net::awaitable<void>
    {
        const auto Executor = co_await Net::this_coro::executor;
        const auto Ready = std::make_shared<Signal>(Executor, 1);
        const auto Go = std::make_shared<Signal>(Executor, 1);
        const auto ServerDone = std::make_shared<Signal>(Executor, 1);
        const auto ClientLower = std::make_shared<IoCounters>();
        const auto ServerLower = std::make_shared<IoCounters>();
        auto Pair = MakeTcpPair(Executor);
        Result->ClientStage = "tls-handshake";
        Result->ServerStage = "tls-handshake";
        auto Tls = co_await MakeTlsPair(Contexts, std::move(Pair.first), std::move(Pair.second));
        Net::co_spawn(Executor, RunServer(PeerRun{Result, Ready, Go, ServerLower, std::move(Tls.Server)}),
            [Result, ServerDone](std::exception_ptr Error)
            {
                Result->Exception = std::move(Error);
                (void)ServerDone->try_send(boost::system::error_code{});
            });
        co_await RunClient(PeerRun{Result, Ready, Go, ClientLower, std::move(Tls.Client)});
        (void)co_await ServerDone->async_receive(Net::use_awaitable);
        Result->ClientLower = *ClientLower;
        Result->ServerLower = *ServerLower;
        Result->ClientCorrect = Result->ClientCorrect && Result->ClientFailure.Succeeded() &&
            Result->ClientWrites == Result->Frames && Result->ClientReads == Result->Frames;
        Result->ServerCorrect = Result->ServerCorrect && Result->ServerFailure.Succeeded() &&
            Result->ServerReads == (WarmupBytes + MeasuredBytes) / FrameBytes &&
            Result->ServerWrites == (WarmupBytes + MeasuredBytes) / FrameBytes;
    }

    template <typename Awaitable>
    auto RunCoroutine(Net::io_context& Io, Awaitable Operation) -> void
    {
        std::exception_ptr Failure;
        Net::co_spawn(Io, std::move(Operation),
            [&](std::exception_ptr Error)
            {
                Failure = Error;
                Io.stop();
            });
        Io.run();
        if (Failure)
        {
            std::rethrow_exception(Failure);
        }
    }

    auto WriteResult(const BulkResult& Result) -> bool
    {
        const auto* Path = std::getenv("PRISM_WS_PERF_OUTPUT");
        if (!Path || !*Path)
        {
            return true;
        }
        std::ofstream Output(Path, std::ios::trunc);
        if (!Output)
        {
            return false;
        }
        Output << std::fixed << std::setprecision(9) << "{\n"
               << "  \"bytes\": " << MeasuredBytes << ",\n"
               << "  \"frame_bytes\": " << FrameBytes << ",\n"
               << "  \"warmup_bytes\": " << WarmupBytes << ",\n"
               << "  \"frames\": " << Result.Frames << ",\n"
               << "  \"wall_seconds\": " << Result.WallSeconds << ",\n"
               << "  \"throughput_mib_s\": " << Result.ThroughputMiBPerSecond << ",\n"
               << "  \"cpu_seconds\": " << Result.CpuSeconds << ",\n"
               << "  \"cpu_seconds_per_gib\": " << Result.CpuSecondsPerGiB << ",\n"
               << "  \"latency_p50_ms\": " << Result.LatencyP50Ms << ",\n"
               << "  \"latency_p95_ms\": " << Result.LatencyP95Ms << ",\n"
               << "  \"latency_p99_ms\": " << Result.LatencyP99Ms << ",\n"
               << "  \"client_writes\": " << Result.ClientWrites << ",\n"
               << "  \"client_reads\": " << Result.ClientReads << ",\n"
               << "  \"server_reads\": " << Result.ServerReads << ",\n"
               << "  \"server_writes\": " << Result.ServerWrites << ",\n"
               << "  \"client_lower_read_calls\": " << Result.ClientLower.ReadCalls << ",\n"
               << "  \"client_lower_write_calls\": " << Result.ClientLower.WriteCalls << ",\n"
               << "  \"server_lower_read_calls\": " << Result.ServerLower.ReadCalls << ",\n"
               << "  \"server_lower_write_calls\": " << Result.ServerLower.WriteCalls << ",\n"
               << "  \"client_lower_read_bytes\": " << Result.ClientLower.ReadBytes << ",\n"
               << "  \"client_lower_write_bytes\": " << Result.ClientLower.WriteBytes << ",\n"
               << "  \"server_lower_read_bytes\": " << Result.ServerLower.ReadBytes << ",\n"
               << "  \"server_lower_write_bytes\": " << Result.ServerLower.WriteBytes << ",\n"
               << "  \"client_mask_copy_bytes\": " << MeasuredBytes << ",\n"
               << "  \"server_payload_copy_bytes\": 0,\n"
               << "  \"allocation_calls\": " << Result.Allocations.Calls << ",\n"
               << "  \"allocation_bytes\": " << Result.Allocations.Bytes << ",\n"
               << "  \"allocation_unsited_calls\": " << Result.Allocations.UnsitedCalls << ",\n"
               << "  \"allocation_unsited_bytes\": " << Result.Allocations.UnsitedBytes << ",\n"
               << "  \"allocation_sites\": [";
        Allocation::WriteAllocationSites(Output, Result.Allocations);
        Output << "\n  ],\n  \"allocation_callers\": ";
        Allocation::WriteAllocationCallers(Output, Result.Allocations);
        Output << ",\n"
               << "  \"tls_version\": " << std::quoted(Result.TlsVersion) << ",\n"
               << "  \"tls_cipher\": " << std::quoted(Result.TlsCipher) << ",\n"
               << "  \"client_correct\": " << (Result.ClientCorrect ? "true" : "false") << ",\n"
               << "  \"server_correct\": " << (Result.ServerCorrect ? "true" : "false") << ",\n"
               << "  \"client_retired\": " << (Result.ClientRetired ? "true" : "false") << ",\n"
               << "  \"server_retired\": " << (Result.ServerRetired ? "true" : "false") << ",\n"
               << "  \"client_stage\": " << std::quoted(Result.ClientStage) << ",\n"
               << "  \"server_stage\": " << std::quoted(Result.ServerStage) << ",\n"
               << "  \"client_failure\": " << std::quoted(DescribeFailure(Result.ClientFailure)) << ",\n"
               << "  \"server_failure\": " << std::quoted(DescribeFailure(Result.ServerFailure)) << "\n}\n";
        return static_cast<bool>(Output);
    }
} // namespace

TEST(WsStreamBulkPerf, LoopbackTlsBulkEcho)
{
    auto Io = std::make_shared<Net::io_context>();
    auto Result = std::make_shared<BulkResult>();
    const auto Contexts = MakeContexts();
    RunCoroutine(*Io, RunScenario(Result, Contexts));

    std::cout << std::fixed << std::setprecision(6) << "WS_STREAM_BULK_PERF"
              << " bytes=" << MeasuredBytes << " frame_bytes=" << FrameBytes << " frames=" << Result->Frames
              << " wall_s=" << Result->WallSeconds << " throughput_mib_s=" << Result->ThroughputMiBPerSecond
              << " cpu_s=" << Result->CpuSeconds << " cpu_s_per_gib=" << Result->CpuSecondsPerGiB
              << " latency_p95_ms=" << Result->LatencyP95Ms << " latency_p99_ms=" << Result->LatencyP99Ms
              << " client_lower_reads=" << Result->ClientLower.ReadCalls
              << " client_lower_writes=" << Result->ClientLower.WriteCalls
              << " server_lower_reads=" << Result->ServerLower.ReadCalls
              << " server_lower_writes=" << Result->ServerLower.WriteCalls
              << " allocation_calls=" << Result->Allocations.Calls << " client_stage=" << Result->ClientStage
              << " server_stage=" << Result->ServerStage << '\n';

    EXPECT_TRUE(Result->ClientFailure.Succeeded()) << DescribeFailure(Result->ClientFailure);
    EXPECT_TRUE(Result->ServerFailure.Succeeded()) << DescribeFailure(Result->ServerFailure);
    EXPECT_TRUE(Result->ClientCorrect);
    EXPECT_TRUE(Result->ServerCorrect);
    EXPECT_TRUE(Result->ClientRetired);
    EXPECT_TRUE(Result->ServerRetired);
    EXPECT_EQ(Result->Frames, MeasuredBytes / FrameBytes);
    EXPECT_EQ(Result->ClientWrites, Result->Frames);
    EXPECT_EQ(Result->ClientReads, Result->Frames);
    EXPECT_EQ(Result->ServerReads, (WarmupBytes + MeasuredBytes) / FrameBytes);
    EXPECT_EQ(Result->ServerWrites, (WarmupBytes + MeasuredBytes) / FrameBytes);
    EXPECT_EQ(Result->TlsVersion, "TLSv1.3");
    EXPECT_GT(Result->ClientLower.ReadCalls, 0U);
    EXPECT_GT(Result->ClientLower.WriteCalls, 0U);
    EXPECT_GT(Result->ServerLower.ReadCalls, 0U);
    EXPECT_GT(Result->ServerLower.WriteCalls, 0U);
    EXPECT_GT(Result->ThroughputMiBPerSecond, 0.0);
    EXPECT_GT(Result->CpuSecondsPerGiB, 0.0);
    EXPECT_TRUE(WriteResult(*Result));
}
