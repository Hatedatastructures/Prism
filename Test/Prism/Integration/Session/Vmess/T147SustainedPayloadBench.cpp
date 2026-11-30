/**
 * @file T147SustainedPayloadBench.cpp
 * @brief 在同一真实 VMess TCP 连接上持续往返固定负载。
 * @details 默认禁用；T147 性能 runner 显式启用。单进程只建立一次连接，避免重复连接
 *          使临时端口线性增长，同时保留 listener、VMess 握手、echo、半关闭、关闭和 drain。
 */

#include <Prism/Foundation/Fault/Code.hpp>
#include <Prism/Foundation/Fault/Failure.hpp>
#include <Prism/Runtime/Listener.hpp>
#include <Prism/Transport/Transmission.hpp>

#include <boost/asio/experimental/awaitable_operators.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/this_coro.hpp>

#include <algorithm>
#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <exception>
#include <memory>
#include <span>
#include <string>
#include <system_error>
#include <Test/Prism/Runtime/Session/AdmissionSupport.hpp>
#include <utility>
#include <vector>

#include "TcpE2ETestSupport.hpp"

namespace
{

    namespace Net = boost::asio;
    namespace Runtime = Prism::Runtime;
    namespace Vmess = Prism::Vmess;
    namespace Fault = Prism::Fault;
    namespace VmessSupport = Prism::Testing::VmessTcpE2E;
    using VmessSupport::CloseVmessConnection;
    using VmessSupport::DialVmessListener;
    using VmessSupport::FinishVmessTcpFlow;
    using VmessSupport::StartVmessListener;
    using VmessSupport::StartVmessTcpEcho;
    using VmessSupport::TestUuid;
    using VmessSupport::vmess_chain_state;
    using VmessSupport::VmessSessionFactory;
    using VmessSupport::VmessTcpEchoOwner;

    inline constexpr std::size_t PayloadSize{65537U};
    inline constexpr std::size_t IterationCount{4096U};

    [[nodiscard]] auto MakePayload() -> std::vector<std::byte>
    {
        std::vector<std::byte> Payload(PayloadSize);
        for (std::size_t Index = 0; Index < Payload.size(); ++Index)
        {
            Payload[Index] = static_cast<std::byte>((Index % 251U) + 1U);
        }
        return Payload;
    }

    auto UpdatePayloadSequence(const std::span<std::byte> Payload, const std::uint64_t Sequence) -> void
    {
        for (std::size_t Index = 0; Index < sizeof(Sequence); ++Index)
        {
            Payload[Index] = static_cast<std::byte>((Sequence >> (Index * 8U)) & 0xFFU);
        }
    }

    struct PayloadIoOutcome final
    {
        Fault::Failure Failure{};
        std::size_t Bytes{0};
    };

    auto WritePayload(const std::shared_ptr<Vmess::Conn<>>& Proxy, const std::span<const std::byte> Payload)
        -> Net::awaitable<PayloadIoOutcome>
    {
        const auto Result = co_await Proxy->WriteExact(Payload);
        PayloadIoOutcome Outcome{Result.Failure, Result.Bytes};
        if (Result.Bytes > Payload.size())
        {
            Outcome.Failure = {Fault::Code::InvalidArgument, Result.Failure.Native};
        }
        else if (!Result.Failure.Failed() && Result.Bytes != Payload.size())
        {
            Outcome.Failure = {Fault::Code::IoError};
        }
        co_return Outcome;
    }

    auto ReadPayload(const std::shared_ptr<Vmess::Conn<>>& Proxy, const std::span<std::byte> Output)
        -> Net::awaitable<PayloadIoOutcome>
    {
        PayloadIoOutcome Outcome;
        while (Outcome.Bytes < Output.size())
        {
            const auto Remaining = Output.size() - Outcome.Bytes;
            const auto Read = co_await Proxy->ReadSome(Output.subspan(Outcome.Bytes));
            if (Read.Bytes > Remaining)
            {
                Outcome.Failure = {Fault::Code::InvalidArgument, Read.Failure.Native};
                break;
            }
            Outcome.Bytes += Read.Bytes;
            const bool CompletedWithEof =
                Outcome.Bytes == Output.size() && Read.Failure.Code == Fault::Code::Eof;
            if (Read.Failure.Failed() && !CompletedWithEof)
            {
                Outcome.Failure = Read.Failure;
                break;
            }
            if (Read.Bytes == 0U)
            {
                Outcome.Failure = {Fault::Code::Eof};
                break;
            }
        }
        co_return Outcome;
    }

    struct SustainedPayloadResult final
    {
        Fault::Failure Failure{};
        std::vector<std::byte> Payload;
        std::vector<std::byte> Received;
        std::size_t CompletedIterations{0};
        bool SameExecutor{false};
        bool PayloadMismatch{false};
        bool ShutdownDelivered{false};
        bool CleanEof{false};
        bool Closed{false};
        bool Drained{false};
    };

    struct ProxyConnection final
    {
        Fault::Failure Failure{};
        std::shared_ptr<Vmess::Conn<>> Proxy;
    };

    /** @brief 建立一次真实 VMess listener 连接，供全部 benchmark 轮次复用。 */
    auto OpenProxy(Net::io_context& Ioc, Runtime::TcpListener& Listener) -> Net::awaitable<ProxyConnection>
    {
        ProxyConnection Result;
        if (!co_await StartVmessListener(Listener))
        {
            Result.Failure = {Fault::Code::IoError};
            co_return Result;
        }
        auto Raw = co_await DialVmessListener(Ioc, Listener);
        if (!Raw)
        {
            Result.Failure = Raw.error();
            co_return Result;
        }
        const Vmess::Address Target{Vmess::AddressType::Domain, "example.com", 80};
        auto Connected = co_await Vmess::Connect(Vmess::ConnectParameters{std::move(*Raw),
            Vmess::ClientConfig{TestUuid()}, Target, Vmess::Command::Tcp});
        if (!Connected)
        {
            Result.Failure = Connected.error();
        }
        else if (!*Connected)
        {
            Result.Failure = {Fault::Code::InvalidArgument};
        }
        else
        {
            Result.Proxy = std::move(*Connected);
        }
        co_return Result;
    }

    /** @brief 在一条连接上并发发送并接收每一轮的完整固定负载。 */
    auto RunPayloadIterations(const std::shared_ptr<Vmess::Conn<>>& Proxy, SustainedPayloadResult& Result)
        -> Net::awaitable<void>
    {
        using Net::experimental::awaitable_operators::operator&&;
        for (std::size_t Iteration = 0; Iteration < IterationCount; ++Iteration)
        {
            UpdatePayloadSequence(Result.Payload, Iteration);
            auto [Write, Read] =
                co_await (WritePayload(Proxy, Result.Payload) && ReadPayload(Proxy, Result.Received));
            if (Write.Failure.Failed())
            {
                Result.Failure = Write.Failure;
                co_return;
            }
            if (Read.Failure.Failed())
            {
                Result.Failure = Read.Failure;
                co_return;
            }
            if (Write.Bytes != PayloadSize || Read.Bytes != PayloadSize)
            {
                Result.Failure = {Fault::Code::IoError};
                co_return;
            }
            if (!std::equal(Result.Payload.begin(), Result.Payload.end(), Result.Received.begin(),
                    Result.Received.end()))
            {
                Result.PayloadMismatch = true;
                Result.Failure = {Fault::Code::InvalidArgument};
                co_return;
            }
            ++Result.CompletedIterations;
        }
    }

    /** @brief 半关闭持续负载连接，并验证尾随读取是协议 EOF。 */
    auto FinishPayloadFlow(const std::shared_ptr<Vmess::Conn<>>& Proxy, SustainedPayloadResult& Result)
        -> Net::awaitable<void>
    {
        const auto Shutdown = co_await Proxy->WriteShutdown();
        if (!Shutdown)
        {
            Result.Failure = Shutdown.error();
            co_return;
        }
        Result.ShutdownDelivered = true;
        std::array<std::byte, 8> Tail{};
        std::error_code TailError;
        const auto TailCount = co_await Prism::Testing::TailReadGuarded(Proxy, Tail, TailError);
        Result.CleanEof = TailCount == 0 && Prism::Fault::ToCode(TailError) == Fault::Code::Eof;
        if (!Result.CleanEof && Result.Failure.Succeeded())
        {
            Result.Failure = {Fault::Code::Eof, TailError};
        }
    }

    auto CloseAndDrain(const std::shared_ptr<Vmess::Conn<>>& Proxy, SustainedPayloadResult& Result,
        std::exception_ptr& FirstFailure) -> Net::awaitable<void>
    {
        try
        {
            if (!Proxy)
            {
                co_return;
            }
            const auto Closed = Proxy->Close();
            Result.Closed = static_cast<bool>(Closed);
            if (!Closed && Result.Failure.Succeeded())
            {
                Result.Failure = Closed.error();
            }
            if (Closed)
            {
                const auto Dispatched = co_await Proxy->AwaitCloseDispatch();
                if (!Dispatched && Result.Failure.Succeeded())
                {
                    Result.Failure = Dispatched.error();
                }
            }
            const auto Activity = Proxy->Activity();
            if (!Activity)
            {
                co_return;
            }
            const auto Drained = co_await Activity->Drain();
            Result.Drained = static_cast<bool>(Drained);
            if (!Drained && Result.Failure.Succeeded())
            {
                Result.Failure = Drained.error();
            }
        }
        catch (...)
        {
            if (!FirstFailure)
            {
                FirstFailure = std::current_exception();
            }
        }
    }

    struct SustainedPayloadFlow final
    {
        Net::io_context& Ioc;
        Runtime::TcpListener& Listener;
        VmessTcpEchoOwner& Echo;
        SustainedPayloadResult& Result;
    };

    /** @brief 驱动一次连接、固定轮次往返和完整生命周期收口。 */
    auto RunSustainedPayloadFlow(SustainedPayloadFlow Flow) -> Net::awaitable<void>
    {
        std::exception_ptr FirstFailure;
        std::shared_ptr<Vmess::Conn<>> Proxy;
        try
        {
            auto Opened = co_await OpenProxy(Flow.Ioc, Flow.Listener);
            Flow.Result.Failure = Opened.Failure;
            Proxy = std::move(Opened.Proxy);
            if (Proxy && Flow.Result.Failure.Succeeded())
            {
                const auto CurrentExecutor = co_await Net::this_coro::executor;
                Flow.Result.SameExecutor = CurrentExecutor == Proxy->Executor();
                co_await RunPayloadIterations(Proxy, Flow.Result);
            }
            if (Proxy && Flow.Result.Failure.Succeeded())
            {
                co_await FinishPayloadFlow(Proxy, Flow.Result);
            }
        }
        catch (...)
        {
            FirstFailure = std::current_exception();
        }
        co_await CloseAndDrain(Proxy, Flow.Result, FirstFailure);
        CloseVmessConnection(Proxy, FirstFailure);
        co_await FinishVmessTcpFlow(Flow.Echo, Flow.Listener, FirstFailure);
    }

} // namespace

TEST(TcpListener, DISABLED_VmessTcpSustainedPayloadBench)
{
    Net::io_context Ioc;
    auto Echo = StartVmessTcpEcho(Ioc);
    const auto EchoPort = Echo.Acceptor->local_endpoint().port();
    auto State = std::make_shared<vmess_chain_state>(vmess_chain_state{Ioc.get_executor(), EchoPort});
    Runtime::TcpListener Listener(Runtime::TcpListener::Options{.Executor = Ioc.get_executor(),
        .Factory = VmessSessionFactory{State, Vmess::ServerConfig{TestUuid()}},
        .Publication = Prism::Testing::Runtime::MakeListenerTestPublication(Prism::GenerationId{147})});

    SustainedPayloadResult Result;
    Result.Payload = MakePayload();
    Result.Received.resize(PayloadSize);
    const auto Started = std::chrono::steady_clock::now();
    Prism::Testing::RunCoro(Ioc, RunSustainedPayloadFlow(SustainedPayloadFlow{Ioc, Listener, Echo, Result}));
    const auto Elapsed = std::chrono::duration<double>(std::chrono::steady_clock::now() - Started).count();

    const auto TransferBytes = Result.CompletedIterations * PayloadSize * 2U;
    const auto MiBPerSecond = static_cast<double>(TransferBytes) / (1024.0 * 1024.0) / Elapsed;
    std::printf("T147_VMESS_SUSTAINED iterations=%zu payload_bytes=%zu "
                "transfer_bytes=%llu wall_s=%.6f mib_s=%.6f completed=%zu\n",
        IterationCount, PayloadSize, static_cast<unsigned long long>(TransferBytes), Elapsed, MiBPerSecond,
        Result.CompletedIterations);
    RecordProperty("iterations", std::to_string(IterationCount));
    RecordProperty("payload_bytes", std::to_string(PayloadSize));
    RecordProperty("transfer_bytes", std::to_string(TransferBytes));
    RecordProperty("wall_seconds", std::to_string(Elapsed));

    EXPECT_TRUE(Result.Failure.Succeeded()) << Prism::Fault::Describe(Result.Failure.Code);
    EXPECT_TRUE(Result.SameExecutor);
    EXPECT_FALSE(Result.PayloadMismatch);
    EXPECT_EQ(Result.CompletedIterations, IterationCount);
    EXPECT_TRUE(Result.ShutdownDelivered);
    EXPECT_TRUE(Result.CleanEof);
    EXPECT_TRUE(Result.Closed);
    EXPECT_TRUE(Result.Drained);
    EXPECT_FALSE(*Echo.Failure);
}
