/**
 * @file VmessMt.cpp
 * @brief 检查 VMess 在不同线程数下的传输字节数和性能。
 * @details 一、二、四个线程分别驱动同一事件循环。
 * @note 计时包含工作线程创建和回收。
 */

#include <Prism/Network/Transport/Reliable.hpp>
#include <Prism/Protocols/Proxy/Vmess/Vmess.hpp>

#include <boost/asio.hpp>
#include <boost/asio/co_spawn.hpp>
#include <boost/asio/dispatch.hpp>
#include <boost/asio/experimental/awaitable_operators.hpp>
#include <boost/asio/experimental/concurrent_channel.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/ip/tcp.hpp>
#include <boost/asio/strand.hpp>
#include <boost/asio/use_awaitable.hpp>

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <exception>
#include <memory>
#include <span>
#include <thread>
#include <tuple>
#include <variant>
#include <vector>

namespace Net = boost::asio;

namespace
{
    using Clock = std::chrono::steady_clock;
    using Reliable = Prism::Transport::Reliable;
    using VmessAddress = Prism::Vmess::Address;
    using VmessAddressType = Prism::Vmess::AddressType;
    using VmessClientConfig = Prism::Vmess::ClientConfig;
    using VmessServerConfig = Prism::Vmess::ServerConfig;
    using ExecutorType = Net::any_io_executor;
    using ServerDoneChannel = Net::experimental::concurrent_channel<void(boost::system::error_code, bool)>;
    using ExitedChannel = Net::experimental::concurrent_channel<void(boost::system::error_code)>;

    /** @brief 保存各自执行域内可安全关闭的服务端与客户端资源。 */
    struct BenchResources
    {
        std::atomic_bool StopRequested{false};
        std::shared_ptr<Net::ip::tcp::socket> ServerSocket;
        Prism::SharedIoTransport ServerTransport;
        Prism::SharedIoTransport ServerConnection;
        Prism::SharedIoTransport ClientTransport;
        Prism::SharedIoTransport ClientConnection;
    };

    /** @brief 保存多线程 VMess 基准状态；借用的事件循环须覆盖相关协程及回调。 */
    struct BenchState
    {
        ExecutorType Executor;
        ExecutorType ServerStrand;
        ExecutorType ClientStrand;
        std::shared_ptr<Net::ip::tcp::acceptor> Acceptor;
        Net::io_context* IoContext{nullptr};
        std::size_t Total;
        std::size_t Block;
        std::array<std::uint8_t, 16> Uuid;
        std::shared_ptr<std::atomic_bool> Completed;
        std::shared_ptr<ServerDoneChannel> ServerDone;
        std::shared_ptr<ExitedChannel> ServerExited;
        std::shared_ptr<ExitedChannel> AllExited;
        std::shared_ptr<BenchResources> Resources;
        std::shared_ptr<std::atomic_bool> ServerReported;
        std::shared_ptr<std::atomic_int> ActiveWorkers;
        std::shared_ptr<std::atomic_bool> TimedOut;
    };

    [[nodiscard]] auto NowNs()
        -> std::int64_t
    {
        return std::chrono::duration_cast<std::chrono::nanoseconds>(Clock::now().time_since_epoch()).count();
    }

    auto CloseServerResourcesInDomain(const BenchState& State)
        -> void
    {
        if (!State.Resources)
        {
            return;
        }
        auto ServerConnection = std::move(State.Resources->ServerConnection);
        auto ServerTransport = std::move(State.Resources->ServerTransport);
        auto ServerSocket = std::move(State.Resources->ServerSocket);
        if (ServerConnection)
        {
            (void)ServerConnection->Cancel();
            (void)ServerConnection->Close();
        }
        if (ServerTransport)
        {
            (void)ServerTransport->Cancel();
            (void)ServerTransport->Close();
        }
        if (ServerSocket)
        {
            boost::system::error_code ErrorCode;
            ServerSocket->cancel(ErrorCode);
            ServerSocket->close(ErrorCode);
        }
        if (State.Acceptor)
        {
            boost::system::error_code ErrorCode;
            State.Acceptor->cancel(ErrorCode);
            State.Acceptor->close(ErrorCode);
        }
    }

    auto CloseClientResourcesInDomain(const BenchState& State)
        -> void
    {
        if (!State.Resources)
        {
            return;
        }
        auto ClientConnection = std::move(State.Resources->ClientConnection);
        auto ClientTransport = std::move(State.Resources->ClientTransport);
        if (ClientConnection)
        {
            (void)ClientConnection->Cancel();
            (void)ClientConnection->Close();
        }
        if (ClientTransport)
        {
            (void)ClientTransport->Cancel();
            (void)ClientTransport->Close();
        }
    }

    auto RequestCloseServer(const BenchState& State)
        -> void
    {
        if (!State.Resources)
        {
            return;
        }
        State.Resources->StopRequested.store(true, std::memory_order_release);
        Net::dispatch(State.ServerStrand, [State]() -> void { CloseServerResourcesInDomain(State); });
    }

    auto RequestCloseAll(const BenchState& State)
        -> void
    {
        if (!State.Resources)
        {
            return;
        }
        State.Resources->StopRequested.store(true, std::memory_order_release);
        Net::dispatch(State.ServerStrand, [State]() -> void { CloseServerResourcesInDomain(State); });
        Net::dispatch(State.ClientStrand, [State]() -> void { CloseClientResourcesInDomain(State); });
    }

    auto SignalServer(const BenchState& State, const bool Completed)
        -> void
    {
        if (State.ServerReported->exchange(true, std::memory_order_acq_rel))
        {
            return;
        }
        (void)State.ServerDone->try_send(boost::system::error_code{}, Completed);
    }

    auto NotifyWorkerExited(const BenchState& State)
        -> void
    {
        if (State.ActiveWorkers->fetch_sub(1, std::memory_order_acq_rel) == 1)
        {
            (void)State.AllExited->try_send(boost::system::error_code{});
        }
    }

    auto CompleteVmessServer(BenchState State, std::exception_ptr Exception)
        -> void
    {
        if (Exception)
        {
            State.Completed->store(false, std::memory_order_release);
            RequestCloseAll(State);
            SignalServer(State, false);
        }
        (void)State.ServerExited->try_send(boost::system::error_code{});
        NotifyWorkerExited(State);
    }

    auto CompleteVmessClient(BenchState State, std::exception_ptr Exception)
        -> void
    {
        if (Exception)
        {
            State.Completed->store(false, std::memory_order_release);
            RequestCloseAll(State);
            SignalServer(State, false);
        }
        NotifyWorkerExited(State);
    }

    auto CompleteVmessWatchdog(BenchState State, std::exception_ptr Exception)
        -> void
    {
        if (!Exception)
        {
            return;
        }
        State.TimedOut->store(true, std::memory_order_release);
        State.Completed->store(false, std::memory_order_release);
        RequestCloseAll(State);
        SignalServer(State, false);
        (void)State.ServerExited->try_send(boost::system::error_code{});
        (void)State.AllExited->try_send(boost::system::error_code{});
        if (State.IoContext)
        {
            State.IoContext->stop();
        }
    }

    [[nodiscard]] auto WaitForServer(BenchState State)
        -> Net::awaitable<bool>
    {
        using Net::experimental::awaitable_operators::operator||;
        Net::steady_timer Watchdog(State.ClientStrand);
        Watchdog.expires_after(std::chrono::seconds(5));
        auto DoneRace = co_await (
            State.ServerDone->async_receive(Net::use_awaitable) || Watchdog.async_wait(Net::use_awaitable));
        if (DoneRace.index() != 0U)
        {
            RequestCloseServer(State);
            co_return false;
        }

        const auto Completed = std::get<0>(DoneRace);
        Watchdog.expires_after(std::chrono::seconds(1));
        auto ExitRace = co_await (
            State.ServerExited->async_receive(Net::use_awaitable) || Watchdog.async_wait(Net::use_awaitable));
        if (ExitRace.index() != 0U)
        {
            RequestCloseServer(State);
            co_return false;
        }
        co_return Completed;
    }

    auto RunServer(BenchState State)
        -> Net::awaitable<void>
    {
        if (State.Resources->StopRequested.load(std::memory_order_acquire))
        {
            SignalServer(State, false);
            CloseServerResourcesInDomain(State);
            co_return;
        }
        auto Socket = std::make_shared<Net::ip::tcp::socket>(State.ServerStrand);
        State.Resources->ServerSocket = Socket;
        boost::system::error_code AcceptError;
        auto AcceptToken = Net::redirect_error(Net::use_awaitable, AcceptError);
        co_await State.Acceptor->async_accept(*Socket, AcceptToken);
        if (AcceptError || State.Resources->StopRequested.load(std::memory_order_acquire))
        {
            SignalServer(State, false);
            CloseServerResourcesInDomain(State);
            co_return;
        }

        auto Stream = std::make_shared<Reliable>(std::move(*Socket));
        State.Resources->ServerSocket.reset();
        State.Resources->ServerTransport = Stream;
        VmessServerConfig ServerConfig;
        ServerConfig.uuid = State.Uuid;
        auto AcceptResult = co_await Prism::Vmess::AcceptSession(std::move(Stream), ServerConfig);
        Prism::Vmess::AcceptedConnection* Accepted = nullptr;
        if (AcceptResult)
        {
            Accepted = std::get_if<Prism::Vmess::AcceptedConnection>(&*AcceptResult);
        }
        if (!AcceptResult || !Accepted || !Accepted->Connection ||
            State.Resources->StopRequested.load(std::memory_order_acquire))
        {
            if (Accepted && Accepted->Connection)
            {
                (void)Accepted->Connection->Close();
            }
            SignalServer(State, false);
            CloseServerResourcesInDomain(State);
            co_return;
        }
        const auto Connection = Accepted->Connection;
        State.Resources->ServerConnection = Connection;

        std::vector<std::uint8_t> Buffer(State.Block);
        std::size_t Done = 0;
        bool Failed = false;
        while (Done < State.Total)
        {
            const auto ReadSize = std::min(Buffer.size(), State.Total - Done);
            auto ReadWindow = std::span<std::byte>(reinterpret_cast<std::byte*>(Buffer.data()), ReadSize);
            const auto ReadResult = co_await Connection->ReadSome(ReadWindow);
            if (ReadResult.Bytes > ReadSize)
            {
                Failed = true;
                break;
            }
            Done += ReadResult.Bytes;
            if (ReadResult.Failure.Failed() || ReadResult.Bytes == 0)
            {
                Failed = true;
                break;
            }
        }

        CloseServerResourcesInDomain(State);
        const bool Completed = !Failed && Done == State.Total;
        State.Completed->store(Completed, std::memory_order_release);
        SignalServer(State, Completed);
    }

    auto RunClient(BenchState State, const std::uint16_t Port)
        -> Net::awaitable<void>
    {
        auto Stream = std::make_shared<Reliable>(State.ClientStrand);
        State.Resources->ClientTransport = Stream;
        const auto Endpoint = Net::ip::tcp::endpoint(Net::ip::address_v4::loopback(), Port);
        const auto ConnectError = co_await Stream->Connect(Endpoint);
        if (!ConnectError || State.Resources->StopRequested.load(std::memory_order_acquire))
        {
            CloseClientResourcesInDomain(State);
            RequestCloseServer(State);
            (void)co_await WaitForServer(State);
            co_return;
        }

        VmessClientConfig ClientConfig;
        ClientConfig.uuid = State.Uuid;
        const auto Target = VmessAddress{VmessAddressType::Domain, "t.internal", 443};
        auto ConnectResult = co_await Prism::Vmess::Connect(
            Prism::Vmess::ConnectParameters{std::move(Stream), ClientConfig, Target});
        if (!ConnectResult || !*ConnectResult ||
            State.Resources->StopRequested.load(std::memory_order_acquire))
        {
            if (ConnectResult && *ConnectResult)
            {
                (void)(*ConnectResult)->Close();
            }
            CloseClientResourcesInDomain(State);
            RequestCloseServer(State);
            const auto ServerCompleted = co_await WaitForServer(State);
            State.Completed->store(ServerCompleted, std::memory_order_release);
            co_return;
        }
        auto Connection = std::move(*ConnectResult);
        State.Resources->ClientConnection = Connection;

        const std::vector<std::uint8_t> Chunk(State.Block, 0x5A);
        std::size_t Done = 0;
        bool Failed = false;
        while (Done < State.Total)
        {
            const auto WriteSize = std::min(Chunk.size(), State.Total - Done);
            const auto WriteWindow =
                std::span<const std::byte>(reinterpret_cast<const std::byte*>(Chunk.data()), WriteSize);
            std::size_t BlockWritten = 0;
            while (BlockWritten < WriteSize)
            {
                const auto Remaining = WriteWindow.subspan(BlockWritten);
                const auto WriteResult = co_await Connection->WriteSome(Remaining);
                if (WriteResult.Bytes > Remaining.size())
                {
                    Failed = true;
                    break;
                }
                BlockWritten += WriteResult.Bytes;
                Done += WriteResult.Bytes;
                if (WriteResult.Failure.Failed() || WriteResult.Bytes == 0)
                {
                    Failed = true;
                    break;
                }
            }
            if (Failed)
            {
                break;
            }
        }

        if (Failed)
        {
            CloseClientResourcesInDomain(State);
            RequestCloseServer(State);
        }
        const auto ServerCompleted = co_await WaitForServer(State);
        CloseClientResourcesInDomain(State);
        State.Completed->store(!Failed && Done == State.Total && ServerCompleted, std::memory_order_release);
    }

    auto RunVmessWatchdog(BenchState State)
        -> Net::awaitable<void>
    {
        using Net::experimental::awaitable_operators::operator||;
        Net::steady_timer Timer(State.Executor);
        Timer.expires_after(std::chrono::seconds(30));
        auto Race = co_await (
            State.AllExited->async_receive(Net::use_awaitable) || Timer.async_wait(Net::use_awaitable));
        if (Race.index() == 0U || State.ActiveWorkers->load(std::memory_order_acquire) <= 0)
        {
            co_return;
        }
        State.TimedOut->store(true, std::memory_order_release);
        State.Completed->store(false, std::memory_order_release);
        RequestCloseAll(State);
        SignalServer(State, false);
        (void)State.ServerExited->try_send(boost::system::error_code{});
        Timer.expires_after(std::chrono::seconds(1));
        (void)co_await (
            State.AllExited->async_receive(Net::use_awaitable) || Timer.async_wait(Net::use_awaitable));
        if (State.ActiveWorkers->load(std::memory_order_acquire) > 0 && State.IoContext)
        {
            State.IoContext->stop();
        }
    }

    [[nodiscard]] auto Bench(const std::size_t Total, const std::size_t Block, const int ThreadCount)
        -> std::int64_t
    {
        Net::io_context IoContext;
        const auto Executor = IoContext.get_executor();
        const ExecutorType ServerStrand = Net::make_strand(IoContext);
        const ExecutorType ClientStrand = Net::make_strand(IoContext);
        auto Acceptor = std::make_shared<Net::ip::tcp::acceptor>(ServerStrand,
            Net::ip::tcp::endpoint(Net::ip::tcp::v4(), 0));
        const auto Port = Acceptor->local_endpoint().port();
        const auto Uuid = std::array<std::uint8_t, 16>{0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99,
            0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x00};
        const auto Completed = std::make_shared<std::atomic_bool>(false);
        const auto ServerDone = std::make_shared<ServerDoneChannel>(Executor, 1);
        const auto ServerExited = std::make_shared<ExitedChannel>(Executor, 1);
        const auto AllExited = std::make_shared<ExitedChannel>(Executor, 1);
        BenchState State{Executor, ServerStrand, ClientStrand, Acceptor, &IoContext, Total, Block, Uuid,
            Completed, ServerDone, ServerExited, AllExited};
        State.Resources = std::make_shared<BenchResources>();
        State.ServerReported = std::make_shared<std::atomic_bool>(false);
        State.ActiveWorkers = std::make_shared<std::atomic_int>(2);
        State.TimedOut = std::make_shared<std::atomic_bool>(false);
        const auto Start = NowNs();
        Net::co_spawn(Executor, RunVmessWatchdog(State),
            [State](std::exception_ptr Exception) { CompleteVmessWatchdog(State, std::move(Exception)); });
        Net::co_spawn(ServerStrand, RunServer(State),
            [State](std::exception_ptr Exception) { CompleteVmessServer(State, std::move(Exception)); });
        Net::co_spawn(ClientStrand, RunClient(State, Port),
            [State](std::exception_ptr Exception) { CompleteVmessClient(State, std::move(Exception)); });

        std::vector<std::thread> WorkerThreads;
        WorkerThreads.reserve(static_cast<std::size_t>(std::max(ThreadCount, 1)));
        bool Launching = true;
        for (int ThreadIndex = 0; ThreadIndex < ThreadCount && Launching; ++ThreadIndex)
        {
            try
            {
                WorkerThreads.emplace_back([&IoContext]() -> void { IoContext.run(); });
            }
            catch (...)
            {
                State.TimedOut->store(true, std::memory_order_release);
                State.Completed->store(false, std::memory_order_release);
                RequestCloseAll(State);
                IoContext.stop();
                Launching = false;
            }
        }
        for (auto& WorkerThread : WorkerThreads)
        {
            WorkerThread.join();
        }
        if (State.ActiveWorkers->load(std::memory_order_acquire) > 0)
        {
            CloseServerResourcesInDomain(State);
            CloseClientResourcesInDomain(State);
        }
        if (State.TimedOut->load(std::memory_order_acquire) || !Completed->load(std::memory_order_acquire))
        {
            return 0;
        }
        return NowNs() - Start;
    }
} // namespace

auto main()
    -> int
{
    std::setvbuf(stdout, nullptr, _IOLBF, 0);
    constexpr std::size_t Total = 256ULL * 1024 * 1024;

    for (const std::size_t Block : {16384UL, 65535UL})
    {
        for (const auto ThreadCount : {1, 2, 4})
        {
            std::array<std::int64_t, 3> Samples{};
            for (std::size_t SampleIndex = 0; SampleIndex < Samples.size(); ++SampleIndex)
            {
                Samples[SampleIndex] = Bench(Total, Block, ThreadCount);
            }
            std::sort(Samples.begin(), Samples.end());
            const auto MedianNs = Samples[1];
            if (MedianNs <= 0)
            {
                std::printf("FAIL vmess chunk=%zu 线程=%d: 数据面未完成运行\n", Block, ThreadCount);
                return 1;
            }
            const double MiBPerSecond = (Total / 1024.0 / 1024.0) / (static_cast<double>(MedianNs) / 1e9);
            std::printf("vmess chunk=%6zu 线程=%d: med=%7.2f ms  => %8.1f MiB/s (%8.1f Mbps)\n", Block,
                ThreadCount, static_cast<double>(MedianNs) / 1e6, MiBPerSecond,
                MiBPerSecond * (8.0 * 1024.0 * 1024.0 / 1'000'000.0));
            if (MiBPerSecond < 50.0)
            {
                std::printf("FAIL vmess chunk=%zu 线程=%d: 吞吐低于门槛\n", Block, ThreadCount);
                return 1;
            }
        }
    }
    std::printf("VmessMultiThread: ALL PASS\n");
    return 0;
}
