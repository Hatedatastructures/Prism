/**
 * @file XhttpSocketPkt.cpp
 * @brief 测量真实回环 TCP/TLS/HTTP2 上的 XHTTP Packet-up 批量上传。
 */

#include <Prism/Network/Transport/Reliable.hpp>
#include <Prism/Protocols/Xhttp/StreamMatrix/StreamOne.hpp>

#include <boost/asio/ip/tcp.hpp>

#include <algorithm>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <memory>
#include <stdexcept>
#include <string>
#include <TestSupport/Clients/Xhttp/ClientConnect.hpp>
#include <vector>

#ifdef _WIN32
#include <windows.h>
#endif

namespace
{
    constexpr std::size_t SocketWarmupBytes = 8U * 1024U * 1024U;
    constexpr std::size_t SocketMeasuredBytes = 64U * 1024U * 1024U;

    /** @brief 保存 socket 上传性能测试的传输、TLS 配置和运行状态。 */
    struct SocketUploadState final
    {
        SharedIoTransport ClientRaw;
        SharedIoTransport ServerRaw;
        SharedSslContext ClientContext;
        SharedSslContext ServerContext;
        std::string Payload;
        std::shared_ptr<bool> ClientSucceeded{std::make_shared<bool>(false)};
        std::shared_ptr<bool> ServerSucceeded{std::make_shared<bool>(false)};
        std::shared_ptr<bool> TimedOut{std::make_shared<bool>(false)};
        std::shared_ptr<Net::experimental::channel<void(boost::system::error_code)>> ServerDone;
        std::string ClientStage;
        std::string ServerStage;
        std::string ClientError;
        std::string ServerError;
        std::string ServerRetirementError;
        std::string Exception;
    };

    /** @brief 保存 socket 上传的吞吐、CPU 和正确性结果。 */
    struct SocketPerfResult final
    {
        std::size_t Bytes{0};
        double WallSeconds{0.0};
        double ThroughputMiBPerSecond{0.0};
        double CpuSeconds{0.0};
        double CpuSecondsPerGiB{0.0};
        bool ClientSucceeded{false};
        bool ServerSucceeded{false};
        bool TimedOut{false};
        std::string ClientStage;
        std::string ServerStage;
        std::string ClientError;
        std::string ServerError;
        std::string ServerRetirementError;
        std::string Exception;
        std::uint64_t AffinityMask{0};
        std::uint32_t ProcessId{0};
    };

    /** @brief 持有回环连接的客户端和服务端载体。 */
    struct TcpPair final
    {
        SharedIoTransport Client;
        SharedIoTransport Server;
    };

    /** @brief 指定 socket 采样的字节数、亲和掩码和进程标识。 */
    struct SocketSampleInput final
    {
        std::size_t Bytes{0};
        std::uint64_t AffinityMask{0};
        std::uint32_t ProcessId{0};
    };

    [[nodiscard]] auto ProcessCpuSeconds()
        -> double
    {
#ifdef _WIN32
        FILETIME Creation;
        FILETIME Exit;
        FILETIME Kernel;
        FILETIME User;
        if (::GetProcessTimes(::GetCurrentProcess(), &Creation, &Exit, &Kernel, &User) == 0)
            throw std::runtime_error("GetProcessTimes failed");
        const auto ToTicks = [](const FILETIME& Value)
        {
            ULARGE_INTEGER Ticks;
            Ticks.LowPart = Value.dwLowDateTime;
            Ticks.HighPart = Value.dwHighDateTime;
            return Ticks.QuadPart;
        };
        return static_cast<double>(ToTicks(Kernel) + ToTicks(User)) / 10000000.0;
#else
        return static_cast<double>(std::clock()) / static_cast<double>(CLOCKS_PER_SEC);
#endif
    }

    [[nodiscard]] auto MakePayload(const std::size_t Size)
        -> std::string
    {
        std::string Payload(Size, '\0');
        for (std::size_t Index = 0; Index < Payload.size(); ++Index)
            Payload[Index] = static_cast<char>((Index * 131U + 17U) & 0xFFU);
        return Payload;
    }

    [[nodiscard]] auto ConfigureProcessAffinity()
        -> std::uint64_t
    {
#ifdef _WIN32
        const char* Text = std::getenv("PRISM_XHTTP_PACKET_SOCKET_AFFINITY");
        if (Text == nullptr || *Text == '\0')
            return 0;
        char* End = nullptr;
        const auto Requested = std::strtoull(Text, &End, 0);
        if (End == Text || *End != '\0' || Requested == 0)
            throw std::runtime_error("invalid PRISM_XHTTP_PACKET_SOCKET_AFFINITY");
        if (::SetProcessAffinityMask(::GetCurrentProcess(), static_cast<DWORD_PTR>(Requested)) == 0)
            throw std::runtime_error("SetProcessAffinityMask failed");
        (void)::SetPriorityClass(::GetCurrentProcess(), HIGH_PRIORITY_CLASS);
        (void)::SetThreadPriority(::GetCurrentThread(), THREAD_PRIORITY_HIGHEST);
        DWORD_PTR ProcessMask = 0;
        DWORD_PTR SystemMask = 0;
        if (::GetProcessAffinityMask(::GetCurrentProcess(), &ProcessMask, &SystemMask) == 0)
            throw std::runtime_error("GetProcessAffinityMask failed");
        return static_cast<std::uint64_t>(ProcessMask);
#else
        return 0;
#endif
    }

    [[nodiscard]] auto CurrentProcessId()
        -> std::uint32_t
    {
#ifdef _WIN32
        return static_cast<std::uint32_t>(::GetCurrentProcessId());
#else
        return 0;
#endif
    }

    [[nodiscard]] auto MakeTcpPair(Net::any_io_executor Executor)
        -> Net::awaitable<TcpPair>
    {
        Net::ip::tcp::acceptor Acceptor(Executor, {Net::ip::address_v4::loopback(), 0});
        Net::ip::tcp::socket Client(Executor);
        co_await Client.async_connect(Acceptor.local_endpoint(), Net::use_awaitable);
        auto Server = co_await Acceptor.async_accept(Net::use_awaitable);
        Client.set_option(Net::ip::tcp::no_delay(true));
        Server.set_option(Net::ip::tcp::no_delay(true));
        co_return TcpPair{Prism::Transport::MakeReliable(std::move(Client)),
            Prism::Transport::MakeReliable(std::move(Server))};
    }

    auto SelectH2(::SSL*, const unsigned char** Output, unsigned char* OutputLength,
        const unsigned char* Input, const unsigned int InputLength, void*)
        -> int
    {
        static constexpr unsigned char H2[] = {2, 'h', '2'};
        for (unsigned int Offset = 0; Offset + H2[0] < InputLength; Offset += Input[Offset] + 1U)
        {
            if (Input[Offset] == H2[0] && std::memcmp(Input + Offset + 1U, H2 + 1U, H2[0]) == 0)
            {
                *Output = Input + Offset + 1U;
                *OutputLength = H2[0];
                return SSL_TLSEXT_ERR_OK;
            }
        }
        return SSL_TLSEXT_ERR_NOACK;
    }

    /**
     * @brief 通知客户端服务端已完成读取或进入失败路径。
     * @param State 共享的本轮状态，允许为空。
     * @note 通知可能早于服务端退休，不代表读取和校验成功。
     */
    auto SignalServerDone(const std::shared_ptr<SocketUploadState>& State)
        -> void
    {
        if (State && State->ServerDone)
            (void)State->ServerDone->try_send(boost::system::error_code{});
    }

    auto RunUploadServer(std::shared_ptr<SocketUploadState> State)
        -> Net::awaitable<void>
    {
        *State->ServerSucceeded = false;
        State->ServerStage = "accept:start";
        auto Accepted = co_await Xhttp::Accept(Xhttp::AcceptRequest{std::move(State->ServerRaw),
            *State->ServerContext, Xhttp::Config{.Path = "/xhttp", .Mode = "PacketUp"}});
        if (!Accepted)
        {
            State->ServerStage = "accept:failed";
            State->ServerError = ErrorText(Prism::Fault::ToNative(Accepted.error()));
            SignalServerDone(State);
            co_return;
        }
        auto Transport = std::move(Accepted->Transport);
        State->ServerStage = "read:start";
        std::vector<std::byte> Received(State->Payload.size());
        const auto Read = co_await Transport->ReadExact(Received);
        if (Read.Failure.Failed() || Read.Bytes != Received.size())
        {
            State->ServerStage = "read:failed";
            if (Read.Failure.Failed())
            {
                State->ServerError = ErrorText(Prism::Fault::ToNative(Read.Failure));
            }
            else
            {
                State->ServerError =
                    ErrorText(Prism::Fault::ToNative(Prism::Fault::Failure{Prism::Fault::Code::IoError}));
            }
            SignalServerDone(State);
            (void)co_await CloseAndDrainXhttp(Transport);
            co_return;
        }
        const auto Expected = std::span<const std::byte>(
            reinterpret_cast<const std::byte*>(State->Payload.data()), State->Payload.size());
        *State->ServerSucceeded = std::memcmp(Received.data(), Expected.data(), Received.size()) == 0;
        if (*State->ServerSucceeded)
        {
            State->ServerStage = "read:complete";
        }
        else
        {
            State->ServerStage = "content:mismatch";
        }
        SignalServerDone(State);
        const auto Retired = co_await CloseAndDrainXhttp(Transport);
        if (!Retired)
        {
            *State->ServerSucceeded = false;
            State->ServerStage = "retire:failed";
            State->ServerRetirementError = ErrorText(Prism::Fault::ToNative(Retired.error()));
        }
    }

    auto RunUploadClient(std::shared_ptr<SocketUploadState> State)
        -> Net::awaitable<void>
    {
        *State->ClientSucceeded = false;
        State->ClientStage = "connect:start";
        auto Connected = co_await Xhttp::Connect(Xhttp::ClientConnectRequest{std::move(State->ClientRaw),
            State->ClientContext.get(), Xhttp::Config{.Path = "/xhttp", .Mode = "PacketUp"}, "example.com"});
        if (!Connected)
        {
            State->ClientStage = "connect:failed";
            State->ClientError = ErrorText(Prism::Fault::ToNative(Connected.error()));
            co_return;
        }
        auto Transport = std::move(*Connected);
        State->ClientStage = "write:start";
        const auto Payload = std::span<const std::byte>(
            reinterpret_cast<const std::byte*>(State->Payload.data()), State->Payload.size());
        const auto Write = co_await Transport->WriteExact(Payload);
        if (Write.Failure.Failed() || Write.Bytes != Payload.size())
        {
            State->ClientStage = "write:failed";
            if (Write.Failure.Failed())
            {
                State->ClientError = ErrorText(Prism::Fault::ToNative(Write.Failure));
            }
            else
            {
                State->ClientError =
                    ErrorText(Prism::Fault::ToNative(Prism::Fault::Failure{Prism::Fault::Code::IoError}));
            }
            (void)co_await CloseAndDrainXhttp(Transport);
            co_return;
        }
        State->ClientStage = "server:wait";
        boost::system::error_code DoneError;
        (void)co_await State->ServerDone->async_receive(Net::redirect_error(Net::use_awaitable, DoneError));
        State->ClientStage = "write:complete";
        *State->ClientSucceeded = !DoneError;
        const auto Retired = co_await CloseAndDrainXhttp(Transport);
        if (!Retired)
        {
            *State->ClientSucceeded = false;
            State->ClientStage = "retire:failed";
            State->ClientError = ErrorText(Prism::Fault::ToNative(Retired.error()));
        }
    }

    auto RunUploadPair(std::shared_ptr<SocketUploadState> State)
        -> Net::awaitable<void>
    {
        const auto Executor = co_await Net::this_coro::executor;
        auto Client = Net::co_spawn(Executor, RunUploadClient(State), Net::use_awaitable);
        auto Server = Net::co_spawn(Executor, RunUploadServer(State), Net::use_awaitable);
        co_await (std::move(Client) && std::move(Server));
    }

    auto RunUploadScenario(std::shared_ptr<SocketUploadState> State)
        -> Net::awaitable<void>
    {
        const auto Executor = co_await Net::this_coro::executor;
        auto Pair = Net::co_spawn(Executor, RunUploadPair(State), Net::use_awaitable);
        auto Watchdog = Net::co_spawn(Executor,
            RunWatchdog(Executor, std::chrono::seconds(120), State->TimedOut), Net::use_awaitable);
        try
        {
            auto Race = co_await (std::move(Pair) || std::move(Watchdog));
            if (Race.index() != 0)
            {
                *State->TimedOut = true;
                State->Exception = "timeout";
            }
        }
        catch (...)
        {
            *State->ClientSucceeded = false;
            *State->ServerSucceeded = false;
            State->Exception = "pair:exception";
        }
        if (State->ClientRaw)
        {
            const auto Retired = co_await CloseAndDrainXhttp(State->ClientRaw);
            if (!Retired)
                *State->ClientSucceeded = false;
        }
        if (State->ServerRaw)
        {
            const auto Retired = co_await CloseAndDrainXhttp(State->ServerRaw);
            if (!Retired)
                *State->ServerSucceeded = false;
        }
    }

    auto RunSocketScenario(std::shared_ptr<SocketUploadState> State)
        -> Net::awaitable<void>
    {
        const auto Executor = co_await Net::this_coro::executor;
        auto Pair = co_await MakeTcpPair(Executor);
        State->ClientRaw = std::move(Pair.Client);
        State->ServerRaw = std::move(Pair.Server);
        co_await RunUploadScenario(State);
    }

    /**
     * @brief 运行一轮回环 XHTTP 上传并记录结果。
     * @param[out] Result 接收本轮计时及两端状态。
     * @param Input 上传字节数及进程信息。
     */
    auto RunSocketSample(SocketPerfResult& Result, const SocketSampleInput& Input)
        -> void
    {
        auto IoContext = std::make_shared<Net::io_context>();
        auto ServerContext = std::make_shared<SSL::context>(SSL::context::tlsv13);
        LoadSelfSigned(*ServerContext);
        SSL_CTX_set_alpn_select_cb(ServerContext->native_handle(), SelectH2, nullptr);
        auto ClientContext = std::make_shared<SSL::context>(SSL::context::tlsv13_client);
        ClientContext->set_verify_mode(SSL::verify_none);
        auto State = std::make_shared<SocketUploadState>();
        State->ClientContext = std::move(ClientContext);
        State->ServerContext = std::move(ServerContext);
        State->Payload = MakePayload(Input.Bytes);
        State->ServerDone = std::make_shared<Net::experimental::channel<void(boost::system::error_code)>>(
            IoContext->get_executor(), 1);
        const auto CpuStarted = ProcessCpuSeconds();
        // 样本墙钟包含建连、握手、上传和退休，不含证书及负载准备。
        const auto Started = std::chrono::steady_clock::now();
        RunCoroutine(IoContext, RunSocketScenario(State));
        const auto Finished = std::chrono::steady_clock::now();
        const auto CpuFinished = ProcessCpuSeconds();
        Result.Bytes = Input.Bytes;
        Result.WallSeconds = std::chrono::duration<double>(Finished - Started).count();
        Result.CpuSeconds = (std::max)(0.0, CpuFinished - CpuStarted);
        Result.ThroughputMiBPerSecond =
            static_cast<double>(Input.Bytes) / (1024.0 * 1024.0) / Result.WallSeconds;
        const auto GiB = static_cast<double>(Input.Bytes) / (1024.0 * 1024.0 * 1024.0);
        if (GiB > 0.0)
        {
            Result.CpuSecondsPerGiB = Result.CpuSeconds / GiB;
        }
        else
        {
            Result.CpuSecondsPerGiB = 0.0;
        }
        Result.ClientSucceeded = *State->ClientSucceeded;
        Result.ServerSucceeded = *State->ServerSucceeded;
        Result.TimedOut = *State->TimedOut;
        Result.ClientStage = State->ClientStage;
        Result.ServerStage = State->ServerStage;
        Result.ClientError = State->ClientError;
        Result.ServerError = State->ServerError;
        Result.ServerRetirementError = State->ServerRetirementError;
        Result.Exception = State->Exception;
        Result.AffinityMask = Input.AffinityMask;
        Result.ProcessId = Input.ProcessId;
    }

    /**
     * @brief 将布尔值表示为 JSON 字面量。
     * @param Value 待表示的布尔值。
     * @return 指向静态的 true 或 false 字面量。
     */
    [[nodiscard]] auto JsonBoolean(const bool Value) noexcept
        -> const char*
    {
        if (Value)
        {
            return "true";
        }
        return "false";
    }

    [[nodiscard]] auto WriteResultFile(const SocketPerfResult& Result)
        -> bool
    {
        const char* Path = std::getenv("PRISM_XHTTP_PACKET_SOCKET_PERF_OUTPUT");
        if (Path == nullptr || *Path == '\0')
            return true;
        std::ofstream Output(Path, std::ios::trunc);
        if (!Output)
            return false;
        Output << std::fixed << std::setprecision(9) << "{\n"
               << "  \"bytes\": " << Result.Bytes << ",\n"
               << "  \"pid\": " << Result.ProcessId << ",\n"
               << "  \"affinity_mask\": " << Result.AffinityMask << ",\n"
               << "  \"wall_seconds\": " << Result.WallSeconds << ",\n"
               << "  \"throughput_mib_s\": " << Result.ThroughputMiBPerSecond << ",\n"
               << "  \"cpu_seconds\": " << Result.CpuSeconds << ",\n"
               << "  \"cpu_seconds_per_gib\": " << Result.CpuSecondsPerGiB << ",\n"
               << "  \"client_succeeded\": " << JsonBoolean(Result.ClientSucceeded) << ",\n"
               << "  \"server_succeeded\": " << JsonBoolean(Result.ServerSucceeded) << ",\n"
               << "  \"timed_out\": " << JsonBoolean(Result.TimedOut) << ",\n"
               << "  \"client_stage\": " << std::quoted(Result.ClientStage) << ",\n"
               << "  \"server_stage\": " << std::quoted(Result.ServerStage) << ",\n"
               << "  \"client_error\": " << std::quoted(Result.ClientError) << ",\n"
               << "  \"server_error\": " << std::quoted(Result.ServerError) << ",\n"
               << "  \"server_retirement_error\": " << std::quoted(Result.ServerRetirementError) << ",\n"
               << "  \"exception\": " << std::quoted(Result.Exception) << "\n"
               << "}\n";
        return static_cast<bool>(Output);
    }
} // namespace

TEST(XhttpSplitPacketSocketPerf, TlsTcpHttp2PacketUpBulkUpload)
{
    const auto AffinityMask = ConfigureProcessAffinity();
    const auto ProcessId = CurrentProcessId();
    SocketPerfResult Warmup;
    RunSocketSample(Warmup, SocketSampleInput{SocketWarmupBytes, AffinityMask, ProcessId});
    std::cout << "XHTTP_SPLIT_PACKET_SOCKET_WARMUP"
              << " pid=" << Warmup.ProcessId << " affinity_mask=" << Warmup.AffinityMask
              << " bytes=" << Warmup.Bytes << " wall_s=" << Warmup.WallSeconds
              << " client_succeeded=" << Warmup.ClientSucceeded
              << " server_succeeded=" << Warmup.ServerSucceeded << " timed_out=" << Warmup.TimedOut
              << " client_stage=" << Warmup.ClientStage << " server_stage=" << Warmup.ServerStage
              << " client_error=" << Warmup.ClientError << " server_error=" << Warmup.ServerError
              << " server_retirement_error=" << Warmup.ServerRetirementError
              << " exception=" << Warmup.Exception << '\n';
    ASSERT_TRUE(Warmup.ClientSucceeded) << "stage=" << Warmup.ClientStage << " error=" << Warmup.ClientError
                                        << " exception=" << Warmup.Exception;
    ASSERT_TRUE(Warmup.ServerSucceeded)
        << "stage=" << Warmup.ServerStage << " error=" << Warmup.ServerError
        << " retirement=" << Warmup.ServerRetirementError << " exception=" << Warmup.Exception;
    ASSERT_FALSE(Warmup.TimedOut);

    SocketPerfResult Result;
    RunSocketSample(Result, SocketSampleInput{SocketMeasuredBytes, AffinityMask, ProcessId});
    std::cout << std::fixed << std::setprecision(9) << "XHTTP_SPLIT_PACKET_SOCKET_PERF"
              << " pid=" << Result.ProcessId << " affinity_mask=" << Result.AffinityMask
              << " bytes=" << Result.Bytes << " wall_s=" << Result.WallSeconds
              << " throughput_mib_s=" << Result.ThroughputMiBPerSecond << " cpu_s=" << Result.CpuSeconds
              << " cpu_s_per_gib=" << Result.CpuSecondsPerGiB
              << " client_succeeded=" << Result.ClientSucceeded
              << " server_succeeded=" << Result.ServerSucceeded << " timed_out=" << Result.TimedOut
              << " client_stage=" << Result.ClientStage << " server_stage=" << Result.ServerStage
              << " client_error=" << Result.ClientError << " server_error=" << Result.ServerError
              << " server_retirement_error=" << Result.ServerRetirementError
              << " exception=" << Result.Exception << '\n';
    EXPECT_TRUE(Result.ClientSucceeded) << "stage=" << Result.ClientStage << " error=" << Result.ClientError
                                        << " exception=" << Result.Exception;
    EXPECT_TRUE(Result.ServerSucceeded)
        << "stage=" << Result.ServerStage << " error=" << Result.ServerError
        << " retirement=" << Result.ServerRetirementError << " exception=" << Result.Exception;
    EXPECT_FALSE(Result.TimedOut);
    EXPECT_EQ(Result.Bytes, SocketMeasuredBytes);
    EXPECT_GT(Result.ThroughputMiBPerSecond, 0.0);
    EXPECT_GT(Result.CpuSecondsPerGiB, 0.0);
    EXPECT_TRUE(WriteResultFile(Result));
}
