/**
 * @file XhttpPktBench.hpp
 * @brief XHTTP Packet-up 性能测试共用的负载驱动、超时看门狗与报告输出。
 */
#pragma once

#include <Prism/Infra/Executor/IoContextOwner.hpp>
#include <Prism/Protocols/Xhttp/StreamMatrix/StreamOne.hpp>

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
#include <string_view>
#include <utility>
#include <vector>

#ifdef _WIN32
#include <windows.h>
#endif

namespace XhttpPktBench
{
    /** @brief 默认预热字节数。 */
    inline constexpr std::size_t WarmupBytes = 8U * 1024U * 1024U;
    /** @brief 默认正式采样字节数。 */
    inline constexpr std::size_t MeasuredBytes = 64U * 1024U * 1024U;

    /** @brief 持有回环或内存流配对的两端载体。 */
    struct TransportPair final
    {
        /** @brief 客户端侧底层传输载体。 */
        SharedIoTransport Client;
        /** @brief 服务端侧底层传输载体。 */
        SharedIoTransport Server;
    };

    /** @brief 记录预热和正式采样共用的进程信息。 */
    struct ProcessInfo final
    {
        /** @brief 测试进程使用的 CPU 亲和性掩码。 */
        std::uint64_t AffinityMask{0};
        /** @brief 测试进程的 ID。 */
        std::uint32_t Id{0};
    };

    /** @brief 保存上传场景的传输、TLS 配置与阶段结果。 */
    struct UploadState final
    {
        SharedIoTransport ClientRaw;
        SharedIoTransport ServerRaw;
        SharedIoTransport ClientTransport;
        SharedIoTransport ServerTransport;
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

    /** @brief 保存上传性能采样的吞吐、CPU 与正确性结果。 */
    struct PerfResult final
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

    /** @brief 查询当前进程累计内核与用户态 CPU 秒数。 */
    [[nodiscard]] inline auto ProcessCpuSeconds()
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

    /** @brief 构造确定性上传测试载荷。 */
    [[nodiscard]] inline auto MakePayload(const std::size_t Size)
        -> std::string
    {
        std::string Payload(Size, '\0');
        for (std::size_t Index = 0; Index < Payload.size(); ++Index)
            Payload[Index] = static_cast<char>((Index * 131U + 17U) & 0xFFU);
        return Payload;
    }

    /** @brief 根据环境变量可选设置测试进程 CPU 亲和掩码与高优先级。 */
    [[nodiscard]] inline auto ConfigureProcessAffinity(const char* EnvName)
        -> ProcessInfo
    {
        ProcessInfo Info{};
#ifdef _WIN32
        Info.Id = static_cast<std::uint32_t>(::GetCurrentProcessId());
        const char* Text = std::getenv(EnvName);
        if (Text == nullptr || *Text == '\0')
            return Info;
        char* End = nullptr;
        const auto Requested = std::strtoull(Text, &End, 0);
        if (End == Text || *End != '\0' || Requested == 0)
            throw std::runtime_error(std::string("invalid ") + EnvName);
        if (::SetProcessAffinityMask(::GetCurrentProcess(), static_cast<DWORD_PTR>(Requested)) == 0)
            throw std::runtime_error("SetProcessAffinityMask failed");
        (void)::SetPriorityClass(::GetCurrentProcess(), HIGH_PRIORITY_CLASS);
        (void)::SetThreadPriority(::GetCurrentThread(), THREAD_PRIORITY_HIGHEST);
        DWORD_PTR ProcessMask = 0;
        DWORD_PTR SystemMask = 0;
        if (::GetProcessAffinityMask(::GetCurrentProcess(), &ProcessMask, &SystemMask) == 0)
            throw std::runtime_error("GetProcessAffinityMask failed");
        Info.AffinityMask = static_cast<std::uint64_t>(ProcessMask);
#else
        (void)EnvName;
#endif
        return Info;
    }

    /** @brief 通知客户端服务端已结束读取或进入失败路径。 */
    inline auto SignalServerDone(const std::shared_ptr<UploadState>& State)
        -> void
    {
        if (State && State->ServerDone)
            (void)State->ServerDone->try_send(boost::system::error_code{});
    }

    /** @brief 主动关闭在途传输及底层载体以解除阻塞等待。 */
    inline auto ForceCloseTransports(const std::shared_ptr<UploadState>& State) noexcept
        -> void
    {
        if (!State)
            return;
        if (State->ClientTransport)
            (void)State->ClientTransport->Close();
        if (State->ServerTransport)
            (void)State->ServerTransport->Close();
        if (State->ClientRaw)
            (void)State->ClientRaw->Close();
        if (State->ServerRaw)
            (void)State->ServerRaw->Close();
        if (State->ServerDone)
            State->ServerDone->close();
    }

    /** @brief 在服务端接受 XHTTP 会话、校验上传负载并排空。 */
    inline auto RunUploadServer(std::shared_ptr<UploadState> State)
        -> Net::awaitable<void>
    {
        *State->ServerSucceeded = false;
        State->ServerStage = "accept:start";
        auto Accepted = co_await Xhttp::Accept(Xhttp::AcceptRequest{State->ServerRaw, *State->ServerContext,
            Xhttp::Config{.Path = "/xhttp", .Mode = "PacketUp"}});
        if (!Accepted)
        {
            State->ServerStage = "accept:failed";
            State->ServerError = ErrorText(Prism::Fault::ToNative(Accepted.error()));
            SignalServerDone(State);
            co_return;
        }
        auto Transport = std::move(Accepted->Transport);
        State->ServerTransport = Transport;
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
            State->ServerStage = "read:complete";
        else
            State->ServerStage = "content:mismatch";
        SignalServerDone(State);
        const auto Retired = co_await CloseAndDrainXhttp(Transport);
        if (!Retired)
        {
            *State->ServerSucceeded = false;
            State->ServerStage = "retire:failed";
            State->ServerRetirementError = ErrorText(Prism::Fault::ToNative(Retired.error()));
        }
    }

    /** @brief 在客户端连接 XHTTP、批量上传并等待服务端确认。 */
    inline auto RunUploadClient(std::shared_ptr<UploadState> State)
        -> Net::awaitable<void>
    {
        *State->ClientSucceeded = false;
        State->ClientStage = "connect:start";
        auto Connected = co_await Xhttp::Connect(Xhttp::ClientConnectRequest{State->ClientRaw,
            State->ClientContext.get(), Xhttp::Config{.Path = "/xhttp", .Mode = "PacketUp"}, "example.com"});
        if (!Connected)
        {
            State->ClientStage = "connect:failed";
            State->ClientError = ErrorText(Prism::Fault::ToNative(Connected.error()));
            co_return;
        }
        auto Transport = std::move(*Connected);
        State->ClientTransport = Transport;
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

    /** @brief 超时后主动关闭底层及会话传输以打断等待。 */
    inline auto RunActiveWatchdog(Net::any_io_executor Executor, const std::chrono::seconds Timeout,
        std::shared_ptr<UploadState> State)
        -> Net::awaitable<void>
    {
        Net::steady_timer Timer(Executor);
        Timer.expires_after(Timeout);
        boost::system::error_code ErrorCode;
        co_await Timer.async_wait(Net::redirect_error(Net::use_awaitable, ErrorCode));
        if (!ErrorCode)
        {
            *State->TimedOut = true;
            ForceCloseTransports(State);
        }
    }

    /** @brief 运行双端上传并受看门狗和有界退休约束。 */
    inline auto RunUploadScenario(std::shared_ptr<UploadState> State)
        -> Net::awaitable<void>
    {
        using namespace Net::experimental::awaitable_operators;
        const auto Executor = co_await Net::this_coro::executor;
        auto Pair = [&]() -> Net::awaitable<void>
        {
            auto Client = Net::co_spawn(Executor, RunUploadClient(State), Net::use_awaitable);
            auto Server = Net::co_spawn(Executor, RunUploadServer(State), Net::use_awaitable);
            co_await (std::move(Client) && std::move(Server));
        };
        auto PairTask = Net::co_spawn(Executor, Pair(), Net::use_awaitable);
        auto Watchdog =
            Net::co_spawn(Executor, RunActiveWatchdog(Executor, std::chrono::seconds(120), State),
                Net::use_awaitable);
        try
        {
            auto Race = co_await (std::move(PairTask) || std::move(Watchdog));
            if (Race.index() != 0)
            {
                *State->TimedOut = true;
                State->Exception = "timeout";
                ForceCloseTransports(State);
            }
        }
        catch (...)
        {
            *State->ClientSucceeded = false;
            *State->ServerSucceeded = false;
            State->Exception = "pair:exception";
            ForceCloseTransports(State);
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

    /**
     * @brief 运行一轮 XHTTP Packet-up 上传采样并检查退休计数。
     * @tparam MakePairFn 创建底层传输配对协程的可调用对象。
     * @param[out] Result 本轮耗时、吞吐、CPU 与状态结果。
     * @param Bytes 本轮上传字节数。
     * @param Process 当前进程信息。
     * @param MakePair 接收执行器、返回 `Net::awaitable<TransportPair>` 的工厂。
     * @param ConfigureServerSsl 可选的服务端 SSL_CTX 配置回调（例如 ALPN 选择）。
     */
    template <typename MakePairFn, typename ConfigureSslFn>
    inline auto RunSample(PerfResult& Result, const std::size_t Bytes, const ProcessInfo& Process,
        MakePairFn&& MakePair, ConfigureSslFn&& ConfigureServerSsl)
        -> void
    {
        const auto CloseStore = std::make_shared<Prism::Executor::CloseStore>();
        const auto Owner = Prism::Executor::IoContextOwner::Create(CloseStore);
        const auto IoContext = std::shared_ptr<Net::io_context>(Owner, &Owner->Io);
        auto ServerContext = std::make_shared<SSL::context>(SSL::context::tlsv13);
        LoadSelfSigned(*ServerContext);
        ConfigureServerSsl(*ServerContext);
        auto ClientContext = std::make_shared<SSL::context>(SSL::context::tlsv13_client);
        ClientContext->set_verify_mode(SSL::verify_none);

        auto State = std::make_shared<UploadState>();
        State->ClientContext = std::move(ClientContext);
        State->ServerContext = std::move(ServerContext);
        State->Payload = MakePayload(Bytes);
        State->ServerDone = std::make_shared<Net::experimental::channel<void(boost::system::error_code)>>(
            IoContext->get_executor(), 1);

        auto Scenario = [&]() -> Net::awaitable<void>
        {
            const auto Executor = co_await Net::this_coro::executor;
            auto Pair = co_await MakePair(Executor);
            State->ClientRaw = std::move(Pair.Client);
            State->ServerRaw = std::move(Pair.Server);
            co_await RunUploadScenario(State);
        };

        const auto CpuStarted = ProcessCpuSeconds();
        const auto Started = std::chrono::steady_clock::now();
        RunCoroutine(IoContext, Scenario());
        const auto Finished = std::chrono::steady_clock::now();
        const auto CpuFinished = ProcessCpuSeconds();
        CloseStore->Collect();
        EXPECT_EQ(CloseStore->Pending(), 0U);

        Result.Bytes = Bytes;
        Result.WallSeconds = std::chrono::duration<double>(Finished - Started).count();
        Result.CpuSeconds = (std::max)(0.0, CpuFinished - CpuStarted);
        Result.ThroughputMiBPerSecond =
            static_cast<double>(Bytes) / (1024.0 * 1024.0) / Result.WallSeconds;
        const auto GiB = static_cast<double>(Bytes) / (1024.0 * 1024.0 * 1024.0);
        if (GiB > 0.0)
            Result.CpuSecondsPerGiB = Result.CpuSeconds / GiB;
        else
            Result.CpuSecondsPerGiB = 0.0;
        Result.ClientSucceeded = *State->ClientSucceeded;
        Result.ServerSucceeded = *State->ServerSucceeded;
        Result.TimedOut = *State->TimedOut;
        Result.ClientStage = State->ClientStage;
        Result.ServerStage = State->ServerStage;
        Result.ClientError = State->ClientError;
        Result.ServerError = State->ServerError;
        Result.ServerRetirementError = State->ServerRetirementError;
        Result.Exception = State->Exception;
        Result.AffinityMask = Process.AffinityMask;
        Result.ProcessId = Process.Id;
    }

    /** @brief 将布尔值表示成 JSON 字面量。 */
    [[nodiscard]] inline auto JsonBoolean(const bool Value) noexcept
        -> const char*
    {
        if (Value)
            return "true";
        return "false";
    }

    /** @brief 按需写出性能结果 JSON 文件。 */
    [[nodiscard]] inline auto WriteResultFile(const char* EnvName, const PerfResult& Result)
        -> bool
    {
        const char* Path = std::getenv(EnvName);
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

    /** @brief 执行预热与正式采样，打印指标并校验全部断言。 */
    template <typename MakePairFn, typename ConfigureSslFn>
    inline auto ExecuteBulkUploadSuite(const char* AffinityEnv, const char* OutputEnv,
        const std::string_view WarmupLabel, const std::string_view PerfLabel,
        MakePairFn&& MakePair, ConfigureSslFn&& ConfigureServerSsl)
        -> void
    {
        const auto Process = ConfigureProcessAffinity(AffinityEnv);
        PerfResult Warmup;
        RunSample(Warmup, WarmupBytes, Process, MakePair, ConfigureServerSsl);
        std::cout << WarmupLabel << " pid=" << Warmup.ProcessId
                  << " affinity_mask=" << Warmup.AffinityMask << " bytes=" << Warmup.Bytes
                  << " wall_s=" << Warmup.WallSeconds << " client_succeeded=" << Warmup.ClientSucceeded
                  << " server_succeeded=" << Warmup.ServerSucceeded << " timed_out=" << Warmup.TimedOut
                  << " client_stage=" << Warmup.ClientStage << " server_stage=" << Warmup.ServerStage
                  << " client_error=" << Warmup.ClientError << " server_error=" << Warmup.ServerError
                  << " server_retirement_error=" << Warmup.ServerRetirementError
                  << " exception=" << Warmup.Exception << '\n';
        ASSERT_TRUE(Warmup.ClientSucceeded)
            << "stage=" << Warmup.ClientStage << " error=" << Warmup.ClientError
            << " exception=" << Warmup.Exception;
        ASSERT_TRUE(Warmup.ServerSucceeded)
            << "stage=" << Warmup.ServerStage << " error=" << Warmup.ServerError
            << " retirement=" << Warmup.ServerRetirementError << " exception=" << Warmup.Exception;
        ASSERT_FALSE(Warmup.TimedOut);

        PerfResult Result;
        RunSample(Result, MeasuredBytes, Process, MakePair, ConfigureServerSsl);
        std::cout << std::fixed << std::setprecision(9) << PerfLabel << " pid=" << Result.ProcessId
                  << " affinity_mask=" << Result.AffinityMask << " bytes=" << Result.Bytes
                  << " wall_s=" << Result.WallSeconds
                  << " throughput_mib_s=" << Result.ThroughputMiBPerSecond << " cpu_s=" << Result.CpuSeconds
                  << " cpu_s_per_gib=" << Result.CpuSecondsPerGiB
                  << " client_succeeded=" << Result.ClientSucceeded
                  << " server_succeeded=" << Result.ServerSucceeded << " timed_out=" << Result.TimedOut
                  << " client_stage=" << Result.ClientStage << " server_stage=" << Result.ServerStage
                  << " client_error=" << Result.ClientError << " server_error=" << Result.ServerError
                  << " server_retirement_error=" << Result.ServerRetirementError
                  << " exception=" << Result.Exception << '\n';
        EXPECT_TRUE(Result.ClientSucceeded)
            << "stage=" << Result.ClientStage << " error=" << Result.ClientError
            << " exception=" << Result.Exception;
        EXPECT_TRUE(Result.ServerSucceeded)
            << "stage=" << Result.ServerStage << " error=" << Result.ServerError
            << " retirement=" << Result.ServerRetirementError << " exception=" << Result.Exception;
        EXPECT_FALSE(Result.TimedOut);
        EXPECT_EQ(Result.Bytes, MeasuredBytes);
        EXPECT_GT(Result.ThroughputMiBPerSecond, 0.0);
        EXPECT_GT(Result.CpuSecondsPerGiB, 0.0);
        EXPECT_TRUE(WriteResultFile(OutputEnv, Result));
    }
} // namespace XhttpPktBench
