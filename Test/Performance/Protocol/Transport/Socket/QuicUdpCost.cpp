/**
 * @file QuicUdpCost.cpp
 * @brief 比较 UDP 发送完成策略的开销。
 */

#include <boost/asio/co_spawn.hpp>
#include <boost/asio/experimental/channel.hpp>
#include <boost/asio/ip/udp.hpp>
#include <boost/asio/redirect_error.hpp>
#include <boost/asio/steady_timer.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <gtest/gtest.h>

#if defined(_WIN32)
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <Windows.h>
#endif

#include <algorithm>
#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <ctime>
#include <exception>
#include <span>
#include <vector>

namespace
{
    namespace Net = boost::asio;
    using Udp = Net::ip::udp;

    constexpr std::size_t TargetBytes = 32U * 1024U * 1024U;
    constexpr std::size_t FullDatagramBytes = 1472U;
    constexpr std::size_t SequenceBytes = sizeof(std::uint64_t);
    constexpr std::size_t FullDatagramCount = TargetBytes / FullDatagramBytes;
    constexpr std::size_t TailBytes = TargetBytes % FullDatagramBytes;
    constexpr std::size_t DatagramCount = FullDatagramCount + static_cast<unsigned int>(TailBytes != 0U);
    constexpr std::size_t RoundsPerProcess = 4U;
    constexpr std::size_t WindowSenders = 8U;
    constexpr auto RoundTimeout = std::chrono::seconds(30);
    constexpr std::byte PayloadFill{0x5A};

    static_assert(FullDatagramCount * FullDatagramBytes + TailBytes == TargetBytes);

    enum class SendArm : std::uint8_t
    {
        Serial,
        Window8,
        Immediate,
    };

    /** @brief 保存数据报轮次的待完成任务和接收状态。 */
    struct RoundState final
    {
        explicit RoundState(const std::size_t TaskCount) : Remaining(TaskCount), Seen(DatagramCount)
        {
        }

        std::size_t Remaining;
        std::vector<std::uint8_t> Seen;
        std::size_t Received{0U};
        std::size_t SendAttempts{0U};
        std::size_t SendCompletions{0U};
        std::size_t ImmediateAttempts{0U};
        std::size_t ImmediateSuccesses{0U};
        std::size_t ImmediateWouldBlock{0U};
        std::size_t AsyncFallbacks{0U};
        std::size_t BudgetYields{0U};
        std::size_t ConsecutiveImmediate{0U};
        std::size_t InFlight{0U};
        std::size_t MaxInFlight{0U};
        std::uint64_t Checksum{0U};
        bool Failed{false};
        bool TimedOut{false};
    };

    /** @brief 记录数据报发送轮次的次数、字节和耗时结果。 */
    struct RoundResult final
    {
        bool Success{false};
        std::size_t Bytes{0U};
        std::size_t Datagrams{0U};
        std::size_t SendAttempts{0U};
        std::size_t SendCompletions{0U};
        std::size_t ImmediateAttempts{0U};
        std::size_t ImmediateSuccesses{0U};
        std::size_t ImmediateWouldBlock{0U};
        std::size_t AsyncFallbacks{0U};
        std::size_t BudgetYields{0U};
        double ImmediateSuccessRate{0.0};
        std::size_t MaxInFlight{0U};
        int ReceiveBufferBytes{0};
        std::uint64_t Checksum{0U};
        double WallSeconds{0.0};
        double CpuSeconds{0.0};
        std::uint64_t CpuTicks{0U};
        double CpuTicksPerDatagram{0.0};
        double CpuTicksPerGiB{0.0};
        double CpuNanosecondsPerDatagram{0.0};
        double CpuSecondsPerGiB{0.0};
        double ThroughputMiBPerSecond{0.0};
    };

    /** @brief 借用数据报收发 socket 并保存对端和发送参数。 */
    struct SenderRequest final
    {
        Udp::socket& Sender;
        Udp::socket& Receiver;
        const Udp::endpoint& Peer;
        const std::vector<std::vector<std::byte>>& Payloads;
        std::size_t SenderIndex{0U};
        std::size_t SenderCount{1U};
        SendArm Arm{SendArm::Serial};
        RoundState& State;
    };

    [[nodiscard]] auto IsImmediateWouldBlock(const boost::system::error_code Error) noexcept
        -> bool
    {
        return Error == Net::error::would_block || Error == Net::error::try_again;
    }

    [[nodiscard]] auto ProcessCpuSeconds()
        -> double
    {
#if defined(_WIN32)
        FILETIME Creation{};
        FILETIME Exit{};
        FILETIME Kernel{};
        FILETIME User{};
        if (::GetProcessTimes(::GetCurrentProcess(), &Creation, &Exit, &Kernel, &User) == 0)
        {
            return 0.0;
        }
        const auto ToTicks = [](const FILETIME Value) -> std::uint64_t
        { return (static_cast<std::uint64_t>(Value.dwHighDateTime) << 32U) | Value.dwLowDateTime; };
        return static_cast<double>(ToTicks(Kernel) + ToTicks(User)) / 10000000.0;
#elif defined(__linux__)
        timespec Value{};
        if (clock_gettime(CLOCK_PROCESS_CPUTIME_ID, &Value) != 0)
        {
            return 0.0;
        }
        return static_cast<double>(Value.tv_sec) + static_cast<double>(Value.tv_nsec) / 1000000000.0;
#else
        return static_cast<double>(std::clock()) / static_cast<double>(CLOCKS_PER_SEC);
#endif
    }

    /**
     * @brief 读取当前进程的累计 CPU 计数。
     * @return Windows 返回周期数，Linux 返回 CPU 纳秒；这两个平台查询失败时返回零。
     * @note 其他平台直接将 clock 返回值转换为无符号整数。
     */
    [[nodiscard]] auto ProcessCpuTicks()
        -> std::uint64_t
    {
#if defined(_WIN32)
        ULONG64 Cycles = 0U;
        if (::QueryProcessCycleTime(::GetCurrentProcess(), &Cycles) == 0)
        {
            return 0U;
        }
        return static_cast<std::uint64_t>(Cycles);
#elif defined(__linux__)
        timespec Value{};
        if (clock_gettime(CLOCK_PROCESS_CPUTIME_ID, &Value) != 0)
        {
            return 0U;
        }
        return static_cast<std::uint64_t>(Value.tv_sec) * 1000000000ULL +
            static_cast<std::uint64_t>(Value.tv_nsec);
#else
        return static_cast<std::uint64_t>(std::clock());
#endif
    }

    [[nodiscard]] auto DatagramBytes(const std::size_t Sequence) noexcept
        -> std::size_t
    {
        if (Sequence < FullDatagramCount)
        {
            return FullDatagramBytes;
        }
        return TailBytes;
    }

    auto FillPayload(std::span<std::byte> Payload, const std::size_t Sequence) noexcept
        -> void
    {
        std::fill(Payload.begin(), Payload.end(), PayloadFill);
        for (std::size_t Index = 0U; Index < SequenceBytes; ++Index)
        {
            Payload[Index] =
                static_cast<std::byte>((static_cast<std::uint64_t>(Sequence) >> (Index * 8U)) & 0xFFU);
        }
    }

    [[nodiscard]] auto ReadSequence(const std::span<const std::byte> Payload) noexcept
        -> std::uint64_t
    {
        std::uint64_t Sequence = 0U;
        for (std::size_t Index = 0U; Index < SequenceBytes; ++Index)
        {
            Sequence |= static_cast<std::uint64_t>(std::to_integer<std::uint8_t>(Payload[Index]))
                << (Index * 8U);
        }
        return Sequence;
    }

    [[nodiscard]] auto MakePayloads()
        -> std::vector<std::vector<std::byte>>
    {
        std::vector<std::vector<std::byte>> Payloads;
        Payloads.reserve(DatagramCount);
        for (std::size_t Sequence = 0U; Sequence < DatagramCount; ++Sequence)
        {
            auto& Payload = Payloads.emplace_back(DatagramBytes(Sequence));
            FillPayload(Payload, Sequence);
        }
        return Payloads;
    }

    [[nodiscard]] auto ReceiverLoop(Udp::socket& Receiver, Udp::socket& Sender, RoundState& State)
        -> Net::awaitable<void>
    {
        std::array<std::byte, FullDatagramBytes> Buffer{};
        Udp::endpoint Source;
        while (State.Received < DatagramCount && !State.Failed)
        {
            boost::system::error_code Error;
            const auto Bytes = co_await Receiver.async_receive_from(Net::buffer(Buffer), Source,
                Net::redirect_error(Net::use_awaitable, Error));
            if (Error)
            {
                State.Failed = true;
                Sender.close();
                co_return;
            }
            if (Bytes < SequenceBytes ||
                Bytes != DatagramBytes(ReadSequence(std::span<const std::byte>(Buffer.data(), Bytes))))
            {
                State.Failed = true;
                Sender.close();
                co_return;
            }
            const auto Sequence = ReadSequence(std::span<const std::byte>(Buffer.data(), Bytes));
            if (Sequence >= DatagramCount || State.Seen[Sequence] != 0U)
            {
                State.Failed = true;
                Sender.close();
                co_return;
            }
            State.Seen[Sequence] = 1U;
            State.Checksum += Sequence;
            ++State.Received;
        }
    }

    [[nodiscard]] auto SenderLoop(SenderRequest Request)
        -> Net::awaitable<void>
    {
        constexpr std::size_t ImmediateBudget = 32U;
        for (std::size_t Sequence = Request.SenderIndex; Sequence < DatagramCount && !Request.State.Failed;
            Sequence += Request.SenderCount)
        {
            const auto& Payload = Request.Payloads[Sequence];
            ++Request.State.SendAttempts;
            ++Request.State.InFlight;
            Request.State.MaxInFlight = std::max(Request.State.MaxInFlight, Request.State.InFlight);
            boost::system::error_code Error;
            std::size_t Sent = 0U;
            bool CompletedImmediately = false;
            if (Request.Arm == SendArm::Immediate && Request.State.ConsecutiveImmediate < ImmediateBudget)
            {
                ++Request.State.ImmediateAttempts;
                Sent = Request.Sender.send_to(Net::buffer(Payload), Request.Peer, 0, Error);
                if (!Error && Sent == Payload.size())
                {
                    ++Request.State.ImmediateSuccesses;
                    ++Request.State.ConsecutiveImmediate;
                    CompletedImmediately = true;
                }
                else if (Error && IsImmediateWouldBlock(Error))
                {
                    ++Request.State.ImmediateWouldBlock;
                    Request.State.ConsecutiveImmediate = 0U;
                }
                else
                {
                    if (!Error)
                    {
                        Error = boost::system::errc::make_error_code(boost::system::errc::message_size);
                    }
                    Request.State.Failed = true;
                    Request.Receiver.close();
                    --Request.State.InFlight;
                    co_return;
                }
            }
            if (!CompletedImmediately)
            {
                if (Request.Arm == SendArm::Immediate)
                {
                    if (Request.State.ConsecutiveImmediate >= ImmediateBudget)
                    {
                        ++Request.State.BudgetYields;
                    }
                    else
                    {
                        ++Request.State.AsyncFallbacks;
                    }
                    Request.State.ConsecutiveImmediate = 0U;
                }
                Error.clear();
                Sent = co_await Request.Sender.async_send_to(Net::buffer(Payload), Request.Peer,
                    Net::redirect_error(Net::use_awaitable, Error));
            }
            --Request.State.InFlight;
            if (Error || Sent != Payload.size())
            {
                Request.State.Failed = true;
                Request.Receiver.close();
                co_return;
            }
            ++Request.State.SendCompletions;
        }
    }

    /**
     * @brief 运行一轮指定 UDP 发送方式并收集计数。
     * @param Arm 本轮使用的发送方式。
     * @return 本轮结果；套接字准备失败时返回默认失败结果。
     */
    [[nodiscard]] auto RunRound(const SendArm Arm)
        -> RoundResult
    {
        std::size_t SenderCount = 1U;
        if (Arm == SendArm::Window8)
        {
            SenderCount = WindowSenders;
        }
        const auto Payloads = MakePayloads();
        Net::io_context IoContext;
        Udp::socket Receiver(IoContext, Udp::v4());
        Udp::socket Sender(IoContext, Udp::v4());
        boost::system::error_code Error;
        Receiver.set_option(Net::socket_base::receive_buffer_size(64U * 1024U * 1024U), Error);
        if (Error)
            return {};
        Sender.set_option(Net::socket_base::send_buffer_size(4U * 1024U * 1024U), Error);
        if (Error)
            return {};
        Net::socket_base::receive_buffer_size ReceiveBuffer;
        Receiver.get_option(ReceiveBuffer, Error);
        if (Error)
            return {};
        Receiver.bind(Udp::endpoint(Net::ip::address_v4::loopback(), 0U), Error);
        if (Error)
            return {};
        Sender.bind(Udp::endpoint(Net::ip::address_v4::loopback(), 0U), Error);
        if (Error)
            return {};
        const auto Peer = Receiver.local_endpoint(Error);
        if (Error)
            return {};

        RoundState State(SenderCount + 1U);
        Net::steady_timer Watchdog(IoContext);
        Watchdog.expires_after(RoundTimeout);
        const auto Abort = [&]
        {
            State.Failed = true;
            Sender.close();
            Receiver.close();
        };
        const auto Complete = [&](const std::exception_ptr Failure)
        {
            if (Failure)
                Abort();
            if (--State.Remaining == 0U)
            {
                Watchdog.cancel();
                IoContext.stop();
            }
        };

        // 计时覆盖收发任务启动和事件循环，不含负载与套接字准备。
        const auto CpuTicksStarted = ProcessCpuTicks();
        const auto CpuStarted = ProcessCpuSeconds();
        const auto WallStarted = std::chrono::steady_clock::now();
        Net::co_spawn(IoContext, ReceiverLoop(Receiver, Sender, State), Complete);
        for (std::size_t Index = 0U; Index < SenderCount; ++Index)
        {
            Net::co_spawn(IoContext,
                SenderLoop(SenderRequest{Sender, Receiver, Peer, Payloads, Index, SenderCount, Arm, State}),
                Complete);
        }
        Watchdog.async_wait(
            [&](const boost::system::error_code TimerError)
            {
                if (!TimerError)
                {
                    State.TimedOut = true;
                    Abort();
                }
            });
        IoContext.run();
        const auto CpuSeconds = std::max(0.0, ProcessCpuSeconds() - CpuStarted);
        const auto CpuTicksFinished = ProcessCpuTicks();
        const auto WallSeconds =
            std::chrono::duration<double>(std::chrono::steady_clock::now() - WallStarted).count();
        std::uint64_t CpuTicks = 0U;
        if (CpuTicksFinished >= CpuTicksStarted)
        {
            CpuTicks = CpuTicksFinished - CpuTicksStarted;
        }

        constexpr std::uint64_t ExpectedChecksum =
            static_cast<std::uint64_t>(DatagramCount) * static_cast<std::uint64_t>(DatagramCount - 1U) / 2U;
        RoundResult Result;
        Result.Success = !State.Failed && !State.TimedOut && State.Received == DatagramCount &&
            State.SendAttempts == DatagramCount && State.SendCompletions == DatagramCount &&
            State.Checksum == ExpectedChecksum && CpuTicks != 0U && CpuSeconds > 0.0 && WallSeconds > 0.0;
        Result.Bytes = TargetBytes;
        Result.Datagrams = DatagramCount;
        Result.SendAttempts = State.SendAttempts;
        Result.SendCompletions = State.SendCompletions;
        Result.ImmediateAttempts = State.ImmediateAttempts;
        Result.ImmediateSuccesses = State.ImmediateSuccesses;
        Result.ImmediateWouldBlock = State.ImmediateWouldBlock;
        Result.AsyncFallbacks = State.AsyncFallbacks;
        Result.BudgetYields = State.BudgetYields;
        if (State.ImmediateAttempts != 0U)
        {
            Result.ImmediateSuccessRate =
                static_cast<double>(State.ImmediateSuccesses) / static_cast<double>(State.ImmediateAttempts);
        }
        Result.MaxInFlight = State.MaxInFlight;
        Result.ReceiveBufferBytes = ReceiveBuffer.value();
        Result.Checksum = State.Checksum;
        Result.WallSeconds = WallSeconds;
        Result.CpuSeconds = CpuSeconds;
        Result.CpuTicks = CpuTicks;
        Result.CpuTicksPerDatagram = static_cast<double>(CpuTicks) / static_cast<double>(DatagramCount);
        Result.CpuNanosecondsPerDatagram = CpuSeconds * 1000000000.0 / static_cast<double>(DatagramCount);
        const auto GiB = static_cast<double>(TargetBytes) / (1024.0 * 1024.0 * 1024.0);
        Result.CpuTicksPerGiB = static_cast<double>(CpuTicks) / GiB;
        Result.CpuSecondsPerGiB = CpuSeconds / GiB;
        Result.ThroughputMiBPerSecond = static_cast<double>(TargetBytes) / (1024.0 * 1024.0) / WallSeconds;
        return Result;
    }

    /**
     * @brief 运行指定发送方式的多轮诊断并输出结果。
     * @param Arm 要检查的发送方式。
     */
    auto RunArm(const SendArm Arm)
        -> void
    {
        const char* ArmName = "immediate";
        if (Arm == SendArm::Serial)
        {
            ArmName = "serial";
        }
        else if (Arm == SendArm::Window8)
        {
            ArmName = "window8";
        }
        for (std::size_t Round = 0U; Round < RoundsPerProcess; ++Round)
        {
            const auto Result = RunRound(Arm);
            std::printf("T140_UDP_SEND arm=%s round=%zu bytes=%zu datagrams=%zu attempts=%zu "
                        "completions=%zu immediate_attempts=%zu immediate_successes=%zu "
                        "immediate_would_block=%zu async_fallbacks=%zu budget_yields=%zu "
                        "immediate_success_rate=%.9f max_inflight=%zu wall_s=%.6f cpu_s=%.6f "
                        "cpu_ticks=%llu cpu_ticks_per_datagram=%.6f cpu_ticks_per_gib=%.6f "
                        "cpu_ns_per_datagram=%.6f cpu_s_per_gib=%.6f mib_s=%.3f "
                        "receive_buffer_bytes=%d checksum=%llu success=%d\n",
                ArmName, Round + 1U, Result.Bytes, Result.Datagrams, Result.SendAttempts,
                Result.SendCompletions, Result.ImmediateAttempts, Result.ImmediateSuccesses,
                Result.ImmediateWouldBlock, Result.AsyncFallbacks, Result.BudgetYields,
                Result.ImmediateSuccessRate, Result.MaxInFlight, Result.WallSeconds, Result.CpuSeconds,
                static_cast<unsigned long long>(Result.CpuTicks), Result.CpuTicksPerDatagram,
                Result.CpuTicksPerGiB, Result.CpuNanosecondsPerDatagram, Result.CpuSecondsPerGiB,
                Result.ThroughputMiBPerSecond, Result.ReceiveBufferBytes,
                static_cast<unsigned long long>(Result.Checksum), static_cast<int>(Result.Success));
            ASSERT_TRUE(Result.Success) << ArmName << " UDP send-completion round failed";
            if (Arm == SendArm::Immediate)
            {
                ASSERT_GT(Result.ImmediateAttempts, 0U);
                ASSERT_GE(Result.ImmediateSuccessRate, 0.95);
            }
        }
    }

    TEST(NativeUdpSendCostPerf, Serial)
    {
        RunArm(SendArm::Serial);
    }

    TEST(NativeUdpSendCostPerf, Window8)
    {
        RunArm(SendArm::Window8);
    }

    TEST(NativeUdpSendCostPerf, Immediate)
    {
        RunArm(SendArm::Immediate);
    }
} // namespace
