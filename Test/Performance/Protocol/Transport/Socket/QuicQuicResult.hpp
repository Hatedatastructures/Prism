/**
 * @file QuicQuicResult.hpp
 * @brief Hysteria2 性能轮次与传输结果。
 */
#pragma once

#include <boost/asio/ip/udp.hpp>
#include <boost/system/error_code.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <ctime>
#include <ranges>
#include <vector>

#if defined(__linux__)
#include <time.h>
#endif

#if defined(_WIN32)
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <Mswsock.h>
#include <Windows.h>
#ifndef SIO_UDP_CONNRESET
#define SIO_UDP_CONNRESET _WSAIOW(IOC_VENDOR, 12)
#endif
#endif

namespace
{
    /** @brief 保存一轮传输的流控、字节、性能和错误观察。 */
    struct RoundResult final
    {
        /** @brief 该轮传输及适用的采样、清理检查是否成功。 */
        bool Success{false};
        /** @brief 采样期间是否观察到待流控唤醒的任务。 */
        bool SawPendingFlowWaiter{false};
        /** @brief 是否采到唤醒增量；未采到时，观察到等待且传输成功也置真。 */
        bool SawFlowWakeIncrease{false};
        /** @brief 采样到的待流控唤醒任务数量最大值。 */
        std::size_t MaxPendingFlowWaiters{0U};
        /** @brief 各流唤醒次数相对初始值的增量之和的采样最大值。 */
        std::size_t MaxFlowWakeIncrease{0U};
        /** @brief 按流数和每流负载计算的单向目标字节数。 */
        std::size_t Bytes{0U};
        /** @brief 外部入口泵接收并交给服务端的数据报数量。 */
        std::size_t ExternalPackets{0U};
        /** @brief 外部入口泵交包时服务端拒绝的数据报数量。 */
        std::size_t ExternalRejected{0U};
        /** @brief 该轮传输及适用采样的墙钟秒数。 */
        double WallSeconds{0.0};
        /** @brief 该轮测量窗口消耗的进程 CPU 秒数。 */
        double CpuSeconds{0.0};
        /** @brief 按单向目标字节和墙钟秒数计算的 MiB/s。 */
        double ThroughputMiBPerSecond{0.0};
        /** @brief 每 GiB 单向目标字节对应的 CPU 秒数。 */
        double CpuSecondsPerGiB{0.0};
        /** @brief 未观察到等待者而因超时放行读取端时为真。 */
        bool ReaderReleaseTimedOut{false};
        /** @brief 各流读写任务记录的毫秒耗时；共用下标时后写者覆盖。 */
        std::vector<double> StreamLatencyMilliseconds;
    };

    /** @brief 保存传输成功状态及各流延迟。 */
    struct TransferResult final
    {
        /** @brief 任务无错误且读写字节均达到目标时为真。 */
        bool Success{false};
        /** @brief 各流读写任务记录的毫秒耗时；共用下标时后写者覆盖。 */
        std::vector<double> StreamLatencyMilliseconds;
    };

    /**
     * @brief 关闭每个流对中的客户端和服务端连接。
     * @tparam StreamPair 提供 Client 与 Server 成员的流记录类型。
     * @param Streams 按建立顺序保存的流对。
     */
    template <class StreamPair>
    auto CloseHysteria2Streams(const std::vector<StreamPair>& Streams)
        -> void
    {
        for (const auto& Stream : Streams)
        {
            if (Stream.Client)
            {
                (void)Stream.Client->Close();
            }
            if (Stream.Server)
            {
                (void)Stream.Server->Close();
            }
        }
    }

    /** @brief 配置外部入口压测 socket 的非阻塞模式、大缓冲与 Windows 复位抑制。 */
    auto ConfigureExternalSocket(boost::asio::ip::udp::socket& Socket) noexcept
        -> void
    {
        boost::system::error_code Ignored;
        Socket.non_blocking(true, Ignored);
#if defined(_WIN32)
        BOOL NewBehavior = FALSE;
        DWORD Returned = 0;
        (void)::WSAIoctl(static_cast<SOCKET>(Socket.native_handle()), SIO_UDP_CONNRESET, &NewBehavior,
            sizeof(NewBehavior), nullptr, 0, &Returned, nullptr, nullptr);
#endif
        constexpr std::array<int, 3> Sizes{4 * 1024 * 1024, 2 * 1024 * 1024, 1024 * 1024};
        for (const auto Bytes : Sizes)
        {
            boost::system::error_code Err;
            Socket.set_option(boost::asio::socket_base::receive_buffer_size(Bytes), Err);
            if (!Err)
                break;
        }
        for (const auto Bytes : Sizes)
        {
            boost::system::error_code Err;
            Socket.set_option(boost::asio::socket_base::send_buffer_size(Bytes), Err);
            if (!Err)
                break;
        }
    }

    /** @brief 读取当前进程累计用户态与内核态 CPU 秒数。 */
    [[nodiscard]] auto ProcessCpuSeconds()
        -> double
    {
#if defined(_WIN32)
        FILETIME Creation{};
        FILETIME Exit{};
        FILETIME Kernel{};
        FILETIME User{};
        if (::GetProcessTimes(::GetCurrentProcess(), &Creation, &Exit, &Kernel, &User) == 0)
            return 0.0;
        const auto ToTicks = [](const FILETIME Value) -> std::uint64_t
        { return (static_cast<std::uint64_t>(Value.dwHighDateTime) << 32U) | Value.dwLowDateTime; };
        return static_cast<double>(ToTicks(Kernel) + ToTicks(User)) / 10000000.0;
#elif defined(__linux__)
        timespec Value{};
        if (clock_gettime(CLOCK_PROCESS_CPUTIME_ID, &Value) != 0)
            return 0.0;
        return static_cast<double>(Value.tv_sec) + static_cast<double>(Value.tv_nsec) / 1000000000.0;
#else
        return static_cast<double>(std::clock()) / static_cast<double>(CLOCKS_PER_SEC);
#endif
    }

    /** @brief 计算样本序列的指定分位数。 */
    [[nodiscard]] auto Percentile(std::vector<double> Values, const double Position)
        -> double
    {
        if (Values.empty())
            return 0.0;
        std::ranges::sort(Values);
        const auto Index = static_cast<std::size_t>(Position * static_cast<double>(Values.size() - 1U));
        return Values[Index];
    }
} // namespace
