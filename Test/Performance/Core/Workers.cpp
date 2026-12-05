/**
 * @file Workers.cpp
 * @brief 用八个线程比较 Arena 与堆分配的成本。
 * @details 每次构建一个 SOCKS5 请求帧。
 * @note 记录总耗时及 P50、P99、P999 延迟。
 * @warning 各线程并发写入同一个 volatile 计数器，存在数据竞争。
 */

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <thread>
#include <vector>

#include <Prism/Foundation/Memory/Container.hpp>
#include <Prism/Foundation/Memory/Pointer.hpp>
#include <Prism/Protocols/Socks5/Socks5.hpp>
#include <Prism/Protocols/Socks5/Types.hpp>

using Clock = std::chrono::steady_clock;

namespace
{
    namespace Net = boost::asio;
    namespace Socks5 = Prism::Socks5;

    /**
     * @brief 读取单调时钟。
     * @return 从时钟纪元起的纳秒数。
     */
    auto NowNs()
        -> std::int64_t
    {
        return std::chrono::duration_cast<std::chrono::nanoseconds>(
                   Clock::now().time_since_epoch())
            .count();
    }

    /**
     * @brief 使用会话资源重复构建请求帧。
     * @param Iterations 构建次数，须为非负值。
     * @param[in,out] TotalBytes 累计帧字节数；调用方须避免并发写入。
     * @return 从第零次开始每千次记录一次的耗时样本，单位为纳秒。
     */
    auto WorkerArena(const int Iterations, volatile std::size_t &TotalBytes)
        -> std::vector<std::int64_t>
    {
        Socks5::Request RequestValue;
        RequestValue.Ver = Socks5::Version;
        RequestValue.Cmd = Socks5::Command::Connect;
        RequestValue.Rsv = 0;
        RequestValue.Target.Type = Socks5::AddressType::Domain;
        RequestValue.Target.Host = "example.com";
        RequestValue.Target.Port = 443;

        Prism::Memory::SessionResource<> Resource;
        typename Prism::Memory::SessionResource<>::Buffer<std::uint8_t> Buffer(Resource.Arena());
        std::vector<std::int64_t> Latencies;
        Latencies.reserve(Iterations);
        for (int Index = 0; Index < Iterations; ++Index)
        {
            const auto Start = NowNs();
            Socks5::BuildRequest(RequestValue, Buffer);
            TotalBytes += Buffer.size();
            const auto Duration = NowNs() - Start;
            if (Index % 1000 == 0)
            {
                Latencies.push_back(Duration);
            }
        }
        return Latencies;
    }

    /**
     * @brief 使用返回式缓冲重复构建请求帧。
     * @param Iterations 构建次数，须为非负值。
     * @param[in,out] TotalBytes 累计帧字节数；调用方须避免并发写入。
     * @return 从第零次开始每千次记录一次的耗时样本，单位为纳秒。
     */
    auto WorkerMalloc(const int Iterations, volatile std::size_t &TotalBytes)
        -> std::vector<std::int64_t>
    {
        Socks5::Request RequestValue;
        RequestValue.Ver = Socks5::Version;
        RequestValue.Cmd = Socks5::Command::Connect;
        RequestValue.Rsv = 0;
        RequestValue.Target.Type = Socks5::AddressType::Domain;
        RequestValue.Target.Host = "example.com";
        RequestValue.Target.Port = 443;

        std::vector<std::int64_t> Latencies;
        Latencies.reserve(Iterations);
        for (int Index = 0; Index < Iterations; ++Index)
        {
            const auto Start = NowNs();
            const auto Wire = Socks5::BuildRequest(RequestValue); // 返回式：每帧 malloc
            TotalBytes += Wire.size();
            const auto Duration = NowNs() - Start;
            if (Index % 1000 == 0)
            {
                Latencies.push_back(Duration);
            }
        }
        return Latencies;
    }

    /**
     * @brief 原位排序样本并选择指定分位数。
     * @param[in,out] Values 非空的纳秒样本，返回前会被排序。
     * @param Probability 分位位置，范围为 [0, 1)。
     * @return 下标为样本数乘以 Probability 的样本值。
     */
    auto Percentile(std::vector<std::int64_t> &Values, const double Probability)
        -> std::int64_t
    {
        std::sort(Values.begin(), Values.end());
        return Values[static_cast<std::size_t>(Values.size() * Probability)];
    }
} // namespace

/**
 * @brief 分别运行八线程 Arena 与返回式缓冲分配测量。
 * @return 测量与报告结束后返回 0。
 * @note 两组线程均并发写入同一 volatile 计数器，存在数据竞争。
 */
auto main()
    -> int
{
    std::setvbuf(stdout, nullptr, _IOLBF, 0);
    constexpr int ThreadCount = 8;
    constexpr int IterationCount = 500000; // 每线程 50 万次

    // ── Arena 复用（资源指针）──
    {
        std::vector<std::thread> Threads;
        std::vector<std::vector<std::int64_t>> Latencies(ThreadCount);
        volatile std::size_t Sink = 0;
        const auto Start = NowNs();
        for (int Thread = 0; Thread < ThreadCount; ++Thread)
        {
            Threads.emplace_back([&, Thread]() { Latencies[Thread] = WorkerArena(IterationCount, Sink); });
        }
        for (auto &ThreadValue : Threads)
        {
            ThreadValue.join();
        }
        const auto Total = NowNs() - Start;
        std::vector<std::int64_t> All;
        for (auto &ThreadLatencies : Latencies)
        {
            All.insert(All.end(), ThreadLatencies.begin(), ThreadLatencies.end());
        }
        std::printf("Arena 复用  8线程 x %d次: 总 %8.2f ms  P50=%5.1f ns  P99=%6.1f ns  P999=%7.1f ns\n",
                     IterationCount, Total / 1e6, static_cast<double>(Percentile(All, 0.5)),
                     static_cast<double>(Percentile(All, 0.99)),
                     static_cast<double>(Percentile(All, 0.999)));
    }

    // ── 每帧 malloc（无资源指针）──
    {
        std::vector<std::thread> Threads;
        std::vector<std::vector<std::int64_t>> Latencies(ThreadCount);
        volatile std::size_t Sink = 0;
        const auto Start = NowNs();
        for (int Thread = 0; Thread < ThreadCount; ++Thread)
        {
            Threads.emplace_back([&, Thread]() { Latencies[Thread] = WorkerMalloc(IterationCount, Sink); });
        }
        for (auto &ThreadValue : Threads)
        {
            ThreadValue.join();
        }
        const auto Total = NowNs() - Start;
        std::vector<std::int64_t> All;
        for (auto &ThreadLatencies : Latencies)
        {
            All.insert(All.end(), ThreadLatencies.begin(), ThreadLatencies.end());
        }
        std::printf("每帧 malloc 8线程 x %d次: 总 %8.2f ms  P50=%5.1f ns  P99=%6.1f ns  P999=%7.1f ns\n",
                     IterationCount, Total / 1e6, static_cast<double>(Percentile(All, 0.5)),
                     static_cast<double>(Percentile(All, 0.99)),
                     static_cast<double>(Percentile(All, 0.999)));
    }
    return 0;
}
