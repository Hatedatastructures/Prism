/**
 * @file SchedBench.cpp
 * @brief 对公平与优先级调度器运行固定次数基准。
 * @details 输出操作、字节、耗时和队列指标。
 */

#include "../Scheduler/Core/Scheduler.hpp"

#include <algorithm>
#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <iostream>

namespace
{

    /** @brief 记录一轮调度基准的观测值。 */
    struct Metrics final
    {
        /** @brief 成功获得调度机会的次数。 */
        std::uint64_t Operations{0};
        /** @brief 已授予的总字节数。 */
        std::uint64_t Bytes{0};
        /** @brief 测量时观察到的就绪队列峰值。 */
        std::size_t PeakReady{0};
        /** @brief 初始提交遇到队列满时的标志。 */
        std::size_t QueueFull{0};
        /** @brief 测量时长除以成功调度次数所得的纳秒数。 */
        double NanosecondsPerOperation{0};
    };

    /**
     * @brief 创建用于基准的固定参数请求。
     * @param RequestValue 请求标识值。
     * @param AccountValue 账户标识值。
     * @param StreamValue 流标识值。
     * @return 使用给定标识和固定预算参数的请求。
     */
    auto MakeRequest(const std::uint64_t RequestValue, const std::uint64_t AccountValue,
                     const std::uint64_t StreamValue)
        -> Prism::Experiments::Scheduler::Request
    {
        Prism::Experiments::Scheduler::Request RequestData;
        RequestData.RequestId = Prism::RequestId{RequestValue};
        RequestData.AccountId = Prism::AccountId{AccountValue};
        RequestData.StreamId = Prism::StreamId{StreamValue};
        RequestData.WorkerId = Prism::WorkerId{1};
        RequestData.RemainingBytes = 1'000'000'000;
        RequestData.Weight = 1;
        RequestData.QuantumBytes = 1024;
        RequestData.MaxBurstBytes = 4096;
        RequestData.MaxConsecutiveTurns = 1;
        RequestData.Priority = Prism::Experiments::Scheduler::PriorityBand::Bulk;
        return RequestData;
    }

    /**
     * @brief 测量公平调度器的取出和重新入队循环。
     * @param Iterations 尝试获取调度机会的次数。
     * @return 基准观测值；初始队列满时返回队列满标志。
     */
    auto RunFair(const std::size_t Iterations)
        -> Metrics
    {
        Prism::Experiments::Scheduler::Budget BudgetValue;
        BudgetValue.WorkerId = Prism::WorkerId{1};
        BudgetValue.MaxQueueSize = 64;
        BudgetValue.AccountQuantumBytes = 1024;
        Prism::Experiments::Scheduler::FairSched SchedulerValue(BudgetValue);
        std::array<Prism::Experiments::Scheduler::Request, 32> Requests{};
        for (std::size_t Index = 0; Index < Requests.size(); ++Index)
        {
            Requests[Index] = MakeRequest(Index + 1, Index % 8 + 1, Index + 100);
            if (SchedulerValue.Submit(Requests[Index]).Status ==
                Prism::Experiments::Scheduler::ResultStatus::QueueFull)
            {
                return Metrics{.QueueFull = 1};
            }
        }
        SchedulerValue.Warmup();

        Metrics ResultValue;
        const auto Start = std::chrono::steady_clock::now();
        for (std::size_t Index = 0; Index < Iterations; ++Index)
        {
            auto Turn = SchedulerValue.Next(Index);
            if (Turn.Status != Prism::Experiments::Scheduler::ResultStatus::Ready)
            {
                continue;
            }
            ++ResultValue.Operations;
            ResultValue.Bytes += Turn.GrantedBytes;
            (void)SchedulerValue.Requeue(Turn);
            ResultValue.PeakReady = (std::max)(ResultValue.PeakReady, SchedulerValue.ReadyCount());
        }
        const auto Elapsed =
            std::chrono::duration<double, std::nano>(std::chrono::steady_clock::now() - Start);
        if (ResultValue.Operations == 0)
        {
            ResultValue.NanosecondsPerOperation = 0.0;
        }
        else
        {
            ResultValue.NanosecondsPerOperation =
                Elapsed.count() / static_cast<double>(ResultValue.Operations);
        }
        return ResultValue;
    }

    /**
     * @brief 测量优先级调度器的取出和重新入队循环。
     * @param Iterations 尝试获取调度机会的次数。
     * @return 基准观测值；初始队列满时返回队列满标志。
     */
    auto RunPriority(const std::size_t Iterations)
        -> Metrics
    {
        Prism::Experiments::Scheduler::Budget BudgetValue;
        BudgetValue.WorkerId = Prism::WorkerId{1};
        BudgetValue.MaxQueueSize = 64;
        BudgetValue.AgingInterval = 1000;
        BudgetValue.StarvationDeadline = 10000;
        BudgetValue.MinimumServiceBytes = 512;
        BudgetValue.MaxBurstBytes = 4096;
        Prism::Experiments::Scheduler::PrioSched SchedulerValue(BudgetValue);
        std::array<Prism::Experiments::Scheduler::Request, 32> Requests{};
        for (std::size_t Index = 0; Index < Requests.size(); ++Index)
        {
            Requests[Index] = MakeRequest(Index + 1000, Index % 8 + 1, Index + 200);
            if (Index % 4 == 0)
            {
                Requests[Index].Priority = Prism::Experiments::Scheduler::PriorityBand::Control;
            }
            else
            {
                Requests[Index].Priority = Prism::Experiments::Scheduler::PriorityBand::Bulk;
            }
            Requests[Index].EnqueuedAt = 0;
            if (SchedulerValue.Submit(Requests[Index]).Status ==
                Prism::Experiments::Scheduler::ResultStatus::QueueFull)
            {
                return Metrics{.QueueFull = 1};
            }
        }
        SchedulerValue.Warmup();

        Metrics ResultValue;
        const auto Start = std::chrono::steady_clock::now();
        for (std::size_t Index = 0; Index < Iterations; ++Index)
        {
            auto Turn = SchedulerValue.Next(Index);
            if (Turn.Status != Prism::Experiments::Scheduler::ResultStatus::Ready)
            {
                continue;
            }
            ++ResultValue.Operations;
            ResultValue.Bytes += Turn.GrantedBytes;
            (void)SchedulerValue.Requeue(Turn);
            ResultValue.PeakReady = (std::max)(ResultValue.PeakReady, SchedulerValue.ReadyCount());
        }
        const auto Elapsed =
            std::chrono::duration<double, std::nano>(std::chrono::steady_clock::now() - Start);
        if (ResultValue.Operations == 0)
        {
            ResultValue.NanosecondsPerOperation = 0.0;
        }
        else
        {
            ResultValue.NanosecondsPerOperation =
                Elapsed.count() / static_cast<double>(ResultValue.Operations);
        }
        return ResultValue;
    }

    /**
     * @brief 将基准观测值写入标准输出。
     * @param Name 输出字段的名称前缀。
     * @param Value 待输出的观测值。
     */
    auto PrintMetrics(const char* Name, const Metrics& Value)
        -> void
    {
        std::cout << Name << ".operations=" << Value.Operations << '\n'
                  << Name << ".bytes=" << Value.Bytes << '\n'
                  << Name << ".ns_per_operation=" << Value.NanosecondsPerOperation << '\n'
                  << Name << ".peak_ready=" << Value.PeakReady << '\n'
                  << Name << ".queue_full=" << Value.QueueFull << '\n';
    }

} // namespace

/**
 * @brief 运行并输出两组调度基准。
 * @return 两组均有成功操作且初始队列未满时返回 0，否则返回 1。
 */
auto main()
    -> int
{
    constexpr std::size_t Iterations{200'000};
    const auto Fair = RunFair(Iterations);
    const auto Priority = RunPriority(Iterations);
    PrintMetrics("fair", Fair);
    PrintMetrics("priority", Priority);
    if (Fair.Operations == 0)
    {
        return 1;
    }
    if (Priority.Operations == 0)
    {
        return 1;
    }
    if (Fair.QueueFull != 0)
    {
        return 1;
    }
    if (Priority.QueueFull != 0)
    {
        return 1;
    }
    return 0;
}
