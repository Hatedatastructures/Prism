/**
 * @file Coalesce.hpp
 * @brief DNS coalescer 的跨编译单元领域契约、round 信号与结果数据。
 */

#pragma once

#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <future>
#include <memory>
#include <string_view>
#include <utility>
#include <vector>

#include "../Runtime/DnsRuntime.hpp"

namespace DnsPerf
{
    constexpr std::size_t CoalescerRounds = 5;
    constexpr std::size_t CoalescerFlights = 2000;
    constexpr std::size_t CoalescerWaiters = 5;
    constexpr std::string_view CoalescerTraceVersion = "dns-coalescer-v2";
    constexpr std::string_view CoalescerSameDomain = "same-domain.perf.example.com";
    constexpr std::string_view CoalescerIsolatedPrefix = "isolated-";

    struct CoalescerBatch;

    /** @brief 持有一轮 DNS 合并查询的启动、完成和停止状态。 */
    struct CoalescerRoundSignals final
    {
        /**
         * @brief 创建本轮开始通道和就绪、完成信号。
         * @param Executor 开始通道使用的执行器。
         */
        explicit CoalescerRoundSignals(const Net::any_io_executor Executor)
            : Begin(std::make_shared<GateChannel>(Executor, 1)), Ready(std::make_shared<ReadySignal>()),
              Done(std::make_shared<ReadySignal>())
        {
        }

        /**
         * @brief 若尚无错误则保存本轮错误。
         * @param Value 按值接收的错误信息。
         */
        auto Fail(ErrorInfo Value)
            -> void
        {
            if (Error.Category == "none")
            {
                Error = std::move(Value);
            }
        }

        /** @brief 收到放行或取消信号的开始通道。 */
        std::shared_ptr<GateChannel> Begin;
        /** @brief 报告轮次是否已准备等待放行的信号。 */
        std::shared_ptr<ReadySignal> Ready;
        /** @brief 报告轮次执行结果的信号。 */
        std::shared_ptr<ReadySignal> Done;
        /** @brief 启动失败或轮次协程退出后发布一次的回执。 */
        ReadySignal Retired;
        /** @brief 预检和停止流程共享的退出回执，只从同一承诺取得一次。 */
        const std::shared_future<bool> Retirement{Retired.Promise.get_future().share()};
        /** @brief 当前查询批次的共享句柄；未运行批次时为空。 */
        std::atomic<std::shared_ptr<CoalescerBatch>> ActiveBatch;
        /** @brief 是否已请求停止当前轮次。 */
        std::atomic<bool> StopRequested{false};
        /** @brief 本轮首个记录的错误信息。 */
        ErrorInfo Error{};
        /** @brief 已完成同域与独立查询组合的批次数。 */
        std::size_t CompletedOperations{0};
    };

    /** @brief 定义 DNS 合并查询对照中单个 owner 的运行和观测接口。 */
    class CoalescerOwner
    {
    public:
        /** @brief 销毁 owner 接口。 */
        virtual ~CoalescerOwner() noexcept = default;

        /**
         * @brief 启动 owner 的解析环境及工作线程。
         * @return 环境启动并就绪时为 true，否则为 false。
         */
        [[nodiscard]] virtual auto Start()
            -> bool = 0;

        /**
         * @brief 请求停止当前轮次并回收解析环境和工作线程。
         * @return 停止过程完成时为 true；等待轮次或解析器释放超时时为 false。
         * @note 具体实现超时后停止事件循环并仍等待线程 join。
         */
        [[nodiscard]] virtual auto Stop() noexcept
            -> bool = 0;

        /**
         * @brief 创建绑定该 owner 执行器的轮次信号。
         * @return 新建轮次信号的共享句柄。
         */
        [[nodiscard]] virtual auto MakeRoundSignals()
            -> std::shared_ptr<CoalescerRoundSignals> = 0;

        /**
         * @brief
         * @brief 清零延迟数组并记录查询、响应计数基线。
         */
        virtual auto PrepareRound()
            -> void = 0;

        /**
         * @brief 启动轮次协程并发布就绪或启动失败。
         * @param Flights 本轮查询组合次数，不得超过 CoalescerFlights。
         * @param Signals 同步借用并在启动后共享持有的轮次信号。
         */
        virtual auto LaunchRound(std::size_t Flights, const std::shared_ptr<CoalescerRoundSignals>& Signals)
            -> void = 0;

        /**
         * @brief 向 owner 的执行器投递本轮放行信号。
         * @param Signals 同步借用并由投递操作共享持有的轮次信号。
         */
        virtual auto OpenRound(const std::shared_ptr<CoalescerRoundSignals>& Signals)
            -> void = 0;

        /**
         * @brief 读取相对本轮基线的服务端查询数量。
         * @return PrepareRound 后服务端查询计数的增量。
         */
        [[nodiscard]] virtual auto QueryDelta() const noexcept
            -> std::size_t = 0;

        /**
         * @brief 读取相对本轮基线的服务端响应数量。
         * @return PrepareRound 后服务端响应计数的增量。
         */
        [[nodiscard]] virtual auto ResponseDelta() const noexcept
            -> std::size_t = 0;

        /**
         * @brief 请求停止当前轮次，向执行器投递取消并请求关闭测试服务端。
         * @note 请求返回不表示查询任务已退出。
         */
        virtual auto AbortRound()
            -> void = 0;

        /**
         * @brief 借用各查询组合的耗时数组。
         * @return 每项为同域和独立查询组合的纳秒数；未执行项为零。
         * @note 引用由 owner 持有，下一轮准备或执行会修改数组；读取时须避免并发写入。
         */
        [[nodiscard]] virtual auto Latencies() const noexcept
            -> const std::vector<std::uint64_t>& = 0;
    };

    /** @brief 保存一次 DNS 基准进程 CPU 和内存采样。 */
    struct DnsProcessSample final
    {
        /** @brief 进程用户态 CPU 时间，单位为 100 纳秒。 */
        std::uint64_t User100ns{0};
        /** @brief 进程内核态 CPU 时间，单位为 100 纳秒。 */
        std::uint64_t Kernel100ns{0};
        /** @brief 当前工作集大小，单位字节。 */
        std::size_t WorkingSet{0};
        /** @brief 当前私有提交量，单位字节。 */
        std::size_t PrivateUsage{0};
        /** @brief 进程时间和内存两项查询均成功时为真。 */
        bool Available{false};
    };

    struct DnsSamplerRuntime;
    /** @brief 采样运行时的共享句柄类型。 */
    using DnsSamplerHandle = std::shared_ptr<DnsSamplerRuntime>;

    /** @brief 保存采样次数、采样内存峰值及采样有效性。 */
    struct DnsSamplerMetrics final
    {
        /** @brief 计入窗口的进程采样次数。 */
        std::size_t SampleCount{0};
        /** @brief 窗口内离散采样的最大工作集字节数。 */
        std::size_t PeakWorkingSet{0};
        /** @brief 窗口内离散采样的最大私有提交量字节数。 */
        std::size_t PeakPrivateUsage{0};
        /** @brief 采样任务是否保持有效；不单独保证采到样本。 */
        bool Valid{true};
    };

    /** @brief 汇总一轮 DNS 合并查询的计时、分配、采样峰值和正确性指标。 */
    struct CoalescerRoundMetrics final
    {
        /** @brief 放行至完成或超时处理的墙钟纳秒数。 */
        std::uint64_t WallNs{0};
        /** @brief 完成的同域等待者和独立查询操作数。 */
        std::uint64_t Operations{0};
        /** @brief 各 owner 的服务端查询数增量之和。 */
        std::size_t Queries{0};
        /** @brief 各 owner 的服务端响应数增量之和。 */
        std::size_t Responses{0};
        /** @brief 按每个查询组合两次上游查询计算的预期数量。 */
        std::size_t ExpectedQueries{0};
        /** @brief 窗口内计入的进程采样次数。 */
        std::size_t SampleCount{0};
        /** @brief 窗口内离散采样的最大工作集字节数。 */
        std::size_t PeakWorkingSet{0};
        /** @brief 窗口内离散采样的最大私有提交量字节数。 */
        std::size_t PeakPrivateUsage{0};
        /** @brief 查询组合耗时的第 50 百分位，单位纳秒。 */
        std::uint64_t LatencyP50{0};
        /** @brief 查询组合耗时的第 95 百分位，单位纳秒。 */
        std::uint64_t LatencyP95{0};
        /** @brief 查询组合耗时的第 99 百分位，单位纳秒。 */
        std::uint64_t LatencyP99{0};
        /** @brief 测量窗口的分配计数快照。 */
        DnsPerfAllocation::Snapshot Allocations{};
        /** @brief 各 owner 中首个记录的错误。 */
        ErrorInfo Error{};
        /** @brief 采样任务是否报告有效。 */
        bool SamplerValid{false};
        /** @brief 完成、计数、分配及平台采样等检查是否全部通过。 */
        bool Valid{false};
#ifdef _WIN32
        /** @brief Windows 测量窗口前的进程采样。 */
        DnsProcessSample Before{};
        /** @brief Windows 测量窗口后的进程采样。 */
        DnsProcessSample After{};
#endif
    };

} // namespace DnsPerf
