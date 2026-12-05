/**
 * @file ProtoBench.hpp
 * @brief 协议传输基准共享的 lane、round、allocator 和入口契约。
 */

#pragma once

#include <boost/asio.hpp>
#include <boost/asio/co_spawn.hpp>
#include <boost/asio/detached.hpp>
#include <boost/asio/experimental/channel.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/ip/tcp.hpp>

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <exception>
#include <functional>
#include <memory>
#include <span>
#include <stdexcept>
#include <system_error>
#include <utility>
#include <vector>

#ifdef _WIN32
#include <windows.h>
#include <psapi.h>
#endif

#include <Prism/Transport/Reliable.hpp>
#include <TestSupport/Fixtures/MemStream.hpp>
#include <Prism/Protocols/Socks5/Socks5.hpp>
#include <Prism/Protocols/Vmess/Vmess.hpp>

namespace Net = boost::asio;
namespace Socks5 = Prism::Socks5;
namespace Transport = Prism::Transport;
namespace Vmess = Prism::Vmess;
using Prism::Error;

namespace ProtocolBenchAllocation
{
    /** @brief 保存普通和对齐分配的次数及字节数。 */
    struct Snapshot final
    {
        /** @brief 普通分配次数。 */
        std::size_t OrdinaryAllocations{0};
        /** @brief 对齐分配次数。 */
        std::size_t AlignedAllocations{0};
        /** @brief 普通分配累计请求字节数。 */
        std::size_t OrdinaryBytes{0};
        /** @brief 对齐分配累计请求字节数。 */
        std::size_t AlignedBytes{0};
    };
    /** @brief 是否正在记录本进程的分配。 */
    inline std::atomic<bool> Active{false};
    /** @brief 普通分配次数计数器。 */
    inline std::atomic<std::size_t> OrdinaryAllocations{0};
    /** @brief 对齐分配次数计数器。 */
    inline std::atomic<std::size_t> AlignedAllocations{0};
    /** @brief 普通分配请求字节数计数器。 */
    inline std::atomic<std::size_t> OrdinaryBytes{0};
    /** @brief 对齐分配请求字节数计数器。 */
    inline std::atomic<std::size_t> AlignedBytes{0};
    /** @brief 清零计数并开启分配记录。 */
    inline auto Start() noexcept
        -> void
    {
        OrdinaryAllocations.store(0, std::memory_order_relaxed);
        AlignedAllocations.store(0, std::memory_order_relaxed);
        OrdinaryBytes.store(0, std::memory_order_relaxed);
        AlignedBytes.store(0, std::memory_order_relaxed);
        Active.store(true, std::memory_order_release);
    }
    /** @brief 停止记录后续分配。 */
    inline auto Stop() noexcept
        -> void
    {
        Active.store(false, std::memory_order_release);
    }
    /**
     * @brief 读取各项分配计数。
     * @return 当前分配次数和请求字节数快照。
     */
    [[nodiscard]] inline auto Read() noexcept
        -> Snapshot
    {
        return {OrdinaryAllocations.load(std::memory_order_relaxed),
                AlignedAllocations.load(std::memory_order_relaxed),
                OrdinaryBytes.load(std::memory_order_relaxed),
                AlignedBytes.load(std::memory_order_relaxed)};
    }
}
namespace ProtocolTransferBench
{
    namespace Detail
    {
        /**
         * @brief 获取布尔值对应的报告文本。
         * @param Value 报告条件。
         * @return 指向静态的 yes 或 no 文本。
         */
        [[nodiscard]] inline auto YesOrNo(const bool Value) noexcept
            -> const char*
        {
            if (Value)
            {
                return "yes";
            }
            return "no";
        }
    } // namespace Detail

    /** @brief 测量时间间隔使用的单调时钟。 */
    using Clock = std::chrono::steady_clock;
    /** @brief 载荷哈希的初始值。 */
    inline constexpr std::uint64_t InitialHash = 1469598103934665603ULL;
    /** @brief 一组协议测试执行的轮数。 */
    inline constexpr std::size_t ProtocolRoundCount = 5;
    /** @brief 协议矩阵默认分组数。 */
    inline constexpr std::size_t DefaultProtocolMatrixGroups = 30;
    /**
     * @brief 接收通道参数并运行其异步任务的函数指针。
     * @param Request 按值接收的通道资源和阶段通道。
     * @return 等待通道任务结束。
     */
    using LaneRunner = Net::awaitable<void> (*)(struct LaneExecution Request);
    /** @brief 保存一组计时样本并计算中位数。 */
    struct Result
    {
        /** @brief 五轮耗时样本，单位为纳秒。 */
        std::array<std::int64_t, 5> Samples{};
        /**
         * @brief 计算五轮耗时的中位数。
         * @return 按数值排序后的第三个样本，单位为纳秒。
         */
        auto Median() const
            -> std::int64_t
        {
            auto Sorted = Samples;
            std::sort(Sorted.begin(), Sorted.end());
            return Sorted[2];
        }
    };

    /** @brief 保存分块运行的耗时、输出校验和有效状态。 */
    struct ChunkRun final
    {
        /** @brief 本轮耗时，单位为纳秒。 */
        std::int64_t ElapsedNanoseconds{0};
        /** @brief 已输出字节的累计哈希。 */
        std::uint64_t OutputHash{InitialHash};
        /** @brief 已输出字节数。 */
        std::size_t OutputBytes{0};
        /** @brief 本轮结果是否满足有效性检查。 */
        bool Valid{false};
    };

    /** @brief 保存用于对齐分配测量的固定大小载荷。 */
    struct alignas(64) AlignedPayload final
    {
        /** @brief 以 64 字节对齐存放的载荷。 */
        std::array<std::byte, 64> Bytes{};
    };

    /** @brief 保存单条传输通道的字节、校验、错误和采样数据。 */
    struct LaneMetric final
    {
        /** @brief 服务端已读取的字节数。 */
        std::size_t ServerBytes{0};
        /** @brief 客户端已发送的字节数。 */
        std::size_t ClientSent{0};
        /** @brief 客户端已接收的回显字节数。 */
        std::size_t ClientEchoed{0};
        /** @brief 本通道记录的错误次数。 */
        std::size_t Errors{0};
        /** @brief 预期输入载荷的哈希。 */
        std::uint64_t ExpectedInputHash{InitialHash};
        /** @brief 服务端读取数据的累计哈希。 */
        std::uint64_t ServerInputHash{InitialHash};
        /** @brief 客户端回显数据的累计哈希。 */
        std::uint64_t ClientOutputHash{InitialHash};
        /** @brief 不完整读写的累计次数。 */
        std::size_t PartialIo{0};
        /** @brief 各数据块发送及回显的耗时样本，单位为纳秒。 */
        std::vector<std::int64_t> BlockSamples;
        /** @brief 测试期间持有的客户端载体。 */
        Prism::SharedIoCarrier ClientOwner;
        /** @brief 测试期间持有的服务端载体。 */
        Prism::SharedIoCarrier ServerOwner;
        /** @brief 客户端发送使用的对齐载荷。 */
        std::shared_ptr<std::vector<AlignedPayload>> ClientChunks;
        /** @brief 客户端接收回显使用的缓冲。 */
        std::shared_ptr<std::vector<std::uint8_t>> ClientEcho;
        /** @brief 服务端读取和回显使用的缓冲。 */
        std::shared_ptr<std::vector<std::uint8_t>> ServerBuffer;
        /** @brief 是否已尝试发送服务端就绪通知。 */
        bool ServerReadySent{false};
        /** @brief 是否已尝试发送客户端就绪通知。 */
        bool ClientReadySent{false};
        /** @brief 是否已尝试发送服务端传输结束通知。 */
        bool ServerTransferSent{false};
        /** @brief 是否已尝试发送客户端传输结束通知。 */
        bool ClientTransferSent{false};
        /** @brief 是否已尝试发送服务端清理结束通知。 */
        bool ServerCleanupSent{false};
        /** @brief 是否已尝试发送客户端清理结束通知。 */
        bool ClientCleanupSent{false};
        /** @brief 服务端是否满足传输完成条件。 */
        bool ServerComplete{false};
        /** @brief 客户端是否满足发送与回显完成条件。 */
        bool ClientComplete{false};
        /** @brief 本通道在该轮中的索引。 */
        std::size_t LaneIndex{0};
        /** @brief 诊断输出借用的协议名称。 */
        const char *ProtocolName{"protocol"};
        /** @brief 是否输出诊断信息。 */
        bool Diagnose{false};
    };

    /** @brief 汇总一轮协议传输的耗时、流量和资源测量值。 */
    struct ProtocolRound final
    {
        /** @brief 本轮业务阶段耗时，单位为纳秒。 */
        std::int64_t WallNs{0};
        /** @brief 所有通道发送的总字节数。 */
        std::size_t Sent{0};
        /** @brief 所有通道接收的回显总字节数。 */
        std::size_t Echoed{0};
        /** @brief 所有通道和校验记录的错误数。 */
        std::size_t Errors{0};
        /** @brief 汇总时记录的预期输入哈希。 */
        std::uint64_t ExpectedInputHash{InitialHash};
        /** @brief 汇总时记录的服务端输入哈希。 */
        std::uint64_t ServerInputHash{InitialHash};
        /** @brief 汇总时记录的客户端回显哈希。 */
        std::uint64_t ClientOutputHash{InitialHash};
        /** @brief 所有通道不完整读写的累计次数。 */
        std::size_t PartialIo{0};
        /** @brief 所有通道的数据块耗时样本，单位为纳秒。 */
        std::vector<std::int64_t> BlockSamples;
        /** @brief 进程用户态 CPU 时间增量，单位为 100 纳秒。 */
        std::uint64_t CpuUser100ns{0};
        /** @brief 进程内核态 CPU 时间增量，单位为 100 纳秒。 */
        std::uint64_t CpuKernel100ns{0};
        /** @brief 测量期间及边界采样到的最大工作集，单位为字节。 */
        std::size_t PeakWorkingSet{0};
        /** @brief 测量期间及边界采样到的最大私有使用量，单位为字节。 */
        std::size_t PeakPrivateUsage{0};
        /** @brief 测量期间完成的进程采样次数。 */
        std::size_t ProcessSampleCount{0};
        /** @brief 进程边界和期间采样是否均有效。 */
        bool ProcessAvailable{false};
        /** @brief 业务阶段的全局分配统计。 */
        ProtocolBenchAllocation::Snapshot GlobalAllocations{};
        /** @brief 各通道和汇总检查是否全部满足。 */
        bool Completed{false};
    };

    /** @brief 保存多轮协议传输的测量结果。 */
    struct ProtocolSeries final
    {
        /** @brief 按执行顺序保存的各轮结果。 */
        std::array<ProtocolRound, ProtocolRoundCount> Rounds;
    };

    /** @brief 基准各阶段使用的完成通知通道。 */
    using DoneChannel = Net::experimental::channel<void(boost::system::error_code)>;

    /** @brief 保存单条通道的传输参数、资源和阶段同步通道。 */
    struct LaneExecution final
    {
        /** @brief 该通道使用的回环监听器。 */
        std::shared_ptr<Net::ip::tcp::acceptor> Acceptor;
        /** @brief 该通道要传输的字节数。 */
        std::size_t Total{0};
        /** @brief 每次处理的数据块上限，单位为字节。 */
        std::size_t BlockSize{0};
        /** @brief 客户端、服务端和协调任务共享的指标。 */
        std::shared_ptr<LaneMetric> Metric;
        /** @brief 两端就绪时向轮次协调者发送通知的通道。 */
        std::shared_ptr<DoneChannel> Ready;
        /** @brief 轮次协调者放行两端开始传输的通道。 */
        std::shared_ptr<DoneChannel> Start;
        /** @brief 两端向通道协调者报告传输结束的通道。 */
        std::shared_ptr<DoneChannel> TransferDone;
        /** @brief 两端向通道协调者报告清理结束的通道。 */
        std::shared_ptr<DoneChannel> CleanupDone;
        /** @brief 放行通道或其一端结束并清理的通道。 */
        std::shared_ptr<DoneChannel> End;
        /** @brief 通道向轮次协调者报告传输结束的通道。 */
        std::shared_ptr<DoneChannel> Done;
        /** @brief 通道向轮次协调者报告两端清理结束的通道。 */
        std::shared_ptr<DoneChannel> Exited;
        /** @brief 本通道在轮次中的索引。 */
        std::size_t LaneIndex{0};
        /** @brief 诊断输出借用的协议名称。 */
        const char *ProtocolName{"protocol"};
        /** @brief 是否输出诊断信息。 */
        bool Diagnose{false};
    };

#ifdef _WIN32
    /** @brief 保存一次进程 CPU 时间和内存使用采样。 */
    struct ProcessSample final
    {
        /** @brief 采样时进程用户态 CPU 时间，单位为 100 纳秒。 */
        std::uint64_t User100ns{0};
        /** @brief 采样时进程内核态 CPU 时间，单位为 100 纳秒。 */
        std::uint64_t Kernel100ns{0};
        /** @brief 采样时工作集大小，单位为字节。 */
        std::size_t WorkingSet{0};
        /** @brief 采样时私有使用量，单位为字节。 */
        std::size_t PrivateUsage{0};
        /** @brief CPU 时间和内存查询是否均成功。 */
        bool Available{false};
    };

    /**
     * @brief 采集当前进程的 CPU 时间和内存使用量。
     * @return 各项采样值及查询是否全部成功的标记。
     */
    [[nodiscard]] inline auto SampleProcess()
        -> ProcessSample
    {
        ProcessSample Result;
        FILETIME CreateTime{}, ExitTime{}, KernelTime{}, UserTime{};
        const auto TimesAvailable = GetProcessTimes(
            GetCurrentProcess(), &CreateTime, &ExitTime, &KernelTime, &UserTime) != FALSE;
        if (TimesAvailable)
        {
            ULARGE_INTEGER User{}, Kernel{};
            User.LowPart = UserTime.dwLowDateTime;
            User.HighPart = UserTime.dwHighDateTime;
            Kernel.LowPart = KernelTime.dwLowDateTime;
            Kernel.HighPart = KernelTime.dwHighDateTime;
            Result.User100ns = User.QuadPart;
            Result.Kernel100ns = Kernel.QuadPart;
        }
        PROCESS_MEMORY_COUNTERS_EX Counters{};
        Counters.cb = sizeof(Counters);
        const auto MemoryAvailable = K32GetProcessMemoryInfo(
            GetCurrentProcess(), reinterpret_cast<PROCESS_MEMORY_COUNTERS *>(&Counters),
            sizeof(Counters)) != FALSE;
        if (MemoryAvailable)
        {
            Result.WorkingSet = Counters.WorkingSetSize;
            Result.PrivateUsage = Counters.PrivateUsage;
        }
        Result.Available = TimesAvailable && MemoryAvailable;
        return Result;
    }
#endif

    /** @brief 管理一轮进程级分配计数窗口，不支持并发或嵌套窗口。 */
    class GlobalAllocationWindow final
    {
    public:
        /** @brief 清零分配计数并开启窗口。 */
        GlobalAllocationWindow()
        {
            ProtocolBenchAllocation::Start();
        }

        /** @brief 尚未结束时停止窗口并保存计数。 */
        ~GlobalAllocationWindow()
        {
            End();
        }

        /** @brief 停止计数并保存各计数器的当前值；重复调用不再读取。 */
        auto End() noexcept
            -> void
        {
            if (!Active_)
            {
                return;
            }
            ProtocolBenchAllocation::Stop();
            Snapshot_ = ProtocolBenchAllocation::Read();
            Active_ = false;
        }

        /**
         * @brief 获取已经保存的分配统计。
         * @return 结束窗口时保存的计数；尚未结束时返回初始零值。
         */
        [[nodiscard]] auto Stats() const noexcept
            -> ProtocolBenchAllocation::Snapshot
        {
            return Snapshot_;
        }

    private:
        /** @brief 本窗口是否仍在记录。 */
        bool Active_{true};
        /** @brief 窗口结束时保存的分配统计。 */
        ProtocolBenchAllocation::Snapshot Snapshot_{};
    };

    /** @brief 记录协议传输期间的内存采样次数和观测峰值。 */
    struct ProtocolSamplerState final
    {
        /** @brief 请求采样任务停止的标记。 */
        std::atomic<bool> Stop{false};
        /** @brief 已完成的进程采样次数。 */
        std::size_t Samples{0};
        /** @brief 已采集的最大工作集，单位为字节。 */
        std::size_t PeakWorkingSet{0};
        /** @brief 已采集的最大私有使用量，单位为字节。 */
        std::size_t PeakPrivateUsage{0};
        /** @brief 采样与阶段等待是否均未失败。 */
        bool Valid{true};
    };

    /** @brief 保存采样任务的共享状态和阶段同步通道。 */
    struct ProtocolSamplerExecution final
    {
        /** @brief 采样任务共享的状态。 */
        std::shared_ptr<ProtocolSamplerState> State;
        /** @brief 采样任务启动后通知协调者的通道。 */
        std::shared_ptr<DoneChannel> Started;
        /** @brief 协调者放行采样的通道。 */
        std::shared_ptr<DoneChannel> StartSampling;
        /** @brief 采样任务结束后通知协调者的通道。 */
        std::shared_ptr<DoneChannel> Done;
    };

    /** @brief 配置单轮协议传输的规模、通道数和诊断选项。 */
    struct ProtocolRoundOptions final
    {
        /** @brief 每条通道传输的总字节数。 */
        std::size_t Total{0};
        /** @brief 每次处理的数据块上限，单位为字节。 */
        std::size_t BlockSize{0};
        /** @brief 本轮并发通道数。 */
        std::size_t LaneCount{0};
        /** @brief 每条通道预期输入载荷的哈希。 */
        std::uint64_t ExpectedInputHash{InitialHash};
        /** @brief 诊断输出借用的协议名称。 */
        const char *ProtocolName{"protocol"};
        /** @brief 是否输出诊断信息。 */
        bool Diagnose{false};
    };

    /** @brief 持有一轮协议基准的监听器、通道状态和同步对象。 */
    struct ProtocolRoundExecution final
    {
        /** @brief 本轮借用的 I/O 上下文。 */
        Net::io_context *IoContext{nullptr};
        /** @brief 每条通道传输的总字节数。 */
        std::size_t Total{0};
        /** @brief 每次处理的数据块上限，单位为字节。 */
        std::size_t BlockSize{0};
        /** @brief 按通道顺序持有的回环监听器。 */
        std::vector<std::shared_ptr<Net::ip::tcp::acceptor>> Acceptors;
        /** @brief 按通道顺序持有的测量指标。 */
        std::vector<std::shared_ptr<LaneMetric>> Metrics;
        /** @brief 按通道顺序保存的任务参数。 */
        std::vector<LaneExecution> Executions;
        /** @brief 接收各通道两端就绪通知的通道。 */
        std::shared_ptr<DoneChannel> Ready;
        /** @brief 放行各通道两端开始传输的通道。 */
        std::shared_ptr<DoneChannel> StartGate;
        /** @brief 接收各通道传输结束通知的通道。 */
        std::shared_ptr<DoneChannel> Done;
        /** @brief 放行各通道结束并清理的通道。 */
        std::shared_ptr<DoneChannel> End;
        /** @brief 接收各通道清理结束通知的通道。 */
        std::shared_ptr<DoneChannel> Exited;
        /** @brief 业务阶段开始时的单调时钟值，单位为纳秒。 */
        std::int64_t BusinessStart{0};
        /** @brief 业务阶段结束时的单调时钟值，单位为纳秒。 */
        std::int64_t BusinessEnd{0};
        /** @brief 业务阶段结束后保存的分配统计。 */
        ProtocolBenchAllocation::Snapshot GlobalStats{};
        /** @brief 业务阶段完成的进程采样次数。 */
        std::size_t ProcessSampleCount{0};
        /** @brief 期间采样到的最大工作集，单位为字节。 */
        std::size_t SamplePeakWorkingSet{0};
        /** @brief 期间采样到的最大私有使用量，单位为字节。 */
        std::size_t SamplePeakPrivateUsage{0};
        /** @brief 期间采样是否有效。 */
        bool ProcessSamplerValid{true};
        /** @brief 诊断输出借用的协议名称。 */
        const char *ProtocolName{"protocol"};
        /** @brief 是否输出诊断信息。 */
        bool Diagnose{false};
#ifdef _WIN32
        /** @brief 业务阶段开始前的进程采样。 */
        ProcessSample ProcessBefore;
        /** @brief 业务阶段结束后的进程采样。 */
        ProcessSample ProcessAfter;
#endif
    };

    /** @brief 保存输出协议基准多轮结果所需的名称、规模和结果。 */
    struct ProtocolSeriesPrintRequest final
    {
        /** @brief 借用的报告名称。 */
        const char *Name{nullptr};
        /** @brief 每条通道传输的总字节数。 */
        std::size_t Total{0};
        /** @brief 每轮并发通道数。 */
        std::size_t LaneCount{0};
        /** @brief 借用的多轮测量结果。 */
        const ProtocolSeries *Series{nullptr};
    };

    /**
     * @brief 读取单调时钟。
     * @return 时钟起点以来的纳秒计数。
     */
    auto NowNs()
        -> std::int64_t;
    /**
     * @brief 将字节追加到累计载荷哈希。
     * @param[in,out] Hash 读入并更新的累计哈希。
     * @param Data 调用期间借用的输入字节。
     */
    auto HashBytes(std::uint64_t &Hash, std::span<const std::byte> Data)
        -> void;
    /**
     * @brief 按偏移生成测试载荷。
     * @param[out] Buffer 调用期间写入的缓冲。
     * @param Offset 载荷中的起始字节偏移。
     */
    auto FillPayload(std::span<std::byte> Buffer, std::size_t Offset)
        -> void;
    /**
     * @brief 计算指定长度测试载荷的预期哈希。
     * @param Total 载荷长度，单位为字节。
     * @return 从初始值开始计算的累计哈希。
     */
    [[nodiscard]] auto PayloadHash(std::size_t Total)
        -> std::uint64_t;
    /**
     * @brief 在启用诊断时输出通道阶段和指标。
     * @param Metric 调用期间借用的通道指标。
     * @param Side 调用期间借用的端点名称。
     * @param Stage 调用期间借用的阶段名称。
     */
    auto PrintLaneDiagnostic(const LaneMetric &Metric, const char *Side,
                             const char *Stage)
        -> void;
    /**
     * @brief 首次到达指定端的就绪阶段时尝试发送通知。
     * @param[in,out] Metric 保存通知标记的通道指标。
     * @param Server 为 true 时选择服务端，否则选择客户端。
     * @param Ready 接收通知的共享通道。
     */
    auto SignalLaneReady(LaneMetric &Metric, bool Server,
                         const std::shared_ptr<DoneChannel> &Ready)
        -> void;
    /**
     * @brief 首次到达指定端的传输结束阶段时尝试发送通知。
     * @param[in,out] Metric 保存通知标记的通道指标。
     * @param Server 为 true 时选择服务端，否则选择客户端。
     * @param TransferDone 接收通知的共享通道。
     */
    auto SignalLaneTransfer(LaneMetric &Metric, bool Server,
                            const std::shared_ptr<DoneChannel> &TransferDone)
        -> void;
    /**
     * @brief 首次到达指定端的清理结束阶段时尝试发送通知。
     * @param[in,out] Metric 保存通知标记的通道指标。
     * @param Server 为 true 时选择服务端，否则选择客户端。
     * @param CleanupDone 接收通知的共享通道。
     */
    auto SignalLaneCleanup(LaneMetric &Metric, bool Server,
                           const std::shared_ptr<DoneChannel> &CleanupDone)
        -> void;
    /**
     * @brief 等待通道一端收到结束通知。
     * @param Request 借用的通道参数，须保持有效至等待结束。
     * @param Server 为 true 时输出服务端诊断，否则输出客户端诊断。
     * @return 等待通知接收及诊断输出结束；接收失败时抛出异常。
     */
    auto WaitLaneEnd(const LaneExecution &Request, bool Server)
        -> Net::awaitable<void>;
    /**
     * @brief 请求关闭指定端载体并释放该端持有的缓冲。
     * @param[in,out] Metric 保存载体和缓冲的通道指标。
     * @param Server 为 true 时选择服务端，否则选择客户端。
     */
    auto ReleaseLaneMetric(LaneMetric &Metric, bool Server)
        -> void;
    /**
     * @brief 创建轮次监听器、通道指标和阶段同步对象。
     * @param IoContext 借用的 I/O 上下文，须在返回对象使用期间保持有效。
     * @param Options 调用期间借用的轮次配置；名称文本须保持有效至轮次使用结束。
     * @return 持有轮次资源和通道参数的对象。
     */
    auto MakeProtocolRoundExecution(Net::io_context &IoContext,
                                    const ProtocolRoundOptions &Options)
        -> ProtocolRoundExecution;
    /**
     * @brief 在启用诊断时输出轮次阶段。
     * @param Request 调用期间借用的轮次状态。
     * @param Stage 调用期间借用的阶段名称。
     */
    auto PrintRoundDiagnostic(const ProtocolRoundExecution &Request,
                              const char *Stage)
        -> void;
    /**
     * @brief 等待放行并周期采样进程资源，结束时发送通知。
     * @param Request 按值接收的采样状态和阶段通道。
     * @return 等待采样任务结束；采样或等待失败时在共享状态中标记无效。
     */
    auto RunProtocolSampler(ProtocolSamplerExecution Request)
        -> Net::awaitable<void>;
    /**
     * @brief 将字节向量转换为可写视图。
     * @param Buffer 借用的字节向量。
     * @return 指向原向量存储的视图；重分配或销毁后失效。
     */
    [[nodiscard]] auto AsBytes(std::vector<std::uint8_t> &Buffer)
        -> std::span<std::byte>;
    /**
     * @brief 将字节向量转换为只读视图。
     * @param Buffer 借用的字节向量。
     * @return 指向原向量存储的视图；重分配或销毁后失效。
     */
    [[nodiscard]] auto AsConstBytes(const std::vector<std::uint8_t> &Buffer)
        -> std::span<const std::byte>;
    /**
     * @brief 循环写入缓冲，直到写完、失败或停止推进。
     * @param Conn 借用的载体句柄，须保持有效至协程完成。
     * @param Data 借用的输入缓冲，须保持有效且不变至协程完成。
     * @param[out] ErrorCode 接收操作错误，须保持有效至协程完成；空输入时不改写。
     * @return 等待写入结束，返回累计字节数；零进度或越界时可能不足缓冲长度。
     */
    [[nodiscard]] auto WriteAll(
        const Prism::SharedIoCarrier &Conn,
        std::span<const std::byte> Data,
        std::error_code &ErrorCode)
        -> Net::awaitable<std::size_t>;
    /**
     * @brief 循环读取缓冲，直到读满、失败或停止推进。
     * @param Conn 借用的载体句柄，须保持有效至协程完成。
     * @param Data 借用的输出缓冲，须保持有效至协程完成。
     * @param[out] ErrorCode 接收操作错误，须保持有效至协程完成；空输入时不改写。
     * @return 等待读取结束，返回累计字节数；零进度或越界时可能不足缓冲长度。
     */
    [[nodiscard]] auto ReadExact(
        const Prism::SharedIoCarrier &Conn,
        std::span<std::byte> Data,
        std::error_code &ErrorCode)
        -> Net::awaitable<std::size_t>;
    /**
     * @brief 启动协程并驱动 I/O 上下文至无待执行工作。
     * @param IoContext 调用期间借用的 I/O 上下文。
     * @param Coroutine 按值接管的协程。
     * @return 协程完成时的异常指针；没有异常时为空。
     */
    auto RunBenchIo(Net::io_context &IoContext, Net::awaitable<void> Coroutine)
        -> std::exception_ptr;
    /**
     * @brief 执行一轮协议通道并汇总测量结果。
     * @param Options 调用期间借用的轮次配置。
     * @param Runner 创建每条通道任务的函数。
     * @return 本轮流量、完成状态和资源测量值。
     */
    [[nodiscard]] auto RunProtocolRound(const ProtocolRoundOptions &Options,
                                        LaneRunner Runner)
        -> ProtocolRound;
    /**
     * @brief 执行一轮 SOCKS5 传输基准。
     * @param Options 调用期间借用的轮次配置。
     * @return 本轮流量、完成状态和资源测量值。
     */
    [[nodiscard]] auto RunSocksRound(const ProtocolRoundOptions &Options)
        -> ProtocolRound;
    /**
     * @brief 执行一轮 VMess 传输基准。
     * @param Options 调用期间借用的轮次配置。
     * @return 本轮流量、完成状态和资源测量值。
     */
    [[nodiscard]] auto RunVmessRound(const ProtocolRoundOptions &Options)
        -> ProtocolRound;
    /**
     * @brief 协调一条 SOCKS5 通道的传输和清理。
     * @param Request 按值接收的通道资源和阶段通道。
     * @return 等待两端传输及清理通知完成。
     */
    auto RunSocksLane(LaneExecution Request)
        -> Net::awaitable<void>;
    /**
     * @brief 协调一条 VMess 通道的传输和清理。
     * @param Request 按值接收的通道资源和阶段通道。
     * @return 等待两端传输及清理通知完成。
     */
    auto RunVmessLane(LaneExecution Request)
        -> Net::awaitable<void>;
    /**
     * @brief 依次运行 SOCKS5 和 VMess 单通道诊断。
     * @param Total 每条通道传输的总字节数。
     * @param BlockSize 每次传输的块大小。
     * @return 两个诊断场景均满足检查时返回 0，否则返回 1。
     */
    auto RunProtocolDiagnosis(std::size_t Total, std::size_t BlockSize)
        -> int;

    /**
     * @brief 运行并输出分配和失败路径预检。
     * @return 两项预检均通过时返回 0，否则返回 1。
     */
    auto RunPreflightDiagnosis()
        -> int;
    /**
     * @brief 验证普通和对齐分配的计数。
     * @param Diagnose 为 true 时输出预检阶段信息。
     * @return 分配及计数检查通过时为 true，否则为 false。
     */
    [[nodiscard]] auto RunAllocationPreflight(bool Diagnose = false)
        -> bool;
    /**
     * @brief 验证传输失败和关闭路径的预检结果。
     * @param Diagnose 为 true 时输出预检阶段信息。
     * @return 失败路径检查通过时为 true，否则为 false。
     */
    [[nodiscard]] auto RunFailurePreflightCase(bool Diagnose = false)
        -> bool;
    /**
     * @brief 测量 VMess 分块加密和输出校验哈希。
     * @param Reuse 为 true 时复用缓冲，否则每块创建缓冲。
     * @return 本轮耗时、输出哈希、字节数和有效性。
     * @note 计时包含缓冲创建、加密和逐块哈希。
     */
    [[nodiscard]] auto BenchVmessChunk(bool Reuse)
        -> ChunkRun;
    /**
     * @brief 输出协议基准各轮统计并检查结果。
     * @param Request 同步借用的报告输入；名称须指向有效文本，序列指针须非空。
     * @return 所有轮次及汇总检查均满足时为 true，否则为 false。
     */
    [[nodiscard]] auto PrintProtocolSeries(const ProtocolSeriesPrintRequest &Request)
        -> bool;
    /**
     * @brief 输出五轮结果并检查传输吞吐门槛。
     * @param Name 调用期间借用的报告名称。
     * @param Bytes 每轮传输的字节数。
     * @param Statistics 调用期间借用的五轮耗时。
     * @return 所有样本有效且中位吞吐不低于门槛时为 true，否则为 false。
     */
    [[nodiscard]] auto Gate(const char *Name, std::size_t Bytes,
                            const Result &Statistics)
        -> bool;

}
