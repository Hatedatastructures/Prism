/**
 * @file XferPerf.hpp
 * @brief TransferPerf 的 endpoint、round、allocation 与 CLI owner 契约。
 */

#pragma once

#include <boost/asio.hpp>
#include <boost/asio/co_spawn.hpp>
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
#include <limits>
#include <memory>
#include <memory_resource>
#include <span>
#include <string>
#include <system_error>
#include <thread>
#include <utility>
#include <vector>

#ifdef _WIN32
// clang-format off
#include <windows.h>
#include <psapi.h>
// clang-format on
#endif

#include <Prism/Network/Transport/IoTransport.hpp>
#include <Prism/Network/Transport/Reliable.hpp>
#include <Prism/Network/Transport/Stream/Connector.hpp>

namespace Net = boost::asio;
namespace Transport = Prism::Transport;

namespace TransferPerfAllocation
{
    /** @brief 保存性能测试期间的全局分配与释放计数器。 */
    struct Counters final
    {
        /** @brief 是否正在统计全局分配和释放。 */
        std::atomic<bool> Active{false};
        /** @brief 普通分配的次数。 */
        std::atomic<std::size_t> OrdinaryAllocations{0};
        /** @brief 对齐分配的次数。 */
        std::atomic<std::size_t> AlignedAllocations{0};
        /** @brief 普通分配请求的累计字节数。 */
        std::atomic<std::size_t> OrdinaryBytes{0};
        /** @brief 对齐分配请求的累计字节数。 */
        std::atomic<std::size_t> AlignedBytes{0};
        /** @brief 普通释放的次数。 */
        std::atomic<std::size_t> OrdinaryFrees{0};
        /** @brief 对齐释放的次数。 */
        std::atomic<std::size_t> AlignedFrees{0};
    };

    inline Counters State;

    /** @brief 复制一次读取到的分配与释放计数。 */
    struct Snapshot final
    {
        /** @brief 普通分配次数。 */
        std::size_t OrdinaryAllocations{0};
        /** @brief 对齐分配次数。 */
        std::size_t AlignedAllocations{0};
        /** @brief 普通分配的累计字节数。 */
        std::size_t OrdinaryBytes{0};
        /** @brief 对齐分配的累计字节数。 */
        std::size_t AlignedBytes{0};
        /** @brief 普通释放次数。 */
        std::size_t OrdinaryFrees{0};
        /** @brief 对齐释放次数。 */
        std::size_t AlignedFrees{0};
    };

    /** @brief 清零全局计数并开始记录分配和释放。 */
    inline auto Start() noexcept
        -> void
    {
        State.OrdinaryAllocations.store(0, std::memory_order_relaxed);
        State.AlignedAllocations.store(0, std::memory_order_relaxed);
        State.OrdinaryBytes.store(0, std::memory_order_relaxed);
        State.AlignedBytes.store(0, std::memory_order_relaxed);
        State.OrdinaryFrees.store(0, std::memory_order_relaxed);
        State.AlignedFrees.store(0, std::memory_order_relaxed);
        State.Active.store(true, std::memory_order_release);
    }

    /** @brief 停止记录全局分配和释放。 */
    inline auto Stop() noexcept
        -> void
    {
        State.Active.store(false, std::memory_order_release);
    }

    /**
     * @brief 分别读取分配和释放计数器。
     * @return 各计数器的当前值；并发更新时不是整体原子快照。
     */
    [[nodiscard]] inline auto ReadSnapshot() noexcept
        -> Snapshot
    {
        return {State.OrdinaryAllocations.load(std::memory_order_relaxed),
            State.AlignedAllocations.load(std::memory_order_relaxed),
            State.OrdinaryBytes.load(std::memory_order_relaxed),
            State.AlignedBytes.load(std::memory_order_relaxed),
            State.OrdinaryFrees.load(std::memory_order_relaxed),
            State.AlignedFrees.load(std::memory_order_relaxed)};
    }
} // namespace TransferPerfAllocation

namespace TransferPerf
{
    inline constexpr std::uint64_t InitialHash = 1469598103934665603ULL;
    inline constexpr std::size_t DeterministicFragmentBytes = 4096;
    inline constexpr std::size_t CompareRoundCount = 5;
    inline constexpr std::size_t ExpectedCompareGroups = 45;
    inline constexpr std::size_t ExpectedCompareLanes = 105;

    namespace Detail
    {
        /**
         * @brief 获取传输预检结果的报告文本。
         * @param Passed 预检是否通过。
         * @return 指向静态的 pass 或 fail 文本。
         */
        [[nodiscard]] inline auto PreflightResultText(const bool Passed) noexcept
            -> const char*
        {
            if (Passed)
            {
                return "pass";
            }
            return "fail";
        }
    } // namespace Detail

    using CompletionChannel = Net::experimental::channel<void(boost::system::error_code, bool)>;
    using IoCallback = Net::experimental::channel<void(boost::system::error_code, std::size_t)>;
    using GateChannel = Net::experimental::channel<void(boost::system::error_code)>;
    using LaneSignalChannel = Net::experimental::channel<void(boost::system::error_code, std::size_t)>;
    /** @brief 选择传输性能测试使用的 I/O 入口。 */
    enum class IoMode : std::uint8_t
    {
        /** @brief 直接使用载体的完成回调入口。 */
        Direct,
        /** @brief 使用 awaitable 桥接载体入口。 */
        AwaitableBridge,
        /** @brief 通过适配器使用分散聚集 I/O。 */
        ScatterGather
    };
    class AwaitableBridge;

    /** @brief 持有比较测试使用的载体、适配器和分片大小。 */
    struct IoEndpoint final
    {
        /** @brief 正式测量使用 TCP 叶载体，预检客户端在其前观察读提交。 */
        Prism::SharedIoTransport Carrier;
        /** @brief awaitable 桥接模式使用的载体包装。 */
        std::shared_ptr<AwaitableBridge> Bridge;
        /** @brief 分散聚集模式使用的流适配器。 */
        std::unique_ptr<Prism::Transport::Connector> Scatter;
        /** @brief 测试使用的确定性分片大小，单位为字节。 */
        std::size_t FragmentBytes{DeterministicFragmentBytes};
    };

    /** @brief 保存读取错误的原生类别、消息和值。 */
    struct ErrorProjection final
    {
        /** @brief 原生错误类别的名称。 */
        std::string RawCategory;
        /** @brief 原生错误的消息。 */
        std::string RawMessage;
        /** @brief 原生错误的数值。 */
        int RawValue{0};
    };

    /**
     * @brief 提供端点读取所需的模式、缓冲和诊断位置。
     * @details 端点、缓冲和诊断输出须活到读取完成。
     */
    struct EndpointReadRequest final
    {
        /** @brief 借用的读取端点。 */
        IoEndpoint& Endpoint;
        /** @brief 本次读取使用的 I/O 模式。 */
        IoMode Mode;
        /** @brief 借用的接收缓冲。 */
        std::span<std::byte> Buffer;
        /** @brief 可选的错误投影输出位置。 */
        ErrorProjection* Diagnostic{nullptr};
    };

    /** @brief 保存传输比较的耗时、字节、哈希和资源采样结果。 */
    struct IoCompareResult final
    {
        /** @brief 本轮墙钟耗时，单位为纳秒。 */
        std::int64_t WallNs{0};
        /** @brief 本轮发送的字节数。 */
        std::size_t Sent{0};
        /** @brief 本轮接收的字节数。 */
        std::size_t Received{0};
        /** @brief 本轮部分 I/O 的次数。 */
        std::size_t Partial{0};
        /** @brief 本轮记录的错误次数。 */
        std::size_t Errors{0};
        /** @brief 预期输入载荷的哈希。 */
        std::uint64_t ExpectedInputHash{InitialHash};
        /** @brief 服务端收到的输入载荷哈希。 */
        std::uint64_t ServerInputHash{InitialHash};
        /** @brief 客户端收到的输出载荷哈希。 */
        std::uint64_t ClientOutputHash{InitialHash};
        /** @brief 每个传输块的耗时样本，单位为纳秒。 */
        std::vector<std::int64_t> BlockSamples;
        /** @brief 普通内存资源分配次数。 */
        std::size_t OrdinaryAllocations{0};
        /** @brief 对齐内存资源分配次数。 */
        std::size_t AlignedAllocations{0};
        /** @brief 普通内存资源分配的累计字节数。 */
        std::size_t OrdinaryBytes{0};
        /** @brief 对齐内存资源分配的累计字节数。 */
        std::size_t AlignedBytes{0};
        /** @brief 本轮用户态 CPU 时间增量，单位为 100 纳秒。 */
        std::uint64_t CpuUser100ns{0};
        /** @brief 本轮内核态 CPU 时间增量，单位为 100 纳秒。 */
        std::uint64_t CpuKernel100ns{0};
        /** @brief 采样到的最大工作集，单位为字节。 */
        std::size_t PeakWorkingSet{0};
        /** @brief 采样到的最大私有内存，单位为字节。 */
        std::size_t PeakPrivateUsage{0};
        /** @brief 本轮进程采样尝试次数。 */
        std::size_t ProcessSampleCount{0};
        /** @brief 本轮读取的全局分配统计。 */
        TransferPerfAllocation::Snapshot GlobalAllocations{};
        /** @brief 进程时间和内存采样是否可用。 */
        bool ProcessAvailable{false};
        /** @brief 本轮通道编号；默认值表示尚未设置。 */
        std::size_t LaneId{(std::numeric_limits<std::size_t>::max)()};
        /** @brief 服务端任务是否完成预期传输。 */
        bool ServerCompleted{false};
        /** @brief 本轮传输和校验是否完成。 */
        bool Completed{false};
    };

    using IoCompareResultChannel =
        Net::experimental::channel<void(boost::system::error_code, IoCompareResult)>;

    /** @brief 记录普通及对齐分配的次数和字节数。 */
    struct AllocationStats final
    {
        /** @brief 普通分配次数。 */
        std::size_t OrdinaryAllocations{0};
        /** @brief 对齐分配次数。 */
        std::size_t AlignedAllocations{0};
        /** @brief 普通分配的累计字节数。 */
        std::size_t OrdinaryBytes{0};
        /** @brief 对齐分配的累计字节数。 */
        std::size_t AlignedBytes{0};
    };

    /** @brief 保存各轮进程 CPU、内存和分配采样数据。 */
    struct ProcessMetrics final
    {
        /** @brief 各轮用户态 CPU 时间增量，单位为 100 纳秒。 */
        std::array<std::uint64_t, 5> CpuUser100ns{};
        /** @brief 各轮内核态 CPU 时间增量，单位为 100 纳秒。 */
        std::array<std::uint64_t, 5> CpuKernel100ns{};
        /** @brief 各轮采样到的最大工作集，单位为字节。 */
        std::array<std::size_t, 5> WorkingSet{};
        /** @brief 各轮采样到的最大私有内存，单位为字节。 */
        std::array<std::size_t, 5> PrivateUsage{};
        /** @brief 各轮进程采样尝试次数。 */
        std::array<std::size_t, 5> SampleCount{};
        /** @brief 各轮读取的全局分配统计。 */
        std::array<TransferPerfAllocation::Snapshot, 5> GlobalAllocations{};
        /** @brief 各轮进程采样是否可用。 */
        std::array<bool, 5> Available{};
    };

    /** @brief 保存进程采样任务的停止标志、峰值与有效状态。 */
    struct ProcessSamplerState final
    {
        /** @brief 请求采样任务停止的标志。 */
        std::atomic<bool> Stop{false};
        /** @brief 已执行的进程采样尝试次数。 */
        std::size_t SampleCount{0};
        /** @brief 已采集的最大工作集，单位为字节。 */
        std::size_t PeakWorkingSet{0};
        /** @brief 已采集的最大私有内存，单位为字节。 */
        std::size_t PeakPrivateUsage{0};
        /** @brief 采样过程中是否保持有效。 */
        bool Valid{true};
    };

    /** @brief 提供通道就绪通知及其一次性交付状态。 */
    struct LaneReadyRequest final
    {
        /** @brief 借用的通道就绪通知。 */
        const std::shared_ptr<LaneSignalChannel>& Ready;
        /** @brief 借用的就绪通知一次性交付标记。 */
        const std::shared_ptr<std::atomic_bool>& Signaled;
        /** @brief 发送通知的通道下标。 */
        std::size_t LaneIndex{0};
        /** @brief 通道启动是否成功。 */
        bool Success{false};
    };

    /** @brief 持有进程采样状态及开始、采样和完成信号。 */
    struct ProcessSamplerRequest final
    {
        /** @brief 共享持有的采样状态。 */
        std::shared_ptr<ProcessSamplerState> State;
        /** @brief 通知采样任务已启动的通道。 */
        std::shared_ptr<GateChannel> Started;
        /** @brief 允许采样开始的通道。 */
        std::shared_ptr<GateChannel> StartSampling;
        /** @brief 通知采样任务已结束的通道。 */
        std::shared_ptr<GateChannel> Done;
    };

    /** @brief 配置一次传输比较轮次的模式、负载及校验条件。 */
    struct CompareRoundRequest final
    {
        /** @brief 本轮使用的 I/O 模式。 */
        IoMode Mode{IoMode::Direct};
        /** @brief 本轮并发传输通道数。 */
        std::size_t LaneCount{1};
        /** @brief 每条通道的传输总量，单位为字节。 */
        std::size_t TotalBytes{0};
        /** @brief 单次传输块的大小，单位为字节。 */
        std::size_t BlockSize{0};
        /** @brief 本轮测量的序号。 */
        std::size_t Round{0};
        /** @brief 预期输入载荷的哈希。 */
        std::uint64_t ExpectedInputHash{InitialHash};
        /** @brief 是否注入启动失败用于预检。 */
        bool InjectStartupFailure{false};
    };

    /** @brief 借用一组比较样本并提供汇总输出所需的指标。 */
    struct CompareMetricsRequest final
    {
        /** @brief 借用的 I/O 模式名称。 */
        const char* Name{nullptr};
        /** @brief 比较组的并发通道数。 */
        std::size_t LaneCount{0};
        /** @brief 借用的各轮墙钟耗时样本，单位为纳秒。 */
        const std::array<std::int64_t, 5>& WallSamples;
        /** @brief 借用的传输块耗时样本，单位为纳秒。 */
        const std::vector<std::int64_t>& BlockSamples;
        /** @brief 借用的分配统计。 */
        const AllocationStats& Allocation;
        /** @brief 借用的进程采样统计。 */
        const ProcessMetrics& Process;
        /** @brief 每轮确认传输的字节数。 */
        std::size_t ConfirmedBytesPerRound{0};
        /** @brief 比较组累计的部分 I/O 次数。 */
        std::size_t Partial{0};
        /** @brief 预期输入载荷的哈希。 */
        std::uint64_t ExpectedInputHash{InitialHash};
        /** @brief 服务端输入载荷的哈希。 */
        std::uint64_t ServerInputHash{InitialHash};
        /** @brief 客户端输出载荷的哈希。 */
        std::uint64_t ClientOutputHash{InitialHash};
    };
#ifdef _WIN32
    /** @brief 保存一次 Windows 进程时间与内存采样结果。 */
    struct ProcessSample final
    {
        /** @brief 进程用户态 CPU 时间，单位为 100 纳秒。 */
        std::uint64_t User100ns{0};
        /** @brief 进程内核态 CPU 时间，单位为 100 纳秒。 */
        std::uint64_t Kernel100ns{0};
        /** @brief 进程当前工作集，单位为字节。 */
        std::size_t WorkingSet{0};
        /** @brief 进程当前私有内存，单位为字节。 */
        std::size_t PrivateUsage{0};
        /** @brief 时间和内存数据是否均已读取。 */
        bool Available{false};
    };

    /**
     * @brief 读取当前 Windows 进程的时间和内存采样。
     * @return 按值返回采样结果；任一读取失败时 Available 为 false。
     */
    [[nodiscard]] inline auto SampleProcess()
        -> ProcessSample
    {
        ProcessSample Result;
        FILETIME CreateTime{}, ExitTime{}, KernelTime{}, UserTime{};
        const auto TimesAvailable =
            GetProcessTimes(GetCurrentProcess(), &CreateTime, &ExitTime, &KernelTime, &UserTime) != FALSE;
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
        const auto MemoryAvailable =
            K32GetProcessMemoryInfo(GetCurrentProcess(),
                reinterpret_cast<PROCESS_MEMORY_COUNTERS*>(&Counters), sizeof(Counters)) != FALSE;
        if (MemoryAvailable)
        {
            Result.WorkingSet = Counters.WorkingSetSize;
            Result.PrivateUsage = Counters.PrivateUsage;
        }
        Result.Available = TimesAvailable && MemoryAvailable;
        return Result;
    }
#endif
    /** @brief 提供按 64 字节对齐的固定大小载荷。 */
    struct alignas(64) AlignedPayload final
    {
        /** @brief 64 字节测试载荷。 */
        std::array<std::byte, 64> Bytes{};
    };

    /** @brief 配置传输比较的负载、轮次和预期规模。 */
    struct ComparePlan final
    {
        /** @brief 每条通道计划传输的字节数。 */
        std::size_t TotalBytes{256ULL * 1024 * 1024};
        /** @brief 传输块大小，单位为字节。 */
        std::size_t BlockSize{64ULL * 1024};
        /** @brief 依次比较的并发通道数。 */
        std::array<std::size_t, 3> LaneCounts{1, 2, 4};
        /** @brief 每组比较执行的轮次。 */
        std::size_t Rounds{CompareRoundCount};
        /** @brief 预期生成的比较组数。 */
        std::size_t ExpectedGroups{ExpectedCompareGroups};
        /** @brief 预期完成的通道总数。 */
        std::size_t ExpectedLanes{ExpectedCompareLanes};
        /** @brief 确定性分片大小，单位为字节。 */
        std::size_t FragmentBytes{DeterministicFragmentBytes};
    };

    /**
     * @brief 将字节序列累计到现有载荷哈希。
     * @param[in,out] Hash 待更新的哈希值。
     * @param Data 同步借用的输入字节。
     */
    auto HashBytes(std::uint64_t& Hash, std::span<const std::byte> Data)
        -> void;

    /**
     * @brief 按传输偏移填充确定性的测试载荷。
     * @param[out] Buffer 接收载荷的缓冲。
     * @param Offset 载荷在完整数据中的起始字节偏移。
     */
    auto FillPayload(std::span<std::byte> Buffer, std::size_t Offset)
        -> void;

    /**
     * @brief 计算指定长度的确定性测试载荷哈希。
     * @param Total 测试载荷的总字节数。
     * @return 从初始值计算得到的载荷哈希。
     */
    [[nodiscard]] auto PayloadHash(std::size_t Total)
        -> std::uint64_t;

    /** @brief 记录分配统计并委托默认上游内存资源。 */
    class CountingResource final : public std::pmr::memory_resource
    {
    public:
        /**
         * @brief 借用用于记录分配次数和字节数的统计对象。
         * @param Stats 须在本资源存活期间保持有效的统计对象。
         */
        explicit CountingResource(AllocationStats& Stats) : Stats_(Stats)
        {
        }

    private:
        /**
         * @brief 记录分配请求并委托默认上游资源。
         * @param Bytes 请求的字节数。
         * @param Alignment 请求的字节对齐。
         * @return 上游资源分配的内存地址。
         */
        void* do_allocate(std::size_t Bytes, std::size_t Alignment) override
        {
            if (Alignment <= alignof(std::max_align_t))
            {
                ++Stats_.OrdinaryAllocations;
                Stats_.OrdinaryBytes += Bytes;
            }
            else
            {
                ++Stats_.AlignedAllocations;
                Stats_.AlignedBytes += Bytes;
            }
            return std::pmr::new_delete_resource()->allocate(Bytes, Alignment);
        }

        /**
         * @brief 将内存归还默认上游资源。
         * @param Pointer 待归还的内存地址。
         * @param Bytes 分配时请求的字节数。
         * @param Alignment 分配时请求的字节对齐。
         */
        void do_deallocate(void* Pointer, std::size_t Bytes, std::size_t Alignment) override
        {
            std::pmr::new_delete_resource()->deallocate(Pointer, Bytes, Alignment);
        }

        /**
         * @brief 判断另一资源是否为本对象。
         * @param Other 待比较的内存资源。
         * @return 指向同一资源时为 true，否则为 false。
         */
        [[nodiscard]] auto do_is_equal(const std::pmr::memory_resource& Other) const noexcept
            -> bool override
        {
            return this == &Other;
        }

        /** @brief 由调用方持有的分配统计。 */
        AllocationStats& Stats_;
    };

    /**
     * @brief 在给定事件循环中运行测试协程。
     * @tparam Awaitable 可由 co_spawn 接管的协程类型。
     * @param IoContext 驱动协程的事件循环。
     * @param Coroutine 按值移交的测试协程。
     * @throws 若协程以异常结束，事件循环返回后重新抛出该异常。
     */
    template <typename Awaitable>
    auto RunCoroutine(Net::io_context& IoContext, Awaitable Coroutine)
        -> void
    {
        std::exception_ptr Exception;
        Net::co_spawn(IoContext, std::move(Coroutine),
            [&Exception, &IoContext](std::exception_ptr ErrorValue)
            {
                Exception = std::move(ErrorValue);
                IoContext.stop();
            });
        IoContext.run();
        if (Exception)
        {
            std::rethrow_exception(Exception);
        }
    }
    struct ServerState;

    /** @brief 保存三次耗时样本并提供中位数。 */
    struct Result final
    {
        /** @brief 三次耗时样本。 */
        std::array<std::int64_t, 3> Samples{};

        /**
         * @brief 计算三次耗时样本的中位数。
         * @return 三个样本中排序居中的值。
         */
        [[nodiscard]] auto Median() const
            -> std::int64_t
        {
            auto Sorted = Samples;
            std::sort(Sorted.begin(), Sorted.end());
            return Sorted[1];
        }
    };
} // namespace TransferPerf
