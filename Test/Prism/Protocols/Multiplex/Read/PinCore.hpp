/**
 * @file PinCore.hpp
 * @brief Mux topology 测试的物理核心预检、线程绑定和 CPU 时间读取。
 */
#pragma once

#include <Prism/Network/Dialer/Egress.hpp>
#include <Prism/Network/Transport/Activity/Owner.hpp>
#include <Prism/Network/Transport/Reliable.hpp>

#include <boost/asio/co_spawn.hpp>
#include <boost/asio/executor_work_guard.hpp>
#include <boost/asio/ip/tcp.hpp>
#include <boost/asio/redirect_error.hpp>
#include <boost/asio/use_awaitable.hpp>

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <exception>
#include <functional>
#include <future>
#include <map>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <system_error>
#include <thread>
#include <utility>
#include <vector>

#include "../Cause/MatrixCtrl.hpp"
#include "../Root/RootFix.hpp"
#include "../Root/RootMetric.hpp"
#include "../Topo/TopoModes.hpp"

namespace Prism::Testing::MuxRealRoot
{
    /** @brief 一个实际逻辑 CPU 及其所属物理核关系中的性能等级。 */
    struct TopologyCore final
    {
        /** @brief 逻辑处理器所属的 Windows processor group。 */
        WORD Group{0};
        /** @brief 物理核在 processor group 中的逻辑掩码。 */
        KAFFINITY Mask{0};
        /** @brief Windows 报告的处理效率等级。 */
        BYTE EfficiencyClass{0};
    };

    /**
     * @brief 取得执行器拓扑分支的固定诊断名称。
     * @param Arm 要命名的拓扑分支。
     * @return 已知分支的静态名称；未知值返回 unknown。
     */
    [[nodiscard]] constexpr auto EgressTopologyArmName(const EgressTopologyArm Arm) noexcept
        -> std::string_view
    {
        switch (Arm)
        {
        case EgressTopologyArm::SharedControl:
            return "shared-control";
        case EgressTopologyArm::LaneAffine:
            return "lane-affine";
        case EgressTopologyArm::LaneAffineDirect:
            return "lane-affine-direct";
        case EgressTopologyArm::ProductionControl:
            return "production-control";
        }
        return "unknown";
    }

    /** @brief 五个独立 physical P-core 的资源预检结果。 */
    struct TopologyResourcePlan final
    {
        /** @brief 是否找到满足要求的五个物理 P-core。 */
        bool Available{false};
        /** @brief 资源预检的诊断或不可运行原因。 */
        std::string Message;
        /** @brief 选中的物理核列表。 */
        std::vector<TopologyCore> Cores;
    };

    /**
     * @brief 从亲和掩码中选出最低位的逻辑 CPU。
     * @param Mask 非零时用于提取最低位的亲和掩码。
     * @return 掩码为零时返回 0，否则返回最低位对应的单比特掩码。
     */
    [[nodiscard]] inline auto FindLogicalMask(const KAFFINITY Mask) noexcept
        -> KAFFINITY
    {
        if (Mask == 0)
        {
            return 0;
        }
        return Mask & (~Mask + 1U);
    }

    /**
     * @brief 枚举并筛选测试需要的五个独立物理 P-core。
     * @return 可用核列表或不可运行的诊断计划。
     */
    [[nodiscard]] inline auto DiscoverTopologyResources()
        -> TopologyResourcePlan
    {
#if defined(_WIN32)
        DWORD Bytes = 0;
        if (GetLogicalProcessorInformationEx(RelationProcessorCore, nullptr, &Bytes) != FALSE ||
            GetLastError() != ERROR_INSUFFICIENT_BUFFER || Bytes == 0)
        {
            return {.Message = "NOT_RUN: Windows physical-core enumeration failed"};
        }

        std::vector<std::byte> Storage(Bytes);
        if (GetLogicalProcessorInformationEx(RelationProcessorCore,
                reinterpret_cast<PSYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX>(Storage.data()), &Bytes) == FALSE)
        {
            return {.Message = "NOT_RUN: Windows physical-core enumeration returned an error"};
        }

        std::map<WORD, std::vector<TopologyCore>> ByGroup;
        BYTE MaximumEfficiency = 0;
        std::size_t Offset = 0;
        while (Offset < Bytes)
        {
            auto* Entry = reinterpret_cast<PSYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX>(Storage.data() + Offset);
            if (Entry->Relationship == RelationProcessorCore)
            {
                const auto& Processor = Entry->Processor;
                const auto Mask = FindLogicalMask(Processor.GroupMask[0].Mask);
                if (Mask != 0)
                {
                    const TopologyCore Core{Processor.GroupMask[0].Group, Mask, Processor.EfficiencyClass};
                    ByGroup[Core.Group].push_back(Core);
                    MaximumEfficiency = (std::max)(MaximumEfficiency, Core.EfficiencyClass);
                }
            }
            if (Entry->Size == 0)
            {
                return {.Message = "NOT_RUN: Windows returned a zero-sized topology entry"};
            }
            Offset += Entry->Size;
        }

        std::vector<TopologyCore> Selected;
        WORD SelectedGroup = 0;
        for (const auto& Entry : ByGroup)
        {
            std::vector<TopologyCore> Candidate;
            for (const auto& Core : Entry.second)
            {
                if (Core.EfficiencyClass == MaximumEfficiency)
                {
                    Candidate.push_back(Core);
                }
            }
            if (Candidate.size() > Selected.size())
            {
                Selected = std::move(Candidate);
                SelectedGroup = Entry.first;
            }
        }
        if (SelectedGroup == 0)
        {
            DWORD_PTR ProcessMask = 0;
            DWORD_PTR SystemMask = 0;
            if (GetProcessAffinityMask(GetCurrentProcess(), &ProcessMask, &SystemMask) == FALSE)
            {
                return {.Message = "NOT_RUN: current process affinity could not be read"};
            }
            std::erase_if(Selected,
                [ProcessMask](const TopologyCore& Core) { return (Core.Mask & ProcessMask) == 0; });
        }
        if (Selected.size() < 5U)
        {
            return {.Message = "NOT_RUN: fewer than five independent physical P-cores are "
                               "available in one processor group and the process affinity mask"};
        }
        Selected.resize(5U);
        return {.Available = true,
            .Message = "READY: five independent physical P-cores",
            .Cores = std::move(Selected)};
#else
        return {.Message = "NOT_RUN: physical P-core affinity preflight is Windows-specific"};
#endif
    }

    /** @brief 线程从 pin 成功到回执时的 CPU 时间。 */
    struct ThreadCpuTime final
    {
        /** @brief 线程累计用户态时间，单位为 100 纳秒。 */
        std::uint64_t User100ns{0};
        /** @brief 线程累计内核态时间，单位为 100 纳秒。 */
        std::uint64_t Kernel100ns{0};
        /** @brief 本次 CPU 时间查询是否成功。 */
        bool Available{false};
    };

#if defined(_WIN32)
    /**
     * @brief 将 Windows FILETIME 合并为 64 位时间值。
     * @param Value 要高、低 32 位合并的文件时间。
     * @return 合并后的 64 位文件时间。
     */
    [[nodiscard]] inline auto ToFiletimeValue(const FILETIME& Value) noexcept
        -> std::uint64_t
    {
        return (static_cast<std::uint64_t>(Value.dwHighDateTime) << 32U) |
            static_cast<std::uint64_t>(Value.dwLowDateTime);
    }
#endif

    /**
     * @brief 读取线程句柄的累计 CPU 时间。
     * @param Thread 可供查询的线程句柄。
     * @return 查询成功时返回用户态和内核态时间；句柄无效、查询失败或平台不支持时标记不可用。
     */
    [[nodiscard]] inline auto ReadThreadCpu(HANDLE Thread) noexcept
        -> ThreadCpuTime
    {
#if defined(_WIN32)
        FILETIME Creation{};
        FILETIME Exit{};
        FILETIME Kernel{};
        FILETIME User{};
        if (!Thread || GetThreadTimes(Thread, &Creation, &Exit, &Kernel, &User) == 0)
        {
            return {};
        }
        return {ToFiletimeValue(User), ToFiletimeValue(Kernel), true};
#else
        (void)Thread;
        return {};
#endif
    }

    /**
     * @brief 计算两次可用线程 CPU 时间之间的差值。
     * @param After 后一次线程 CPU 时间。
     * @param Before 前一次线程 CPU 时间。
     * @return 两者均可用时返回差值，否则返回不可用状态。
     */
    [[nodiscard]] inline auto SubtractThreadCpu(const ThreadCpuTime& After,
        const ThreadCpuTime& Before) noexcept
        -> ThreadCpuTime
    {
        if (!After.Available || !Before.Available)
        {
            return {};
        }
        return {After.User100ns - Before.User100ns, After.Kernel100ns - Before.Kernel100ns, true};
    }

    /** @brief 记录测试线程的绑定结果和异常。 */
    struct PinnedThreadResult final
    {
        /** @brief 线程是否成功绑定到目标物理核。 */
        bool Pinned{false};
        /** @brief 线程任务体捕获的异常。 */
        std::exception_ptr Failure;
    };

    /** @brief 持有并释放测试线程使用的原生句柄。 */
    struct PinnedThreadNative final
    {
        /** @brief 关闭并释放重复的线程原生句柄。 */
        ~PinnedThreadNative()
        {
#if defined(_WIN32)
            if (Handle)
            {
                (void)CloseHandle(Handle);
            }
#endif
        }

#if defined(_WIN32)
        /** @brief 复制到测试线程生命周期中的原生线程句柄。 */
        HANDLE Handle{nullptr};
#endif
    };

    /** @brief 保存测试线程的核心、任务和结果通知。 */
    struct PinnedThreadLaunch final
    {
        /** @brief 目标物理核及其亲和掩码。 */
        TopologyCore Core;
        /** @brief 绑定成功后执行的任务体。 */
        std::function<void()> Body;
        /** @brief 通知调用方绑定是否成功的 promise。 */
        std::shared_ptr<std::promise<bool>> Ready;
        /** @brief 交付线程体结果的 promise。 */
        std::shared_ptr<std::promise<PinnedThreadResult>> Result;
        /** @brief 保存重复线程句柄的共享原生状态。 */
        std::shared_ptr<PinnedThreadNative> Native;
    };

    /**
     * @brief 在线程内完成核绑定、任务执行和结果交付。
     * @param Launch 按值接收的核、任务、通知和原生句柄状态。
     */
    inline auto ExecutePinnedThread(PinnedThreadLaunch Launch)
        -> void
    {
#if defined(_WIN32)
        if (Launch.Native &&
            DuplicateHandle(GetCurrentProcess(), GetCurrentThread(), GetCurrentProcess(),
                &Launch.Native->Handle, 0, FALSE, DUPLICATE_SAME_ACCESS) == FALSE)
        {
            Launch.Native->Handle = nullptr;
        }
        GROUP_AFFINITY Affinity{};
        Affinity.Group = Launch.Core.Group;
        Affinity.Mask = Launch.Core.Mask;
        const bool Pinned = SetThreadGroupAffinity(GetCurrentThread(), &Affinity, nullptr) != FALSE;
#else
        constexpr bool Pinned = false;
#endif
        Launch.Ready->set_value(Pinned);
        PinnedThreadResult Result{.Pinned = Pinned};
        if (Pinned)
        {
            try
            {
                Launch.Body();
            }
            catch (...)
            {
                Result.Failure = std::current_exception();
            }
        }
        Launch.Result->set_value(std::move(Result));
    }

    /**
     * @brief 在函数体开始前完成物理核绑定，并让调用者确认绑定结果。
     * @details 线程函数异常被保留而不跨线程传播。
     */
    class PinnedThread final
    {
    public:
        /**
         * @brief 启动绑定到指定物理核的线程并等待绑定回执。
         * @param Core 目标 processor group、逻辑掩码和效率等级。
         * @param Body 绑定成功后在新线程执行的任务体。
         */
        PinnedThread(const TopologyCore Core, std::function<void()> Body)
        {
            auto ReadyPromise = std::make_shared<std::promise<bool>>();
            auto ResultPromise = std::make_shared<std::promise<PinnedThreadResult>>();
            Native_ = std::make_shared<PinnedThreadNative>();
            Ready_ = ReadyPromise->get_future();
            Result_ = ResultPromise->get_future();
            Thread_ =
                std::thread([Launch = PinnedThreadLaunch{.Core = Core,
                                 .Body = std::move(Body),
                                 .Ready = std::move(ReadyPromise),
                                 .Result = std::move(ResultPromise),
                                 .Native = Native_}]() mutable { ExecutePinnedThread(std::move(Launch)); });
            Pinned_ = Ready_.get();
        }

        /**
         * @brief 禁止复制绑定线程。
         * @param 1 被禁止复制的源线程包装。
         */
        PinnedThread(const PinnedThread&) = delete;

        /**
         * @brief 禁止复制赋值绑定线程。
         * @param 1 被禁止赋值的源线程包装。
         * @return 此操作已禁用，不返回结果。
         */
        auto operator=(const PinnedThread&) -> PinnedThread& = delete;

        /**
         * @brief 允许移动绑定线程包装。
         * @param 1 被移动的源线程包装。
         */
        PinnedThread(PinnedThread&&) noexcept = default;

        /**
         * @brief 允许移动赋值绑定线程包装。
         * @param 1 被移动赋值的源线程包装。
         * @return 当前线程包装的引用。
         */
        auto operator=(PinnedThread&&) noexcept -> PinnedThread& = default;

        /** @brief 对仍可 join 的线程执行 join。 */
        ~PinnedThread()
        {
            if (Thread_.joinable())
            {
                Thread_.join();
            }
        }

        /**
         * @brief 查询构造时是否成功完成核绑定。
         * @return 绑定回执为 true 时返回 true，否则返回 false。
         */
        [[nodiscard]] auto IsPinned() const noexcept
            -> bool
        {
            return Pinned_;
        }

        /**
         * @brief 读取当前线程包装关联线程的 CPU 时间。
         * @return Windows 成功查询时返回累计时间，否则返回不可用状态。
         */
        [[nodiscard]] auto ReadCpu() noexcept
            -> ThreadCpuTime
        {
#if defined(_WIN32)
            if (Native_)
            {
                return ReadThreadCpu(Native_->Handle);
            }
            return ReadThreadCpu(nullptr);
#else
            (void)Thread_;
            return {};
#endif
        }

        /**
         * @brief 等待线程结束并取出执行结果。
         * @return 绑定状态及线程体捕获的异常；同一对象的结果只能取出一次。
         */
        [[nodiscard]] auto Join()
            -> PinnedThreadResult
        {
            if (Thread_.joinable())
            {
                Thread_.join();
            }
            return Result_.get();
        }

    private:
        /** @brief 执行绑定后任务体的线程。 */
        std::thread Thread_;
        /** @brief 接收绑定成功状态的 future。 */
        std::future<bool> Ready_;
        /** @brief 接收线程任务结果的 future。 */
        std::future<PinnedThreadResult> Result_;
        /** @brief 保存重复线程句柄的共享原生状态。 */
        std::shared_ptr<PinnedThreadNative> Native_;
        /** @brief 构造时取得的线程绑定结果。 */
        bool Pinned_{false};
    };
} // namespace Prism::Testing::MuxRealRoot
