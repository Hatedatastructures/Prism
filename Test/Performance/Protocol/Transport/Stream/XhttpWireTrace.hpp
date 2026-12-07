/**
 * @file XhttpWireTrace.hpp
 * @brief XHTTP Stream-one 基准的下层写请求诊断追踪器。
 */

#pragma once

#include <Prism/Network/Transport/Io/Callback.hpp>
#include <Prism/Network/Transport/IoTransport.hpp>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <map>
#include <memory>
#include <mutex>
#include <ostream>
#include <span>
#include <utility>
#include <vector>

namespace Prism::Testing::XhttpPerformance
{
    /**
     * @brief 读取诊断事件的稳态时钟。
     * @return 转为无符号整数的时钟计数，单位由 steady_clock 实现决定。
     */
    [[nodiscard]] inline auto TraceNow() noexcept
        -> std::uint64_t
    {
        return static_cast<std::uint64_t>(std::chrono::steady_clock::now().time_since_epoch().count());
    }

    /**
     * @brief 记录下层读写请求和完成时序，仅用于机制诊断。
     * @note 同方向不得重叠在途请求，以免活动请求记录被覆盖。
     */
    struct WireTraceCounters final
    {
        /** @brief 保存一次底层读写的字节数、时序和结果。 */
        struct Event final
        {
            /** @brief 本次请求的字节数。 */
            std::size_t RequestedBytes;
            /** @brief 完成结果报告的字节数。 */
            std::size_t CompletedBytes;
            /** @brief 请求开始时的单调时钟原始计数。 */
            std::uint64_t StartQpc;
            /** @brief 完成回调时的单调时钟原始计数。 */
            std::uint64_t EndQpc;
            /** @brief 完成结果是否含失败。 */
            bool Failed;
            /** @brief 提交调用结束前是否观察到完成回调。 */
            bool Immediate;
        };

        /** @brief 保存底层读写计数、分布和事件快照。 */
        struct Snapshot final
        {
            /** @brief 读取请求次数。 */
            std::size_t ReadCalls{0U};
            /** @brief 请求读取的总字节数。 */
            std::size_t ReadBytes{0U};
            /** @brief 完成结果报告的读取总字节数。 */
            std::size_t CompletedReadBytes{0U};
            /** @brief 无失败且完成量等于请求量的读取次数。 */
            std::size_t FullReads{0U};
            /** @brief 无失败且完成量不等于请求量的读取次数。 */
            std::size_t PartialReads{0U};
            /** @brief 报告失败的读取次数。 */
            std::size_t FailedReads{0U};
            /** @brief 请求写入的总字节数。 */
            std::size_t WriteBytes{0U};
            /** @brief 完成结果报告的写入总字节数。 */
            std::size_t CompletedBytes{0U};
            /** @brief 无失败且完成量等于请求量的写入次数。 */
            std::size_t FullWrites{0U};
            /** @brief 无失败且完成量不等于请求量的写入次数。 */
            std::size_t PartialWrites{0U};
            /** @brief 报告失败的写入次数。 */
            std::size_t FailedWrites{0U};
            /** @brief 已结束的连续写入组数。 */
            std::size_t WriteGroups{0U};
            /** @brief 已结束写入组中最多的调用次数。 */
            std::size_t MaximumGroupCalls{0U};
            /** @brief 已结束写入组中最多的完成字节数。 */
            std::size_t MaximumGroupBytes{0U};
            /** @brief 提交调用结束前观察到回调的读取次数。 */
            std::size_t ImmediateReads{0U};
            /** @brief 提交调用结束前观察到回调的写入次数。 */
            std::size_t ImmediateWrites{0U};
            /** @brief 请求读取字节数到次数的分布。 */
            std::map<std::size_t, std::size_t> RequestedReadSizes;
            /** @brief 完成读取字节数到次数的分布。 */
            std::map<std::size_t, std::size_t> CompletedReadSizes;
            /** @brief 请求写入字节数到次数的分布。 */
            std::map<std::size_t, std::size_t> RequestedSizes;
            /** @brief 完成写入字节数到次数的分布。 */
            std::map<std::size_t, std::size_t> CompletedSizes;
            /** @brief 已结束写入组的调用次数分布。 */
            std::map<std::size_t, std::size_t> GroupCallCounts;
            /** @brief 已结束写入组的完成字节数分布。 */
            std::map<std::size_t, std::size_t> GroupSizes;
            /** @brief 读取完成事件副本。 */
            std::vector<Event> ReadEvents;
            /** @brief 写入完成事件副本。 */
            std::vector<Event> Events;
        };

        /** @brief 读取请求次数。 */
        std::atomic<std::size_t> ReadCalls{0U};
        /** @brief 请求读取字节数。 */
        std::atomic<std::size_t> ReadBytes{0U};
        /** @brief 提交结束前到达的读取回调次数。 */
        std::atomic<std::size_t> ImmediateReads{0U};
        /** @brief 写入请求次数。 */
        std::atomic<std::size_t> WriteCalls{0U};
        /** @brief 请求写入字节数。 */
        std::atomic<std::size_t> WriteBytes{0U};
        /** @brief 提交结束前到达的写入回调次数。 */
        std::atomic<std::size_t> ImmediateWrites{0U};

        /**
         * @brief 记录一笔读取请求及提交开始时刻。
         * @param RequestedBytes 请求读取的字节数。
         */
        void BeginRead(const std::size_t RequestedBytes)
        {
            std::lock_guard Lock(Mutex_);
            ReadCalls.fetch_add(1U, std::memory_order_relaxed);
            ReadBytes.fetch_add(RequestedBytes, std::memory_order_relaxed);
            ++RequestedReadSizes_[RequestedBytes];
            ReadSubmitInProgress_.store(true, std::memory_order_release);
            ActiveReadRequestedBytes_ = RequestedBytes;
            ActiveReadStartQpc_ = TraceNow();
        }

        /** @brief 标记当前读取提交调用已返回。 */
        void EndReadSubmit()
        {
            ReadSubmitInProgress_.store(false, std::memory_order_release);
        }

        /**
         * @brief 记录读取结果、完成时间和提交内回调状态。
         * @param Result 本次读取报告的字节数及失败。
         */
        void CompleteRead(const Prism::IoResult Result)
        {
            const bool Immediate = ReadSubmitInProgress_.load(std::memory_order_acquire);
            if (Immediate)
                ImmediateReads.fetch_add(1U, std::memory_order_relaxed);
            std::lock_guard Lock(Mutex_);
            const bool Failed = Result.Failure.Failed();
            const bool Full = !Failed && Result.Bytes == ActiveReadRequestedBytes_;
            if (Failed)
                ++FailedReads_;
            else if (Full)
                ++FullReads_;
            else
                ++PartialReads_;
            CompletedReadBytes_ += Result.Bytes;
            ++CompletedReadSizes_[Result.Bytes];
            ReadEvents_.push_back({ActiveReadRequestedBytes_, Result.Bytes, ActiveReadStartQpc_, TraceNow(),
                Failed, Immediate});
        }

        /**
         * @brief 记录一笔写入请求并按需开始新的写入组。
         * @param RequestedBytes 请求写入的字节数。
         */
        void BeginWrite(const std::size_t RequestedBytes)
        {
            std::lock_guard Lock(Mutex_);
            WriteCalls.fetch_add(1U, std::memory_order_relaxed);
            WriteBytes.fetch_add(RequestedBytes, std::memory_order_relaxed);
            ++RequestedSizes_[RequestedBytes];
            WriteSubmitInProgress_.store(true, std::memory_order_release);
            if (!GroupOpen_)
            {
                GroupOpen_ = true;
                GroupCalls_ = 0U;
                GroupBytes_ = 0U;
            }
            ActiveRequestedBytes_ = RequestedBytes;
            ActiveWriteStartQpc_ = TraceNow();
        }

        /** @brief 标记当前写入提交调用已返回。 */
        void EndWriteSubmit()
        {
            WriteSubmitInProgress_.store(false, std::memory_order_release);
        }

        /**
         * @brief 记录写入结果，并在失败或完整写入时结束当前组。
         * @param Result 本次写入报告的字节数及失败。
         */
        void CompleteWrite(const Prism::IoResult Result)
        {
            const bool Immediate = WriteSubmitInProgress_.load(std::memory_order_acquire);
            if (Immediate)
                ImmediateWrites.fetch_add(1U, std::memory_order_relaxed);
            std::lock_guard Lock(Mutex_);
            const bool Failed = Result.Failure.Failed();
            const bool Full = !Failed && Result.Bytes == ActiveRequestedBytes_;
            if (Failed)
            {
                ++FailedWrites_;
            }
            else if (Full)
            {
                ++FullWrites_;
            }
            else
            {
                ++PartialWrites_;
            }
            CompletedBytes_ += Result.Bytes;
            ++CompletedSizes_[Result.Bytes];
            ++GroupCalls_;
            GroupBytes_ += Result.Bytes;
            Events_.push_back(
                {ActiveRequestedBytes_, Result.Bytes, ActiveWriteStartQpc_, TraceNow(), Failed, Immediate});
            if (Failed || Full)
            {
                FinishGroup();
            }
        }

        /**
         * @brief 复制当前计数、分布及完成事件。
         * @return 按值返回的快照；尚未结束的写入组不计入组分布。
         * @note 原子计数可在快照期间继续变化，不保证覆盖所有在途操作。
         */
        [[nodiscard]] auto TakeSnapshot() const
            -> Snapshot
        {
            std::lock_guard Lock(Mutex_);
            return Snapshot{
                .ReadCalls = ReadCalls.load(std::memory_order_relaxed),
                .ReadBytes = ReadBytes.load(std::memory_order_relaxed),
                .CompletedReadBytes = CompletedReadBytes_,
                .FullReads = FullReads_,
                .PartialReads = PartialReads_,
                .FailedReads = FailedReads_,
                .WriteBytes = WriteBytes.load(std::memory_order_relaxed),
                .CompletedBytes = CompletedBytes_,
                .FullWrites = FullWrites_,
                .PartialWrites = PartialWrites_,
                .FailedWrites = FailedWrites_,
                .WriteGroups = WriteGroups_,
                .MaximumGroupCalls = MaximumGroupCalls_,
                .MaximumGroupBytes = MaximumGroupBytes_,
                .ImmediateReads = ImmediateReads.load(std::memory_order_relaxed),
                .ImmediateWrites = ImmediateWrites.load(std::memory_order_relaxed),
                .RequestedReadSizes = RequestedReadSizes_,
                .CompletedReadSizes = CompletedReadSizes_,
                .RequestedSizes = RequestedSizes_,
                .CompletedSizes = CompletedSizes_,
                .GroupCallCounts = GroupCallCounts_,
                .GroupSizes = GroupSizes_,
                .ReadEvents = ReadEvents_,
                .Events = Events_,
            };
        }

    private:
        /** @brief 在持锁状态下汇总当前写入组并关闭该组。 */
        void FinishGroup()
        {
            ++WriteGroups_;
            ++GroupCallCounts_[GroupCalls_];
            ++GroupSizes_[GroupBytes_];
            MaximumGroupCalls_ = (std::max)(MaximumGroupCalls_, GroupCalls_);
            MaximumGroupBytes_ = (std::max)(MaximumGroupBytes_, GroupBytes_);
            GroupOpen_ = false;
            GroupCalls_ = 0U;
            GroupBytes_ = 0U;
        }

        /** @brief 保护事件、分布及活动请求字段的锁。 */
        mutable std::mutex Mutex_;
        /** @brief 读取提交调用是否仍在进行。 */
        std::atomic<bool> ReadSubmitInProgress_{false};
        /** @brief 写入提交调用是否仍在进行。 */
        std::atomic<bool> WriteSubmitInProgress_{false};
        /** @brief 读取请求大小分布。 */
        std::map<std::size_t, std::size_t> RequestedReadSizes_;
        /** @brief 读取完成大小分布。 */
        std::map<std::size_t, std::size_t> CompletedReadSizes_;
        /** @brief 写入请求大小分布。 */
        std::map<std::size_t, std::size_t> RequestedSizes_;
        /** @brief 写入完成大小分布。 */
        std::map<std::size_t, std::size_t> CompletedSizes_;
        /** @brief 已结束写入组的调用次数分布。 */
        std::map<std::size_t, std::size_t> GroupCallCounts_;
        /** @brief 已结束写入组的完成字节数分布。 */
        std::map<std::size_t, std::size_t> GroupSizes_;
        /** @brief 读取完成事件。 */
        std::vector<Event> ReadEvents_;
        /** @brief 写入完成事件。 */
        std::vector<Event> Events_;
        /** @brief 读取完成总字节数。 */
        std::size_t CompletedReadBytes_{0U};
        /** @brief 无失败且完成量等于请求量的读取次数。 */
        std::size_t FullReads_{0U};
        /** @brief 无失败且完成量不等于请求量的读取次数。 */
        std::size_t PartialReads_{0U};
        /** @brief 报告失败的读取次数。 */
        std::size_t FailedReads_{0U};
        /** @brief 写入完成总字节数。 */
        std::size_t CompletedBytes_{0U};
        /** @brief 无失败且完成量等于请求量的写入次数。 */
        std::size_t FullWrites_{0U};
        /** @brief 无失败且完成量不等于请求量的写入次数。 */
        std::size_t PartialWrites_{0U};
        /** @brief 报告失败的写入次数。 */
        std::size_t FailedWrites_{0U};
        /** @brief 已结束写入组数。 */
        std::size_t WriteGroups_{0U};
        /** @brief 已结束组中最多的调用次数。 */
        std::size_t MaximumGroupCalls_{0U};
        /** @brief 已结束组中最多的完成字节数。 */
        std::size_t MaximumGroupBytes_{0U};
        /** @brief 当前写入请求的字节数。 */
        std::size_t ActiveRequestedBytes_{0U};
        /** @brief 当前写入组已完成的调用次数。 */
        std::size_t GroupCalls_{0U};
        /** @brief 当前写入组的完成字节数。 */
        std::size_t GroupBytes_{0U};
        /** @brief 当前读取请求的字节数。 */
        std::size_t ActiveReadRequestedBytes_{0U};
        /** @brief 当前读取请求的起始时钟计数。 */
        std::uint64_t ActiveReadStartQpc_{0U};
        /** @brief 当前写入请求的起始时钟计数。 */
        std::uint64_t ActiveWriteStartQpc_{0U};
        /** @brief 是否已有尚未结束的写入组。 */
        bool GroupOpen_{false};
    };

    /** @brief 记录读取完成结果并转交原处理器；借用的计数器须在记录期间有效。 */
    class TrackingReadCompletion final
        : public Prism::Transport::Detail::AssociatedCompletion<Prism::IoTransport::Completion>
    {
    public:
        /**
         * @brief 保存借用计数器和读取完成处理器。
         * @param Counters 借用的计数器，须活至记录完成。
         * @param Handler 按值接收的原完成处理器。
         */
        TrackingReadCompletion(WireTraceCounters& Counters, Prism::IoTransport::Completion Handler)
            : AssociatedCompletion<Prism::IoTransport::Completion>(std::move(Handler)), Counters_(&Counters)
        {
        }

        /**
         * @brief 记录读取后将结果交给原处理器。
         * @param Result 底层读取结果。
         */
        auto operator()(Prism::IoResult Result)
            -> void
        {
            Counters_->CompleteRead(Result);
            std::move(Handler_)(std::move(Result));
        }

    private:
        /** @brief 记录读取结果的借用计数器。 */
        WireTraceCounters* Counters_;
    };

    /** @brief 记录写入完成结果并转交原处理器；借用的计数器须在记录期间有效。 */
    class TrackingWriteCompletion final
        : public Prism::Transport::Detail::AssociatedCompletion<Prism::IoTransport::Completion>
    {
    public:
        /**
         * @brief 保存借用计数器和写入完成处理器。
         * @param Counters 借用的计数器，须活至记录完成。
         * @param Handler 按值接收的原完成处理器。
         */
        TrackingWriteCompletion(WireTraceCounters& Counters, Prism::IoTransport::Completion Handler)
            : AssociatedCompletion<Prism::IoTransport::Completion>(std::move(Handler)), Counters_(&Counters)
        {
        }

        /**
         * @brief 记录写入后将结果交给原处理器。
         * @param Result 底层写入结果。
         */
        auto operator()(Prism::IoResult Result)
            -> void
        {
            Counters_->CompleteWrite(Result);
            std::move(Handler_)(std::move(Result));
        }

    private:
        /** @brief 记录写入结果的借用计数器。 */
        WireTraceCounters* Counters_;
    };

    /**
     * @brief 在机制追踪开启时统计底层读写。
     * @details 正式性能对比绕过此包装器。
     */
    class WireTraceTransmission final : public Prism::IoTransport
    {
    public:
        /**
         * @brief 包装底层传输并借用诊断计数器。
         * @param Inner 共享持有的非空底层传输。
         * @param Counters 借用的计数器，须保持有效至包装器和完成回调不再访问。
         */
        WireTraceTransmission(Prism::SharedIoTransport Inner, WireTraceCounters& Counters)
            : Prism::IoTransport(Inner->Executor()), Inner_(std::move(Inner)), Counters_(&Counters)
        {
        }

        /**
         * @brief 获取底层传输的执行器。
         * @return 底层传输执行器；句柄为空时返回空执行器。
         */
        [[nodiscard]] auto Executor() const
            -> ExecutorType override
        {
            if (Inner_)
            {
                return Inner_->Executor();
            }
            return Net::any_io_executor{};
        }

        /**
         * @brief 记录并转发一次读取。
         * @param Buffer 借用的可写缓冲，须活至 Handler 开始执行。
         * @param Handler 接收底层读取结果的完成处理器。
         */
        auto StartRead(std::span<std::byte> Buffer, Completion Handler)
            -> void override
        {
            Counters_->BeginRead(Buffer.size());
            Inner_->ReadSome(Buffer, TrackingReadCompletion(*Counters_, std::move(Handler)));
            Counters_->EndReadSubmit();
        }

        /**
         * @brief 记录并转发一次写入。
         * @param Buffer 借用的只读缓冲，须保持有效且不变至 Handler 开始执行。
         * @param Handler 接收底层写入结果的完成处理器。
         */
        auto StartWrite(std::span<const std::byte> Buffer, Completion Handler)
            -> void override
        {
            Counters_->BeginWrite(Buffer.size());
            Inner_->WriteSome(Buffer, TrackingWriteCompletion(*Counters_, std::move(Handler)));
            Counters_->EndWriteSubmit();
        }

        /**
         * @brief 转发写入端关闭；没有底层传输时投递空结果。
         * @param Handler 接收关闭结果的完成处理器。
         */
        auto StartWriteShutdown(Completion Handler)
            -> void override
        {
            if (Inner_)
            {
                Inner_->WriteShutdown(std::move(Handler));
                return;
            }
            Prism::IoTransport::PostResult(Executor(), std::move(Handler), {});
        }

        /**
         * @brief 请求关闭底层传输并忽略其结果。
         * @return 始终返回成功，不表示底层关闭或排空成功。
         */
        [[nodiscard]] auto OnClose()
            -> ControlResult override
        {
            if (Inner_)
            {
                (void)Inner_->Close();
            }
            return {};
        }

        /**
         * @brief 请求取消底层传输并忽略其结果。
         * @return 始终返回成功，不表示底层操作已经结束。
         */
        [[nodiscard]] auto OnCancel()
            -> ControlResult override
        {
            if (Inner_)
            {
                (void)Inner_->Cancel();
            }
            return {};
        }

        /**
         * @brief 查询底层传输是否打开。
         * @return 底层句柄非空且打开时为 true，否则为 false。
         */
        [[nodiscard]] auto IsOpen() const
            -> bool override
        {
            return Inner_ && Inner_->IsOpen();
        }

        /**
         * @brief 借用底层传输。
         * @return 底层传输指针；句柄为空时为空，使用期间须保活底层对象。
         */
        [[nodiscard]] auto NextLayer() noexcept
            -> Prism::IoTransport* override
        {
            return Inner_.get();
        }

        /**
         * @brief 只读借用底层传输。
         * @return 底层传输指针；句柄为空时为空，使用期间须保活底层对象。
         */
        [[nodiscard]] auto NextLayer() const noexcept
            -> const Prism::IoTransport* override
        {
            return Inner_.get();
        }

    private:
        /** @brief 共享持有的底层传输。 */
        Prism::SharedIoTransport Inner_;
        /** @brief 借用的诊断计数器。 */
        WireTraceCounters* Counters_;
    };

    /**
     * @brief 按环境变量是否存在决定是否包装传输。
     * @param Raw 按值接收的底层传输；启用追踪时须非空。
     * @param Counters 借用的计数器，须活至包装器及其完成回调不再使用。
     * @param EnvironmentVariable 空终止的环境变量名称。
     * @return 变量不存在时返回原传输，否则返回追踪包装器。
     */
    [[nodiscard]] inline auto TrackIfRequested(Prism::SharedIoTransport Raw, WireTraceCounters& Counters,
        const char* EnvironmentVariable)
        -> Prism::SharedIoTransport
    {
        if (std::getenv(EnvironmentVariable) == nullptr)
        {
            return Raw;
        }
        return std::make_shared<WireTraceTransmission>(std::move(Raw), Counters);
    }

    /**
     * @brief 向输出流写入字节数与次数分布。
     * @param Output 接收文本的输出流。
     * @param Name 空终止的字段名称。
     * @param Values 同步借用的字节数到次数映射。
     */
    inline auto WriteSizeCount(std::ostream& Output, const char* Name,
        const std::map<std::size_t, std::size_t>& Values)
        -> void
    {
        Output << "  \"" << Name << "\": [";
        bool First = true;
        for (const auto& [Bytes, Count] : Values)
        {
            if (!First)
            {
                Output << ',';
            }
            Output << "{\"bytes\":" << Bytes << ",\"count\":" << Count << '}';
            First = false;
        }
        Output << "],\n";
    }

    /**
     * @brief 将布尔值表示为 JSON 字面量。
     * @param Value 待表示的布尔值。
     * @return 指向静态的 true 或 false 字面量。
     */
    [[nodiscard]] inline auto JsonBoolean(const bool Value) noexcept
        -> const char*
    {
        if (Value)
        {
            return "true";
        }
        return "false";
    }

    /**
     * @brief 计算事件的单调时钟原始计数差。
     * @param Event 同步借用的事件快照。
     * @return 结束计数不早于开始计数时返回差值，否则返回零。
     */
    [[nodiscard]] inline auto EventDurationQpc(const WireTraceCounters::Event& Event) noexcept
        -> std::uint64_t
    {
        if (Event.EndQpc >= Event.StartQpc)
        {
            return Event.EndQpc - Event.StartQpc;
        }
        return 0U;
    }

    /**
     * @brief 向输出流写入读取或写入事件数组。
     * @param Output 接收文本的输出流。
     * @param Name 空终止的字段名称。
     * @param Events 同步借用的事件列表。
     */
    inline auto WriteEvents(std::ostream& Output, const char* Name,
        const std::vector<WireTraceCounters::Event>& Events)
        -> void
    {
        Output << "  \"" << Name << "\": [";
        bool First = true;
        for (const auto& Event : Events)
        {
            if (!First)
            {
                Output << ',';
            }
            Output << "{\"requested\":" << Event.RequestedBytes << ",\"completed\":" << Event.CompletedBytes
                   << ",\"start_qpc\":" << Event.StartQpc << ",\"end_qpc\":" << Event.EndQpc
                   << ",\"qpc_delta\":" << EventDurationQpc(Event)
                   << ",\"failed\":" << JsonBoolean(Event.Failed)
                   << ",\"immediate\":" << JsonBoolean(Event.Immediate) << '}';
            First = false;
        }
        Output << "],\n";
    }
} // namespace Prism::Testing::XhttpPerformance
