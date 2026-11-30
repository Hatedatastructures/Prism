/**
 * @file StreamOneWireTrace.hpp
 * @brief XHTTP Stream-one 基准的下层写请求诊断追踪器。
 */

#pragma once

#include <Prism/Transport/Io/Completion.hpp>
#include <Prism/Transport/Transmission.hpp>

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
    [[nodiscard]] inline auto TraceNow() noexcept -> std::uint64_t
    {
        return static_cast<std::uint64_t>(std::chrono::steady_clock::now().time_since_epoch().count());
    }

    /** @brief 记录下层读写请求、QPC顺序和完成时序；仅用于机制诊断。 */
    struct WireTraceCounters final
    {
        struct Event final
        {
            std::size_t RequestedBytes;
            std::size_t CompletedBytes;
            std::uint64_t StartQpc;
            std::uint64_t EndQpc;
            bool Failed;
            bool Immediate;
        };

        struct Snapshot final
        {
            std::size_t ReadCalls{0U};
            std::size_t ReadBytes{0U};
            std::size_t CompletedReadBytes{0U};
            std::size_t FullReads{0U};
            std::size_t PartialReads{0U};
            std::size_t FailedReads{0U};
            std::size_t WriteBytes{0U};
            std::size_t CompletedBytes{0U};
            std::size_t FullWrites{0U};
            std::size_t PartialWrites{0U};
            std::size_t FailedWrites{0U};
            std::size_t WriteGroups{0U};
            std::size_t MaximumGroupCalls{0U};
            std::size_t MaximumGroupBytes{0U};
            std::size_t ImmediateReads{0U};
            std::size_t ImmediateWrites{0U};
            std::map<std::size_t, std::size_t> RequestedReadSizes;
            std::map<std::size_t, std::size_t> CompletedReadSizes;
            std::map<std::size_t, std::size_t> RequestedSizes;
            std::map<std::size_t, std::size_t> CompletedSizes;
            std::map<std::size_t, std::size_t> GroupCallCounts;
            std::map<std::size_t, std::size_t> GroupSizes;
            std::vector<Event> ReadEvents;
            std::vector<Event> Events;
        };

        std::atomic<std::size_t> ReadCalls{0U};
        std::atomic<std::size_t> ReadBytes{0U};
        std::atomic<std::size_t> ImmediateReads{0U};
        std::atomic<std::size_t> WriteCalls{0U};
        std::atomic<std::size_t> WriteBytes{0U};
        std::atomic<std::size_t> ImmediateWrites{0U};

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

        void EndReadSubmit()
        {
            ReadSubmitInProgress_.store(false, std::memory_order_release);
        }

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

        void EndWriteSubmit()
        {
            WriteSubmitInProgress_.store(false, std::memory_order_release);
        }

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

        [[nodiscard]] auto TakeSnapshot() const -> Snapshot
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

        mutable std::mutex Mutex_;
        std::atomic<bool> ReadSubmitInProgress_{false};
        std::atomic<bool> WriteSubmitInProgress_{false};
        std::map<std::size_t, std::size_t> RequestedReadSizes_;
        std::map<std::size_t, std::size_t> CompletedReadSizes_;
        std::map<std::size_t, std::size_t> RequestedSizes_;
        std::map<std::size_t, std::size_t> CompletedSizes_;
        std::map<std::size_t, std::size_t> GroupCallCounts_;
        std::map<std::size_t, std::size_t> GroupSizes_;
        std::vector<Event> ReadEvents_;
        std::vector<Event> Events_;
        std::size_t CompletedReadBytes_{0U};
        std::size_t FullReads_{0U};
        std::size_t PartialReads_{0U};
        std::size_t FailedReads_{0U};
        std::size_t CompletedBytes_{0U};
        std::size_t FullWrites_{0U};
        std::size_t PartialWrites_{0U};
        std::size_t FailedWrites_{0U};
        std::size_t WriteGroups_{0U};
        std::size_t MaximumGroupCalls_{0U};
        std::size_t MaximumGroupBytes_{0U};
        std::size_t ActiveRequestedBytes_{0U};
        std::size_t GroupCalls_{0U};
        std::size_t GroupBytes_{0U};
        std::size_t ActiveReadRequestedBytes_{0U};
        std::uint64_t ActiveReadStartQpc_{0U};
        std::uint64_t ActiveWriteStartQpc_{0U};
        bool GroupOpen_{false};
    };

    class TrackingReadCompletion final
        : public Prism::Transport::Detail::AssociatedCompletion<Prism::Transmission::Completion>
    {
    public:
        TrackingReadCompletion(WireTraceCounters& Counters, Prism::Transmission::Completion Handler)
            : AssociatedCompletion<Prism::Transmission::Completion>(std::move(Handler)), Counters_(&Counters)
        {
        }

        auto operator()(Prism::IoResult Result) -> void
        {
            Counters_->CompleteRead(Result);
            std::move(Handler_)(std::move(Result));
        }

    private:
        WireTraceCounters* Counters_;
    };

    class TrackingWriteCompletion final
        : public Prism::Transport::Detail::AssociatedCompletion<Prism::Transmission::Completion>
    {
    public:
        TrackingWriteCompletion(WireTraceCounters& Counters, Prism::Transmission::Completion Handler)
            : AssociatedCompletion<Prism::Transmission::Completion>(std::move(Handler)), Counters_(&Counters)
        {
        }

        auto operator()(Prism::IoResult Result) -> void
        {
            Counters_->CompleteWrite(Result);
            std::move(Handler_)(std::move(Result));
        }

    private:
        WireTraceCounters* Counters_;
    };

    /**
     * @brief 仅在机制追踪运行时计数底层写请求。
     * @details 包装器不参与正式性能 A/B，避免协程跳转改变被比较路径。
     */
    class WireTraceTransmission final : public Prism::Transmission
    {
    public:
        WireTraceTransmission(Prism::SharedTransmission Inner, WireTraceCounters& Counters)
            : Prism::Transmission(Inner->Executor()), Inner_(std::move(Inner)), Counters_(&Counters)
        {
        }

        [[nodiscard]] auto Executor() const -> ExecutorType override
        {
            return Inner_ ? Inner_->Executor() : Net::any_io_executor{};
        }

        auto StartRead(std::span<std::byte> Buffer, Completion Handler) -> void override
        {
            Counters_->BeginRead(Buffer.size());
            Inner_->ReadSome(Buffer, TrackingReadCompletion(*Counters_, std::move(Handler)));
            Counters_->EndReadSubmit();
        }

        auto StartWrite(std::span<const std::byte> Buffer, Completion Handler) -> void override
        {
            Counters_->BeginWrite(Buffer.size());
            Inner_->WriteSome(Buffer, TrackingWriteCompletion(*Counters_, std::move(Handler)));
            Counters_->EndWriteSubmit();
        }

        auto StartWriteShutdown(Completion Handler) -> void override
        {
            if (Inner_)
            {
                Inner_->WriteShutdown(std::move(Handler));
                return;
            }
            Prism::Transmission::PostResult(Executor(), std::move(Handler), {});
        }

        [[nodiscard]] auto OnClose() -> ControlResult override
        {
            if (Inner_)
            {
                (void)Inner_->Close();
            }
            return {};
        }

        [[nodiscard]] auto OnCancel() -> ControlResult override
        {
            if (Inner_)
            {
                (void)Inner_->Cancel();
            }
            return {};
        }

        [[nodiscard]] auto IsOpen() const -> bool override
        {
            return Inner_ && Inner_->IsOpen();
        }

        [[nodiscard]] auto NextLayer() noexcept -> Prism::Transmission* override
        {
            return Inner_.get();
        }

        [[nodiscard]] auto NextLayer() const noexcept -> const Prism::Transmission* override
        {
            return Inner_.get();
        }

    private:
        Prism::SharedTransmission Inner_;
        WireTraceCounters* Counters_;
    };

    [[nodiscard]] inline auto TrackIfRequested(Prism::SharedTransmission Raw, WireTraceCounters& Counters,
        const char* EnvironmentVariable) -> Prism::SharedTransmission
    {
        if (std::getenv(EnvironmentVariable) == nullptr)
        {
            return Raw;
        }
        return std::make_shared<WireTraceTransmission>(std::move(Raw), Counters);
    }

    inline auto WriteSizeCount(std::ostream& Output, const char* Name,
        const std::map<std::size_t, std::size_t>& Values) -> void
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

    inline auto WriteEvents(std::ostream& Output, const char* Name,
        const std::vector<WireTraceCounters::Event>& Events) -> void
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
                   << ",\"qpc_delta\":"
                   << (Event.EndQpc >= Event.StartQpc ? Event.EndQpc - Event.StartQpc : 0U)
                   << ",\"failed\":" << (Event.Failed ? "true" : "false")
                   << ",\"immediate\":" << (Event.Immediate ? "true" : "false") << '}';
            First = false;
        }
        Output << "],\n";
    }
} // namespace Prism::Testing::XhttpPerformance
