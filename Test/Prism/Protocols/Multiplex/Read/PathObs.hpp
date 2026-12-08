/**
 * @file PathObs.hpp
 * @brief Mux egress 拓扑的路径计数、进度输出和不透明传输包装。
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
    /**
     * @brief 向集合中仍有效的 lane 投递拓扑实验超时取消。
     * @tparam LaneCollection 提供可迭代 lane 元素的集合类型。
     * @param Lanes 要遍历并投递取消的 lane 集合。
     */
    template <typename LaneCollection>
    inline auto CancelTopologyLanes(const LaneCollection& Lanes)
        -> void
    {
        for (const auto& Lane : Lanes)
        {
            if (!Lane || !Lane->State)
            {
                continue;
            }
            Net::post(Lane->State->Harness->Executor,
                [State = Lane->State] { CancelRealState(State, "topology experiment deadline exceeded"); });
        }
    }

    /**
     * @brief 输出所有 lane 的正文转发阶段和字节进度。
     * @tparam LaneCollection 提供可迭代 lane 元素的集合类型。
     * @param Lanes 要输出传输进度的 lane 集合。
     */
    template <typename LaneCollection>
    inline auto PrintTopologyTransferProgress(const LaneCollection& Lanes)
        -> void
    {
        const auto Now = std::chrono::duration_cast<std::chrono::nanoseconds>(
            std::chrono::steady_clock::now().time_since_epoch())
                             .count();
        for (std::size_t Index = 0; Index < Lanes.size(); ++Index)
        {
            const auto& Trace = Lanes[Index]->State->Trace;
            const auto Stage = Trace.Stage.load(std::memory_order_acquire);
            const auto StageName = RealTransferStageName(Stage);
            const auto StageStarted = Trace.StageStartedNanoseconds.load(std::memory_order_acquire);
            double StageAgeMilliseconds = 0.0;
            if (StageStarted != 0)
            {
                StageAgeMilliseconds = static_cast<double>(Now - StageStarted) / 1'000'000.0;
            }
            std::printf("mux-egress-topology progress=1 phase=transfer lane=%zu transfer_stage=%.*s "
                        "stage_age_ms=%.3f start_posted=%d start_delivered=%d start_received=%d "
                        "end_posted=%d end_delivered=%d end_received=%d write_bytes=%llu read_bytes=%llu\n",
                Index + 1U, static_cast<int>(StageName.size()), StageName.data(), StageAgeMilliseconds,
                static_cast<int>(Trace.StartPosted.load(std::memory_order_acquire)),
                static_cast<int>(Trace.StartDelivered.load(std::memory_order_acquire)),
                static_cast<int>(Trace.StartReceived.load(std::memory_order_acquire)),
                static_cast<int>(Trace.EndPosted.load(std::memory_order_acquire)),
                static_cast<int>(Trace.EndDelivered.load(std::memory_order_acquire)),
                static_cast<int>(Trace.EndReceived.load(std::memory_order_acquire)),
                static_cast<unsigned long long>(Trace.WriteBytes.load(std::memory_order_relaxed)),
                static_cast<unsigned long long>(Trace.ReadBytes.load(std::memory_order_relaxed)));
        }
        std::fflush(stdout);
    }

    /** @brief 不透明包装层观察到的 direct、fast 与 generic 路径事实。 */
    struct EgressPathObservation final
    {
        /** @brief 出站 Connect 调用次数。 */
        std::atomic<std::size_t> ConnectCalls{0};
        /** @brief 连接 socket 执行器与调用方执行器相同的次数。 */
        std::atomic<std::size_t> SocketExecutorMatches{0};
        /** @brief 直接传输读取快照探测次数。 */
        std::atomic<std::size_t> DirectProbeCalls{0};
        /** @brief 获取 transfer-next 内层载体的次数。 */
        std::atomic<std::size_t> TransferNextCalls{0};
        /** @brief 直接传输读取提交次数。 */
        std::atomic<std::size_t> TransferCommits{0};
        /** @brief 快速中继流探测次数。 */
        std::atomic<std::size_t> FastAttempts{0};
        /** @brief 成功取得快速中继流的次数。 */
        std::atomic<std::size_t> FastAcquired{0};
        /** @brief 通用读取路径调用次数。 */
        std::atomic<std::size_t> GenericReads{0};
        /** @brief 通用写入路径调用次数。 */
        std::atomic<std::size_t> GenericWrites{0};
        /** @brief 通用写半关闭路径调用次数。 */
        std::atomic<std::size_t> GenericShutdowns{0};
        /** @brief 包装层尝试关闭的次数。 */
        std::atomic<std::size_t> CloseAttempts{0};
    };

    /** @brief 汇总路径观察值，供线程结束后无竞争读取。 */
    struct EgressPathSnapshot final
    {
        /** @brief 采集时的 Connect 调用次数。 */
        std::size_t ConnectCalls{0};
        /** @brief 采集时执行器匹配次数。 */
        std::size_t SocketExecutorMatches{0};
        /** @brief 采集时直接读取快照探测次数。 */
        std::size_t DirectProbeCalls{0};
        /** @brief 采集时 transfer-next 调用次数。 */
        std::size_t TransferNextCalls{0};
        /** @brief 采集时读取提交次数。 */
        std::size_t TransferCommits{0};
        /** @brief 采集时快速中继流探测次数。 */
        std::size_t FastAttempts{0};
        /** @brief 采集时快速中继流取得次数。 */
        std::size_t FastAcquired{0};
        /** @brief 采集时通用读取次数。 */
        std::size_t GenericReads{0};
        /** @brief 采集时通用写入次数。 */
        std::size_t GenericWrites{0};
        /** @brief 采集时通用半关闭次数。 */
        std::size_t GenericShutdowns{0};
        /** @brief 采集时关闭尝试次数。 */
        std::size_t CloseAttempts{0};
    };

    /**
     * @brief 读取共享路径观察计数器并生成快照。
     * @param Observation 要读取的共享路径观察状态。
     * @return 各计数器在当前时刻的快照。
     */
    [[nodiscard]] inline auto SnapshotEgressPath(const std::shared_ptr<EgressPathObservation>& Observation)
        -> EgressPathSnapshot
    {
        return EgressPathSnapshot{Observation->ConnectCalls.load(std::memory_order_acquire),
            Observation->SocketExecutorMatches.load(std::memory_order_acquire),
            Observation->DirectProbeCalls.load(std::memory_order_acquire),
            Observation->TransferNextCalls.load(std::memory_order_acquire),
            Observation->TransferCommits.load(std::memory_order_acquire),
            Observation->FastAttempts.load(std::memory_order_acquire),
            Observation->FastAcquired.load(std::memory_order_acquire),
            Observation->GenericReads.load(std::memory_order_acquire),
            Observation->GenericWrites.load(std::memory_order_acquire),
            Observation->GenericShutdowns.load(std::memory_order_acquire),
            Observation->CloseAttempts.load(std::memory_order_acquire)};
    }

    /**
     * @brief 包装真实传输并记录中继路径观察。
     * @details 读写、取消、半关闭和关闭透传内层。
     */
    class OpaquePumpTransport final : public Prism::IoTransport
    {
    public:
        /**
         * @brief 初始化路径观察包装。
         * @param Inner 非空的内层传输。
         * @param Observation 共享的路径计数器。
         * @param AllowDirect 是否允许直接传输的读取快照探测。
         */
        explicit OpaquePumpTransport(Prism::SharedIoTransport Inner,
            std::shared_ptr<EgressPathObservation> Observation, const bool AllowDirect)
            : Prism::IoTransport(Inner->Executor()), Inner_(std::move(Inner)),
              Observation_(std::move(Observation)), AllowDirect_(AllowDirect),
              Activity_(Prism::IoTransport::Activity(), Inner_->Activity())
        {
        }

        /**
         * @brief 取得包装层持有的可变内层载体指针。
         * @return 指向内层载体的非空指针。
         */
        [[nodiscard]] auto NextLayer() noexcept
            -> Prism::IoTransport* override
        {
            return Inner_.get();
        }

        /**
         * @brief 取得包装层持有的只读内层载体指针。
         * @return 指向内层载体的非空只读指针。
         */
        [[nodiscard]] auto NextLayer() const noexcept
            -> const Prism::IoTransport* override
        {
            return Inner_.get();
        }

        /**
         * @brief 取得包装层与内层共同构成的活动对象。
         * @return 包装层当前返回的共享活动。
         */
        [[nodiscard]] auto Activity() const noexcept
            -> std::shared_ptr<Prism::Contract::TransportAction> override
        {
            return Activity_.Activity();
        }

        /**
         * @brief 查询包装层和内层载体是否打开。
         * @return 内层存在且报告打开时返回 true，否则返回 false。
         */
        [[nodiscard]] auto IsOpen() const
            -> bool override
        {
            return Inner_ && Inner_->IsOpen();
        }

        /**
         * @brief 将超时设置转交内层载体。
         * @param Timeout 要交给内层的超时值。
         */
        auto SetTimeout(const std::chrono::milliseconds Timeout)
            -> void override
        {
            Inner_->SetTimeout(Timeout);
        }

        /**
         * @brief 记录快速中继流探测。
         * @return 始终为空，阻止经此接口取得快速中继流。
         */
        [[nodiscard]] auto AcquireRelayStream()
            -> std::unique_ptr<Prism::Transport::ByteStream> override
        {
            Observation_->FastAttempts.fetch_add(1U, std::memory_order_acq_rel);
            return {};
        }

    protected:
        /**
         * @brief 报告该包装层没有可提供的转发表头。
         * @param 1 测试载体提供的可变字节范围，本实现不读取。
         * @return 固定返回 0。
         */
        [[nodiscard]] auto ReadForwardingPrefix(std::span<std::byte>) noexcept
            -> std::size_t override
        {
            return 0;
        }

        /**
         * @brief 记录 transfer-next 探测并返回内层共享载体。
         * @return 包装层持有的内层共享载体。
         */
        [[nodiscard]] auto AcquireTransferNext() noexcept
            -> Prism::SharedIoTransport override
        {
            Observation_->TransferNextCalls.fetch_add(1U, std::memory_order_acq_rel);
            return Inner_;
        }

        /**
         * @brief 记录直接传输读取快照探测。
         * @return 允许探测时返回空快照，否则返回无值。
         */
        [[nodiscard]] auto SnapshotTransferRead() const noexcept
            -> std::optional<Prism::IoTransport::TransferReadState> override
        {
            Observation_->DirectProbeCalls.fetch_add(1U, std::memory_order_acq_rel);
            if (!AllowDirect_)
            {
                return std::nullopt;
            }
            return Prism::IoTransport::TransferReadState{};
        }

        /**
         * @brief 记录直接传输读取提交。
         * @return 不返回结果。
         */
        auto CommitTransferRead() noexcept
            -> void override
        {
            Observation_->TransferCommits.fetch_add(1U, std::memory_order_acq_rel);
        }

        /**
         * @brief 记录并转交一次通用读取。
         * @param Buffer 接收数据的输出缓冲。
         * @param Handler 接收读取结果的完成回调。
         */
        auto StartRead(std::span<std::byte> Buffer, Completion Handler)
            -> void override
        {
            Observation_->GenericReads.fetch_add(1U, std::memory_order_acq_rel);
            Inner_->ReadSome(Buffer, std::move(Handler));
        }

        /**
         * @brief 记录并转交一次通用写入。
         * @param Buffer 要写入的只读缓冲。
         * @param Handler 接收写入结果的完成回调。
         */
        auto StartWrite(std::span<const std::byte> Buffer, Completion Handler)
            -> void override
        {
            Observation_->GenericWrites.fetch_add(1U, std::memory_order_acq_rel);
            Inner_->WriteSome(Buffer, std::move(Handler));
        }

        /**
         * @brief 记录并转交写半关闭。
         * @param Handler 接收半关闭结果的完成回调。
         */
        auto StartWriteShutdown(Completion Handler)
            -> void override
        {
            Observation_->GenericShutdowns.fetch_add(1U, std::memory_order_acq_rel);
            Inner_->WriteShutdown(std::move(Handler));
        }

        /**
         * @brief 记录并转交内层关闭请求。
         * @return 内层关闭请求结果；成功时要求活动 owner 等待子活动排空。
         */
        [[nodiscard]] auto OnClose()
            -> ControlResult override
        {
            Observation_->CloseAttempts.fetch_add(1U, std::memory_order_acq_rel);
            const auto Result = Inner_->Close();
            if (Result)
            {
                Activity_.RequireChildDrain();
            }
            return Result;
        }

        /**
         * @brief 将取消请求转交内层载体。
         * @return 内层载体返回的控制结果。
         */
        [[nodiscard]] auto OnCancel()
            -> ControlResult override
        {
            return Inner_->Cancel();
        }

    private:
        /** @brief 包装层转发调用的内层共享载体。 */
        Prism::SharedIoTransport Inner_;
        /** @brief 接收路径计数的共享观察状态。 */
        std::shared_ptr<EgressPathObservation> Observation_;
        /** @brief 是否允许返回直接读取快照。 */
        bool AllowDirect_{false};
        /** @brief 组合本层与内层活动的所有者。 */
        Prism::Transport::ActivityOwner Activity_;
    };

} // namespace Prism::Testing::MuxRealRoot
