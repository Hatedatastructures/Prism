/**
 * @file WorkGroup.hpp
 * @brief Prism worker 集合及其调度和停机接口。
 */
#pragma once

#include <Prism/Infra/Executor/CloseStore.hpp>
#include <Prism/Infra/Fault/Failure.hpp>
#include <Prism/Infra/Memory/Pool/Bytes.hpp>
#include <Prism/Infra/Memory/Pool/Models.hpp>
#include <Prism/Infra/Support/EntityId.hpp>
#include <Prism/Infra/Support/Lifetime.hpp>
#include <Prism/Infra/Support/WorkCount.hpp>
#include <Prism/Network/Dns/Config.hpp>
#include <Prism/Runtime/Control/GenerationPublish.hpp>
#include <Prism/Runtime/PostCode.hpp>
#include <Prism/Runtime/Session/Trace/Model.hpp>
#include <Prism/Runtime/Worker.hpp>

#include <boost/asio/awaitable.hpp>

#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <memory>
#include <optional>
#include <vector>

namespace Prism::Runtime
{
    namespace Net = boost::asio;

    namespace Detail
    {
        struct WorkerShutdownJoin;
    }

    /** @brief 管理固定数量的 worker 及其代次和停机操作。 */
    class WorkGroup final
    {
    public:
        /** @brief 配置工作线程组的身份、数量、邮箱和共享资源。 */
        struct Options final
        {
            /** @brief 工作线程所属的进程标识。 */
            Prism::ProcessId Process{};
            /** @brief 未提供已发布代次时使用的初始标识。 */
            Prism::GenerationId Generation{};
            /** @brief 请求创建的工作线程数。 */
            std::size_t WorkerCount{1};
            /** @brief 每个工作线程的邮箱容量。 */
            std::size_t MailboxCapacity{64};
            /** @brief 工作线程拨号服务使用的 DNS 配置。 */
            Prism::Network::Dns::Config Dns{};
            /** @brief 构造时共享给各 Worker 的进程级发布 owner。 */
            std::shared_ptr<GenPublish> Publication;
            /** @brief 构造共享字节池时使用的配置。 */
            Prism::Memory::BytePoolOptions Bytes{};
            /** @brief Process 的共享运行时池；独立构造时由本组创建单一池供所有 Worker 共用。 */
            std::shared_ptr<Prism::Memory::BytePool> SharedBytes;
            /** @brief Worker 的进程终态 storage；空时各 IoContextOwner 使用唯一进程存储。 */
            std::shared_ptr<Prism::Executor::CloseStore> Storage;
            /** @brief 出站目标 IP 地址访问策略。 */
            Prism::Network::OutboundPolicy Outbound{Prism::Network::OutboundPolicy::AllowAll};
            /** @brief 是否允许使用 IPv6 拨号候选。 */
            bool EnableIpv6{true};
        };

        /** @brief 使用默认选项创建工作线程组。 */
        WorkGroup();

        /**
         * @brief 使用给定选项创建工作线程及共享资源。
         * @param Value 按值接收的组配置。
         */
        explicit WorkGroup(Options Value);

        /** @brief 请求紧急停止，不等待正常停机排空。 */
        ~WorkGroup() noexcept;

        /**
         * @brief 禁止复制工作线程组。
         * @param 1 被禁止复制的线程组。
         */
        WorkGroup(const WorkGroup&) = delete;

        /**
         * @brief 禁止复制赋值。
         * @param 1 被禁止复制的线程组。
         * @return 此操作已禁用。
         */
        auto operator=(const WorkGroup&) -> WorkGroup& = delete;

        /**
         * @brief 禁止移动工作线程组。
         * @param 1 被禁止移动的线程组。
         */
        WorkGroup(WorkGroup&&) = delete;

        /**
         * @brief 禁止移动赋值。
         * @param 1 被禁止移动的线程组。
         * @return 此操作已禁用。
         */
        auto operator=(WorkGroup&&) -> WorkGroup& = delete;

        /**
         * @brief 按值返回固定进程身份；不借出 worker 或资源 owner。
         * @return 本组所属的进程标识。
         */
        [[nodiscard]] auto Process() const noexcept
            -> Prism::ProcessId;

        /**
         * @brief 按值返回当前发布代次身份；没有已发布快照时返回构造时的初始身份。
         * @return 当前发布代次或构造时的初始代次标识。
         */
        [[nodiscard]] auto Generation() const noexcept
            -> Prism::GenerationId;

        /**
         * @brief 在所有 worker 上依次准备候选代次。
         * @param Base 预期的当前代次身份。
         * @param Candidate 按值持有的候选代次 pin。
         * @return 等待准备结束；成功返回各 worker 的回执，失败返回错误。
         * @details 等待期间屏蔽协程取消。
         * @note 本操作不发布候选代次；调用方须保活本组至等待结束。
         */
        [[nodiscard]] auto PrepareGeneration(Prism::GenerationId Base,
            Prism::Foundation::GenerationPin Candidate)
            -> Net::awaitable<std::expected<std::vector<GenerationPrepareAck>, Prism::Fault::Failure>>;

        /**
         * @brief 按值返回固定 worker 数量。
         * @return 本组持有的 worker 数量。
         */
        [[nodiscard]] auto Size() const noexcept
            -> std::size_t;

        /**
         * @brief 按稳定 WorkerId 查找 worker；返回指针借用本组持有的 Worker。
         * @param Id 待查找的 worker 标识。
         * @return 借用的 worker 指针，有效期不超过本组；标识无效时为空。
         */
        [[nodiscard]] auto Find(Prism::WorkerId Id) noexcept
            -> Worker*;

        /**
         * @brief 按稳定标识查找只读工作线程。
         * @param Id 待查找的工作线程标识。
         * @return 借用的工作线程指针，有效期不超过本组；标识无效时为空。
         */
        [[nodiscard]] auto Find(Prism::WorkerId Id) const noexcept
            -> const Worker*;

        /** @brief 每个 TCP 监听器各持一个轮转游标，初始位置由所属线程组错开。 */
        class ListenerCursor final
        {
        public:
            /**
             * @brief 分配本监听器的轮转起点。
             * @param Group 借用至监听器排空的线程组，独立监听器可为空。
             */
            explicit ListenerCursor(WorkGroup* Group) noexcept;

            /**
             * @brief 按轮转位置和活动负载挑选可接收的工作线程。
             * @return 借用组内线程，组为空、停止或全部排空时返回空指针。
             * @note 预选不占用名额，实际交接仍须核对代次并预约。
             */
            [[nodiscard]] auto Select() noexcept
                -> Worker*;

        private:
            /** @brief 由进程持有的线程组。 */
            WorkGroup* Group_;
            /** @brief 当前端口下一次预挂接收所用的位置。 */
            std::atomic<std::size_t> Next_{0};
        };

        /** @brief 请求各 worker 在所属执行域采样并回收完全空闲的 PMR 池。 */
        auto RequestReclaimIdle() const
            -> void;

        /**
         * @brief 向指定 worker 执行器提交拥有型命令。
         * @param Id 已选定的 worker 身份。
         * @param Generation 命令所属的已发布代次。
         * @param CommandValue 按值转移给 worker 的命令闭包。
         * @return Accepted 表示已入队；也可能返回 Full、Closed、WorkerUnavailable 或 GenerationRejected。
         * @note Stop 可丢弃尚未执行的闭包；被捕获资源的真实 owner 负责归还预约。
         */
        [[nodiscard]] auto Dispatch(Prism::WorkerId Id, Prism::GenerationId Generation,
            WorkerDispatchCommand CommandValue)
            -> WorkerDispatchResult;

        /**
         * @brief 按轮转顺序选择 worker 并提交拥有型命令。
         * @param Generation 命令所属的已发布代次。
         * @param CommandValue 按值转移给目标 worker 的命令闭包。
         * @return Accepted 表示已入队；也可能返回 Full、Closed、WorkerUnavailable 或 GenerationRejected。
         * @note Stop 可能阻止闭包执行；调用者负责拒绝路径的资源回收。
         */
        [[nodiscard]] auto Dispatch(Prism::GenerationId Generation, WorkerDispatchCommand CommandValue)
            -> WorkerDispatchResult;

        /**
         * @brief 封止指定 generation 的单一 worker admission，并等待其本地 owner 真实退休。
         * @param Id 待退休的 worker 身份。
         * @param Generation 所属的已保留代次。
         * @return 等待本地任务、admission 和服务排空；组已停止时为 Canceled，身份无效或代次未保留时为 InvalidArgument，其他失败由 worker 返回。
         * @note 等待期间屏蔽协程取消，调用方须保活本组；不改变全局 Stopping，也不停止其他 worker 或 context。
         */
        [[nodiscard]] auto DrainWorker(Prism::WorkerId Id, Prism::GenerationId Generation)
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>;

        /**
         * @brief 封止全部 worker 准入并等待其排空及资源收口。
         * @param Deadline 排空和资源收口共用的单调时钟截止时间。
         * @return 完成时成功；并发调用、超时或排空失败时返回错误。
         * @details 超时后保留在途任务供下次等待。
         * @note 等待期间屏蔽协程取消并须保持本组存活；本操作不停止 worker context。
         */
        [[nodiscard]] auto Shutdown(std::chrono::steady_clock::time_point Deadline)
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>;

        /**
         * @brief 同步停止各 worker 的 admission 和 executor。
         * @note 紧急停止不等待任务退栈、传输关闭或 executor fence；正常生命周期须先等待 Shutdown。
         */
        auto Stop() noexcept
            -> void;

        /**
         * @brief 按值读取停止请求事实，不代表 worker 已物理退休。
         * @return 已请求停止时为 true，否则为 false。
         */
        [[nodiscard]] auto IsStopping() const noexcept
            -> bool;

        /**
         * @brief 复制当前 worker 值快照；不转移任务、队列或传输所有权。
         * @return 各 worker 的值快照。
         */
        [[nodiscard]] auto Snapshot() const
            -> std::vector<WorkerSnapshot>;

        /**
         * @brief 无堆分配检查是否存在仍持有活动任务的工作线程。
         * @return 任一工作线程活动任务数非零时返回 true，否则返回 false。
         */
        [[nodiscard]] auto HasActiveTasks() const noexcept
            -> bool;

        /**
         * @brief 合并 worker-local 轨迹页；每个 worker 保留独立游标和丢失计数。
         * @param QueryValue 同步借用的会话轨迹查询。
         * @return 合并并排序后的值快照；进程身份不匹配时返回空记录。
         */
        [[nodiscard]] auto QuerySessionTrace(const SessionTraceQuery& QueryValue) const
            -> SessionTraceSnapshot;

    private:
        /** @brief 提供关闭资源存储排空时使用的执行器和截止时间。 */
        struct ClosingSettlement final
        {
            /** @brief 待排空的关闭资源存储。 */
            std::shared_ptr<Prism::Executor::CloseStore> Storage;
            /** @brief 等待关闭进展使用的执行器。 */
            Net::any_io_executor Executor;
            /** @brief 关闭资源排空的单调时钟截止时间。 */
            std::chrono::steady_clock::time_point Deadline;
        };

        /**
         * @brief 比较两条会话轨迹的合并顺序。
         * @param Left 左侧轨迹记录。
         * @param Right 右侧轨迹记录。
         * @return 左侧记录应排在右侧之前时为 true，否则为 false。
         */
        [[nodiscard]] static auto SessionTraceRecordLess(const SessionTraceRecord& Left,
            const SessionTraceRecord& Right)
            -> bool;

        /**
         * @brief 尝试在截止时间内排空关闭资源存储。
         * @param Settlement 按值持有的存储、执行器和截止时间。
         * @param[in,out] FirstFailure 接收首个失败；须保持有效至等待结束。
         * @return 等待本轮收口尝试结束，错误通过 FirstFailure 交付。
         */
        [[nodiscard]] static auto RetireClosingStorage(ClosingSettlement Settlement,
            std::optional<Prism::Fault::Failure>& FirstFailure)
            -> Net::awaitable<void>;

        /** @brief 工作线程组所属进程。 */
        Prism::ProcessId Process_{};
        /** @brief 未找到发布代次时使用的初始代次。 */
        Prism::GenerationId Generation_{};
        /** @brief 可选的共享代次发布器。 */
        std::shared_ptr<GenPublish> Publication_;
        /** @brief 本组拥有的工作线程集合。 */
        std::vector<std::shared_ptr<Worker>> Workers_;
        /** @brief 轮转投递使用的下一个工作线程序号。 */
        std::atomic<std::size_t> NextWorker_{0};
        /** @brief 仅注册监听器时递增，避免各端口预挂接收时从同一位置开始。 */
        std::atomic<std::size_t> NextListener_{0};
        /** @brief 是否已请求停止或开始正常停机。 */
        std::atomic<bool> Stopping_;
        /** @brief 是否已有停机排空尝试在执行。 */
        std::atomic<bool> ShutdownRunning_{false};
        /** @brief 工作线程和关闭资源是否已成功排空。 */
        std::atomic<bool> ShutdownDrained_{false};
        /** @brief 跨停机重试保留的工作线程排空完成状态。 */
        std::shared_ptr<Detail::WorkerShutdownJoin> ShutdownJoin_;
    };
} // namespace Prism::Runtime
