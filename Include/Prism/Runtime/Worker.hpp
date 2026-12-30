/**
 * @file Worker.hpp
 * @brief Prism worker executor、mailbox 和本地资源边界。
 * @note 命令消费和 worker-local 可变状态在 Scheduler 上执行。
 */

#pragma once

#include <Prism/Infra/Executor/Reaper.hpp>
#include <Prism/Infra/Executor/Strand.hpp>
#include <Prism/Infra/Fault/Failure.hpp>
#include <Prism/Infra/Lifecycle/DrainFence.hpp>
#include <Prism/Infra/Lifecycle/TaskRegistry.hpp>
#include <Prism/Infra/Memory/Pool/Bytes.hpp>
#include <Prism/Infra/Memory/Pool/Models.hpp>
#include <Prism/Infra/Resource/Worker.hpp>
#include <Prism/Infra/Support/EntityId.hpp>
#include <Prism/Infra/Support/Lifetime.hpp>
#include <Prism/Network/AddressPolicy.hpp>
#include <Prism/Network/Dns/Config.hpp>
#include <Prism/Network/Transport/Relay/BufferPool.hpp>
#include <Prism/Runtime/AdmissionReceipt.hpp>
#include <Prism/Runtime/Control/GenerationPublish.hpp>
#include <Prism/Runtime/Control/SnapshotGate.hpp>
#include <Prism/Runtime/PostCode.hpp>
#include <Prism/Runtime/Session/Trace/Ring.hpp>

#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/awaitable.hpp>
#include <boost/asio/executor_work_guard.hpp>
#include <boost/asio/experimental/concurrent_channel.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/strand.hpp>

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <functional>
#include <memory>
#include <utility>

namespace Prism::Network::Services
{
    /** @brief Worker 维护的 DNS 与 TCP 拨号服务。 */
    class WorkerDial;
} // namespace Prism::Network::Services

namespace Prism::Executor
{
    class IoContextOwner;
}

namespace Prism::Runtime
{

    namespace Net = boost::asio;

    namespace Detail
    {
        class Mailbox;

        /** @brief 工作线程的投递与命令执行计数快照。 */
        struct WorkerStatisticsSnapshot final
        {
            /** @brief 成功入队的投递数。 */
            std::uint64_t DispatchAccepted{0};
            /** @brief 因队列已满拒绝的投递数。 */
            std::uint64_t DispatchFull{0};
            /** @brief 因队列关闭拒绝的投递数。 */
            std::uint64_t DispatchClosed{0};
            /** @brief 因工作线程不可用拒绝的投递数。 */
            std::uint64_t DispatchWorkerUnavailable{0};
            /** @brief 因代次不匹配拒绝的投递数。 */
            std::uint64_t DispatchGenerationRejected{0};
            /** @brief 处理时未抛异常的命令数。 */
            std::uint64_t CommandsExecuted{0};
            /** @brief 执行失败的命令数。 */
            std::uint64_t CommandsFailed{0};
        };

        /** @brief 维护工作线程投递与执行统计。 */
        class WorkerStatistics final
        {
        public:
            /** @brief 记录一次成功入队的投递。 */
            auto RecordAccepted() noexcept
                -> void
            {
                DispatchAccepted_.fetch_add(1, std::memory_order_relaxed);
            }

            /** @brief 记录一次队列已满的拒绝。 */
            auto RecordFull() noexcept
                -> void
            {
                DispatchFull_.fetch_add(1, std::memory_order_relaxed);
            }

            /** @brief 记录一次队列关闭的拒绝。 */
            auto RecordClosed() noexcept
                -> void
            {
                DispatchClosed_.fetch_add(1, std::memory_order_relaxed);
            }

            /** @brief 记录一次工作线程不可用的拒绝。 */
            auto RecordWorkerUnavailable() noexcept
                -> void
            {
                DispatchWorkerUnavailable_.fetch_add(1, std::memory_order_relaxed);
            }

            /** @brief 记录一次代次不匹配的拒绝。 */
            auto RecordGenerationRejected() noexcept
                -> void
            {
                DispatchGenerationRejected_.fetch_add(1, std::memory_order_relaxed);
            }

            /** @brief 记录一次未抛异常的命令处理。 */
            auto RecordExecuted() noexcept
                -> void
            {
                CommandsExecuted_.fetch_add(1, std::memory_order_relaxed);
            }

            /** @brief 记录一次命令执行失败。 */
            auto RecordFailed() noexcept
                -> void
            {
                CommandsFailed_.fetch_add(1, std::memory_order_relaxed);
            }

            /**
             * @brief 读取当前计数。
             * @return 各计数的快照。
             */
            [[nodiscard]] auto Snapshot() const noexcept
                -> WorkerStatisticsSnapshot;

        private:
            /** @brief 成功入队的投递数。 */
            alignas(64) std::atomic<std::uint64_t> DispatchAccepted_{0};
            /** @brief 因队列已满拒绝的投递数。 */
            std::atomic<std::uint64_t> DispatchFull_{0};
            /** @brief 因队列关闭拒绝的投递数。 */
            std::atomic<std::uint64_t> DispatchClosed_{0};
            /** @brief 因工作线程不可用拒绝的投递数。 */
            std::atomic<std::uint64_t> DispatchWorkerUnavailable_{0};
            /** @brief 因代次不匹配拒绝的投递数。 */
            std::atomic<std::uint64_t> DispatchGenerationRejected_{0};
            /** @brief 处理时未抛异常的命令数。 */
            alignas(64) std::atomic<std::uint64_t> CommandsExecuted_{0};
            /** @brief 执行失败的命令数。 */
            std::atomic<std::uint64_t> CommandsFailed_{0};
        };
    } // namespace Detail

    /** @brief 工作线程身份、队列和任务统计的快照。 */
    struct WorkerSnapshot final
    {
        /** @brief 所属进程标识。 */
        Prism::ProcessId Process{};
        /** @brief 工作线程标识。 */
        Prism::WorkerId Id{};
        /** @brief 读取快照时的配置代次。 */
        Prism::GenerationId Generation{};
        /** @brief 是否仍允许驱动执行上下文。 */
        bool Running{false};
        /** @brief 是否仍接受新投递和准入。 */
        bool Accepting{false};
        /** @brief 邮箱中待处理的命令数。 */
        std::size_t MailboxSize{0};
        /** @brief 邮箱容量。 */
        std::size_t MailboxCapacity{0};
        /** @brief 当前活动任务数。 */
        std::size_t ActiveTasks{0};
        /** @brief 已启动任务数。 */
        std::size_t StartedTasks{0};
        /** @brief 已完成任务数。 */
        std::size_t CompletedTasks{0};
        /** @brief 已取消任务数。 */
        std::size_t CancelledTasks{0};
        /** @brief 成功入队的投递数。 */
        std::uint64_t DispatchAccepted{0};
        /** @brief 因队列已满拒绝的投递数。 */
        std::uint64_t DispatchFull{0};
        /** @brief 因队列关闭拒绝的投递数。 */
        std::uint64_t DispatchClosed{0};
        /** @brief 因工作线程不可用拒绝的投递数。 */
        std::uint64_t DispatchWorkerUnavailable{0};
        /** @brief 因代次不匹配拒绝的投递数。 */
        std::uint64_t DispatchGenerationRejected{0};
        /** @brief 处理时未抛异常的命令数。 */
        std::uint64_t CommandsExecuted{0};
        /** @brief 处理时抛出异常的命令数。 */
        std::uint64_t CommandsFailed{0};
    };

    /** @brief 工作线程对候选代次准备请求的确认状态。 */
    enum class GenerationPrepareStatus : std::uint8_t
    {
        /** @brief 候选代次通过本线程的准备检查。 */
        Prepared,
        /** @brief 工作线程已停止或不再接受请求。 */
        WorkerUnavailable,
        /** @brief 请求的基准代次与当前发布代次不一致。 */
        BaseMismatch,
        /** @brief 候选代次为空、无标识或未晚于基准代次。 */
        CandidateMismatch,
    };

    /** @brief 工作线程返回的候选代次准备回执。 */
    struct GenerationPrepareAck final
    {
        /** @brief 返回回执的工作线程标识。 */
        Prism::WorkerId Worker{};
        /** @brief 请求使用的基准代次。 */
        Prism::GenerationId Base{};
        /** @brief 检查过的候选代次；不可用时为空。 */
        Prism::GenerationId Candidate{};
        /** @brief 准备检查的结果。 */
        GenerationPrepareStatus Status{GenerationPrepareStatus::WorkerUnavailable};
    };

    /** @brief 管理工作线程的串行调度、准入和本地资源。 */
    class Worker final : public WorkerSessionTraceOwner
    {
    public:
        /** @brief 工作线程准入期间持有的回执。 */
        using AdmissionReceipt = Prism::Runtime::AdmissionReceipt;

        /** @brief 提醒投递方重新检查队列容量的信号。 */
        using DispatchSignal = Net::experimental::concurrent_channel<void(boost::system::error_code)>;

        /** @brief 创建工作线程所需的身份、资源和队列配置。 */
        struct Options final
        {
            /** @brief 所属进程标识。 */
            Prism::ProcessId Process{};
            /** @brief 工作线程标识。 */
            Prism::WorkerId Id{};
            /** @brief 未提供活动发布代次时使用的初始代次。 */
            Prism::GenerationId Generation{};
            /** @brief 邮箱可容纳的命令数。 */
            std::size_t MailboxCapacity{64};
            /** @brief 工作线程拨号服务的 DNS 配置。 */
            Prism::Network::Dns::Config Dns{};
            /** @brief 可选的共享代次发布器。 */
            std::shared_ptr<GenPublish> Publication;
            /** @brief 字节池配置。 */
            Prism::Memory::BytePoolOptions Bytes{};
            /** @brief 可选的共享字节池。 */
            std::shared_ptr<Prism::Memory::BytePool> SharedBytes;
            /** @brief 可选的关闭资源存储。 */
            std::shared_ptr<Prism::Executor::CloseStore> Storage;
            /** @brief 出站目标 IP 地址访问策略。 */
            Prism::Network::OutboundPolicy Outbound{Prism::Network::OutboundPolicy::AllowAll};
            /** @brief 是否允许使用 IPv6 拨号候选。 */
            bool EnableIpv6{true};
        };

        /** @brief 使用默认选项创建工作线程。 */
        Worker();

        /**
         * @brief 使用指定选项创建工作线程。
         * @param Value 按值接收的身份和资源配置。
         */
        explicit Worker(Options Value);

        /** @brief 析构时使延迟通知失效并同步停机；完整排空仍须由调用方完成。 */
        ~Worker() noexcept;

        /**
         * @brief 禁止复制工作线程。
         * @param 1 被禁止复制的工作线程。
         */
        Worker(const Worker&) = delete;

        /**
         * @brief 禁止复制赋值。
         * @param 1 被禁止复制的工作线程。
         * @return 此操作已禁用。
         */
        auto operator=(const Worker&) -> Worker& = delete;

        /**
         * @brief 禁止移动工作线程。
         * @param 1 被禁止移动的工作线程。
         */
        Worker(Worker&&) = delete;

        /**
         * @brief 禁止移动赋值。
         * @param 1 被禁止移动的工作线程。
         * @return 此操作已禁用。
         */
        auto operator=(Worker&&) -> Worker& = delete;

        /**
         * @brief 查询工作线程标识。
         * @return 工作线程标识。
         */
        [[nodiscard]] auto Id() const noexcept
            -> Prism::WorkerId;

        /**
         * @brief 查询所属进程标识。
         * @return 进程标识。
         */
        [[nodiscard]] auto Process() const noexcept
            -> Prism::ProcessId;

        /**
         * @brief 查询当前代次标识。
         * @return 已发布代次标识；没有活动发布代次时返回初始代次。
         */
        [[nodiscard]] auto Generation() const noexcept
            -> Prism::GenerationId;

        /**
         * @brief 借用根任务注册表。
         * @return 注册表引用；仅在本对象存活且 Stop 或 Shutdown 尚未开始时有效。
         * @note 取消只登记请求；任务退栈须由排空或停机确认。
         * @note I/O 关闭由所属 Session 或 Carrier 负责。
         */
        [[nodiscard]] auto TaskRegistry() noexcept
            -> Prism::Lifecycle::TaskRegistry&;

        /**
         * @brief 获取工作线程的串行执行器。
         * @return 执行器副本；句柄不保活工作线程或执行上下文。
         * @note 最终停止执行上下文由 Process::Stop 负责。
         */
        [[nodiscard]] auto Executor() const
            -> Net::any_io_executor;

        /**
         * @brief 查询工作线程是否仍允许驱动执行上下文。
         * @return 运行标志有效时返回 true，否则返回 false。
         */
        [[nodiscard]] auto IsRunning() const noexcept
            -> bool;

        /**
         * @brief 查询工作线程是否仍接受投递和准入。
         * @return 准入标志有效时返回 true，否则返回 false。
         */
        [[nodiscard]] auto IsAccepting() const noexcept
            -> bool;

        /**
         * @brief 查询工作线程当前的无锁近似负载（邮箱排队数与活动准入数之和）。
         * @return 当前待处理及活动连接估计值，供监听器执行 P2C 负载均衡。
         */
        [[nodiscard]] auto ActiveLoad() const noexcept
            -> std::size_t;

        /** @brief 向 worker 串行执行域投递 BytePool 与 relay BufferPool 的空闲回收；闭包不延长 executor owner 生命周期。 */
        auto RequestReclaimIdle() const
            -> void;

        /**
         * @brief 按 generation 预约 listener 传输；不匹配或 admission 已封止返回空。
         * @param Generation 当前 worker group generation。
         * @return 固定 WorkerId/Generation 的票据，由 Reservation 接管至真实传输退役。
         * @note 票据分配异常向调用方传播。
         */
        [[nodiscard]] auto TryReserveAdmission(const Prism::GenerationId Generation)
            -> std::shared_ptr<AdmissionReceipt>;

        /**
         * @brief 在工作线程执行器上检查候选代次，不修改活动代次。
         * @param Base 预期的当前发布代次。
         * @param Candidate 按值持有的候选代次。
         * @return 等待执行器完成检查后返回准备回执。
         * @note 调用方须保活本对象至操作结束。
         */
        [[nodiscard]] auto PrepareGeneration(const Prism::GenerationId Base,
            Prism::Foundation::GenerationPin Candidate)
            -> Net::awaitable<GenerationPrepareAck>;

        /**
         * @brief 将命令交给本 worker 的固定容量 executor 队列。
         * @param Generation 此次 dispatch 所属的已发布代次。
         * @param CommandValue 由 worker 接管的命令及其 owning captures。
         * @return 入队或拒绝结果；Accepted 仅表示入队，不表示命令已执行。
         * @note Stop 可释放未执行闭包；执行期异常由 worker 隔离并计入失败统计。
         */
        [[nodiscard]] auto Dispatch(Prism::GenerationId Generation, WorkerDispatchCommand CommandValue)
            -> WorkerDispatchResult;

        /**
         * @brief 登记队列容量变化或关闭通知，可从任意线程调用。
         * @param Signal 按值接收的信号；登记仅持有弱引用，调用者须保活并在自身 executor 等待。
         * @return 登记成功为 true；信号为空或分配失败为 false。
         * @note 通知不预约槽位，唤醒后须重新 Dispatch；连接关闭和 drain 由调用方负责。
         */
        [[nodiscard]] auto NotifyWhenDispatchAvailable(std::shared_ptr<DispatchSignal> Signal) noexcept
            -> bool;

        /** @brief 运行执行上下文，直到上下文退出或工作线程已停止。 */
        auto Run()
            -> void;

        /**
         * @brief 同步封闭准入/mailbox、封止并请求取消；无 driver 线程时仅尝试退休确认为空的 root scope，
         *        不能代替完整 Drain。
         */
        auto Stop() noexcept
            -> void;

        /** @brief 封闭 admission、receipt fence 与 mailbox；不取消任务、不 Drain，也不停止 executor。 */
        auto CloseAdmission() noexcept
            -> void;

        /**
         * @brief 异步退休 root tasks、admission receipts 与 DNS owner。
         * @return 等待各资源和 fence 排空后返回成功；并发退休返回 WouldBlock，其他失败返回 Failure。
         * @note 等待期间屏蔽调用方取消，须保活 Worker 和 IoContextOwner；失败时继续保留。
         *       停止 io_context 仍归 Process。
         */
        [[nodiscard]] auto Shutdown()
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>;

        /**
         * @brief 查询工作线程是否已发布异步排空成功的回执。
         * @return 完成任务、准入和拨号服务排空后为真，仅请求停止时为假。
         */
        [[nodiscard]] auto IsShutdownDrained() const noexcept
            -> bool
        {
            return ShutdownDrained_.load(std::memory_order_acquire);
        }

        /**
         * @brief 读取工作线程的身份、队列和任务统计。
         * @return 工作线程快照；各项分别读取，不保证取样时刻完全一致。
         */
        [[nodiscard]] auto Snapshot() const noexcept
            -> WorkerSnapshot;

        /**
         * @brief 借用工作线程资源。
         * @return 可写资源引用，有效期不超过本对象。
         * @note Stop 和 Shutdown 会改变资源状态。
         */
        [[nodiscard]] auto Resources() noexcept
            -> Prism::Resource::WorkerResource&;

        /**
         * @brief 只读借用工作线程资源。
         * @return 只读资源引用，有效期不超过本对象。
         * @note Stop 和 Shutdown 会改变资源状态。
         */
        [[nodiscard]] auto Resources() const noexcept
            -> const Prism::Resource::WorkerResource&;

        /**
         * @brief 返回初始会话快照使用的拨号 owner 句柄。
         * @return 共享的拨号服务句柄，不保活 Worker executor。
         * @note Worker::Shutdown 负责排空会话后关闭服务。
         */
        [[nodiscard]] auto DialService() const noexcept
            -> std::shared_ptr<Prism::Network::Services::WorkerDial>;

        /**
         * @brief 取得跨代次复用的 worker relay 缓冲池。
         * @return 保活池及共享预算的句柄，不保活 worker executor。
         * @note 池和租约仅可在该 executor 串行使用；worker shutdown 须等待使用池的任务真实 drain。
         */
        [[nodiscard]] auto RelayBuffers() const noexcept
            -> std::shared_ptr<Prism::Transport::BufferPool>;

        /** @brief 设置是否启用会话轨迹环写入（未启用管理查询与追踪字段时关闭以消除高频时钟与原子开销）。 */
        auto SetTraceEnabled(const bool Enabled) noexcept -> void { TraceEnabled_.store(Enabled, std::memory_order_release); }
        /** @brief 查询该工作线程是否启用会话轨迹环写入。 */
        [[nodiscard]] auto IsTraceEnabled() const noexcept -> bool { return TraceEnabled_.load(std::memory_order_acquire); }

    private:
        friend class WorkHelp;

        /** @brief 空任务域同步退休时的完成状态。 */
        struct EmptyTaskRetirement final
        {
            /** @brief 退休操作是否已成功完成。 */
            std::atomic<bool> Retired{false};
            /** @brief 退休操作是否抛出异常。 */
            std::atomic<bool> Failed{false};
        };

        /**
         * @brief 检查任务和回收资源是否满足停机条件。
         * @param Reclaimer 工作线程的执行器回收器。
         * @param Storage 执行上下文持有的关闭资源存储。
         * @return 条件全部满足时返回 true，否则返回 false。
         */
        [[nodiscard]] auto IsShutdownFenceClear(const std::shared_ptr<Prism::Executor::ExecutorReaper>& Reclaimer,
            const std::shared_ptr<Prism::Executor::CloseStore>& Storage) const noexcept -> bool;

        /**
         * @brief 检查任务注册表退休前的执行域状态。
         * @param Reclaimer 工作线程的执行器回收器。
         * @param Storage 执行上下文持有的关闭资源存储。
         * @return 条件全部满足时返回 true，否则返回 false。
         */
        [[nodiscard]] auto IsRetirementFenceClear(const std::shared_ptr<Prism::Executor::ExecutorReaper>& Reclaimer,
            const std::shared_ptr<Prism::Executor::CloseStore>& Storage) const noexcept -> bool;
        /**
         * @brief 检查空任务域是否具备安全退休条件。
         * @return 满足条件时返回 true，否则返回 false。
         */
        [[nodiscard]] auto CanRetireEmptyTasks() const noexcept -> bool;
        /**
         * @brief 排空任务注册表并关闭工作线程拨号服务。
         * @param Registry 按值接管的任务注册表。
         * @param DialService 按值持有的拨号服务。
         * @return 等待排空和关闭；确认退休时返回 true，否则返回 false。
         */
        [[nodiscard]] static auto RetireEmptyTasks(std::unique_ptr<Prism::Lifecycle::TaskRegistry> Registry,
            std::shared_ptr<Prism::Network::Services::WorkerDial> DialService) -> Net::awaitable<bool>;
        /**
         * @brief 同步驱动空任务域的排空和退休。
         * @return 确认退休且回收条件满足时返回 true，否则返回 false。
         */
        [[nodiscard]] auto DrainAndRetireEmptyTasks() noexcept -> bool;
        /**
         * @brief 按投递结果更新统计。
         * @param Result 本次投递结果。
         */
        auto Record(WorkerDispatchResult Result) noexcept -> void;
        /**
         * @brief 记录投递结果，并在命令已发布时通知消费者。
         * @param Result 本次投递结果。
         * @param Published 命令是否已发布到邮箱。
         * @return 原投递结果。
         */
        [[nodiscard]] auto CompleteDispatch(WorkerDispatchResult Result, bool Published) noexcept -> WorkerDispatchResult;
        /** @brief 在尚无消费任务时向串行执行器投递邮箱通知。 */
        auto Notify() noexcept -> void;
        /** @brief 消费邮箱中已发布的命令并唤醒容量等待方。 */
        auto DrainMailbox() noexcept -> void;
        /** @brief 唤醒已登记的投递容量等待方。 */
        auto WakeDispatchWaiters() noexcept -> void;

        /** @brief 让 context 在 Resource task registry 与 worker 拨号服务依次析构后再释放。 */
        std::shared_ptr<Prism::Executor::IoContextOwner> ContextOwner_;
        /** @brief 该工作线程使用的拨号服务。 */
        std::shared_ptr<Prism::Network::Services::WorkerDial> DialService_;
        /** @brief 工作线程的本地资源。 */
        Prism::Resource::WorkerResource Resources_;
        /** @brief 中继使用的共享缓冲池。 */
        std::shared_ptr<Prism::Transport::BufferPool> RelayBuffers_;
        /** @brief 串行执行邮箱命令的零锁单线程 worker 执行器。 */
        Prism::Executor::SerialIoExecutor Scheduler_;
        /** @brief 保持执行上下文有工作可运行的守卫。 */
        Net::executor_work_guard<Net::any_io_executor> Work_;
        /** @brief 可选的共享代次发布器。 */
        std::shared_ptr<GenPublish> Publication_;
        /** @brief 待处理命令的有界邮箱。 */
        std::unique_ptr<Detail::Mailbox> Mailbox_;
        /** @brief 保护任务统计读取与退休快照切换的门。 */
        Detail::SnapGate TaskSnapshots_;
        /** @brief 跟踪已接受准入回执的排空屏障。 */
        std::shared_ptr<Prism::Lifecycle::DrainFence> AdmissionFence_;
        /** @brief 投递和命令处理统计。 */
        Detail::WorkerStatistics Stats_;
        /** @brief 延迟通知使用的独立目标；置空后迟到通知不会访问工作线程。 */
        struct DispatchTarget;
        struct DispatchWaiter;
        std::shared_ptr<DispatchTarget> DispatchTarget_;
        std::atomic<std::shared_ptr<DispatchWaiter>> DispatchWaiters_{};
        /** @brief 是否有投递容量等待者；为零时跳过 atomic<shared_ptr> 加载锁。 */
        alignas(64) std::atomic<bool> HasDispatchWaiters_{false};
        /** @brief 是否仍接受投递和准入。 */
        std::atomic<bool> Accepting_{true};
        /** @brief 是否仍允许驱动执行上下文。 */
        std::atomic<bool> Running_{true};
        /** @brief 是否已有邮箱消费通知在途。 */
        alignas(64) std::atomic<bool> DrainPosted_{false};
        /** @brief 异步停机是否已完成任务和准入排空。 */
        std::atomic<bool> ShutdownDrained_{false};
        /** @brief 是否已经开始停机。 */
        std::atomic<bool> Stopping_{false};
        /** @brief Stop 与 Shutdown 共享的退休互斥标志。 */
        std::atomic<bool> RetirementRunning_{false};
        /** @brief 当前正在驱动执行上下文的调用数。 */
        std::atomic<std::size_t> DriverCount_{0};
        /** @brief 是否启用会话轨迹环记录；默认开启以保持单测与运维查询兼容。 */
        std::atomic<bool> TraceEnabled_{true};
    };

} // namespace Prism::Runtime
